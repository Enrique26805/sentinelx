"""Planners: the part of the agent that chooses the next tool call.

Two planners share one interface, `await planner.decide(context) -> Decision`:

HeuristicPlanner
    Uses SentinelX's deterministic investigation engine as a policy. It replays
    the engine against the evidence collected so far, and the first tool call the
    engine would make that has not happened yet becomes the decision. It needs
    no model, so it is the baseline the LLM planner is measured against.

LLMPlanner
    Asks a chat model (by default a local Ollama model) through tool calling.
    It sees the read-only tool catalogue and a scrubbed view of the evidence,
    with labels in place of names from the logs (see prompting.py). Its answer is
    only a proposal: graph.py validates it before anything runs.
"""

from dataclasses import dataclass, field
from typing import Any, Protocol

from opentelemetry.trace import SpanKind, get_current_span

from sentinelx import telemetry
from sentinelx.agentic.prompting import (
    NARRATIVE_PROMPT,
    SYSTEM_PROMPT,
    Labels,
    render_state,
    scrub,
)
from sentinelx.investigation.engine import Investigator
from sentinelx.investigation.models import Entity

FINISH = "finish_investigation"
# Without a limit, a model stuck in a loop (or told to by a log) would never stop.
MAX_ANSWER_TOKENS = 700


@dataclass
class Decision:
    tool: str | None  # None means finish
    arguments: dict[str, Any] = field(default_factory=dict)
    rationale: str = ""
    planner: str = ""


@dataclass
class PlanningContext:
    request: str
    seeds: list[Entity]
    evidence: list[dict[str, Any]]  # Evidence.model_dump() rows
    raw_results: dict[str, dict[str, Any]]  # call key -> raw tool result
    catalog: list[dict[str, Any]]  # tools the agent may use
    remaining_calls: int
    host_map: dict[str, str]
    leads: list[dict[str, str]]


class Planner(Protocol):
    name: str

    async def decide(self, context: PlanningContext) -> Decision: ...

    async def narrate(
        self, findings: list[dict[str, Any]], evidence: list[dict[str, Any]]
    ) -> str | None: ...


def _record_usage(message: Any) -> None:
    """Copy token counts onto the current span when the model reports them."""
    usage = getattr(message, "usage_metadata", None) or {}
    span = get_current_span()
    if usage.get("input_tokens") is not None:
        span.set_attribute("gen_ai.usage.input_tokens", usage["input_tokens"])
    if usage.get("output_tokens") is not None:
        span.set_attribute("gen_ai.usage.output_tokens", usage["output_tokens"])


def call_key(tool: str, arguments: dict[str, Any]) -> str:
    return tool + "|" + repr(sorted(arguments.items()))


class _Suggestion(Exception):
    def __init__(self, tool: str, arguments: dict[str, Any]):
        super().__init__(tool)
        self.tool, self.arguments = tool, arguments


class HeuristicPlanner:
    """The deterministic engine, asked one step at a time."""

    name = "heuristic"

    def __init__(self, max_tool_calls: int = 45):
        self.max_tool_calls = max_tool_calls

    async def suggest(self, context: PlanningContext) -> Decision:
        current: dict[str, Any] = {}

        async def replay(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
            cached = context.raw_results.get(call_key(tool, arguments))
            if cached is not None:
                return cached
            raise _Suggestion(tool, arguments)

        async def track(kind: str, payload: dict[str, Any]) -> None:
            if kind == "pivot":
                current["entity"] = payload["entity"]

        engine = Investigator(
            replay,
            host_map=context.host_map,
            progress=track,
            max_tool_calls=self.max_tool_calls,
        )
        try:
            await engine.investigate(context.seeds)
        except _Suggestion as suggestion:
            entity = current.get("entity")
            why = (
                f"Following the lead {entity['type']} {entity['value']}."
                if entity
                else "Company-wide sweep of the detectors before following leads."
            )
            return Decision(suggestion.tool, suggestion.arguments, why, self.name)
        return Decision(None, {}, "Every lead within the playbook's limits is covered.", self.name)

    async def decide(self, context: PlanningContext) -> Decision:
        return await self.suggest(context)

    async def narrate(
        self, findings: list[dict[str, Any]], evidence: list[dict[str, Any]]
    ) -> str | None:
        return None  # the graph writes the deterministic narrative


class LLMPlanner:
    """A chat model chooses tools through tool calling; code validates the choice."""

    name = "llm"

    def __init__(self, model: Any, *, guided: bool = True, model_name: str = "model"):
        self.model = model
        self.guided = guided
        self.model_name = model_name
        self._bound: dict[int, Any] = {}
        self._helper = HeuristicPlanner()

    @classmethod
    def ollama(cls, model_name: str = "qwen2.5:3b", guided: bool = True) -> "LLMPlanner":
        from langchain_ollama import ChatOllama

        return cls(
            ChatOllama(
                model=model_name, temperature=0, num_ctx=8192, num_predict=MAX_ANSWER_TOKENS
            ),
            guided=guided,
            model_name=model_name,
        )

    def _tools(self, catalog: list[dict[str, Any]]) -> list[dict[str, Any]]:
        tools = [
            {
                "type": "function",
                "function": {
                    "name": t["name"],
                    "description": t["description"][:400],
                    "parameters": t["input_schema"],
                },
            }
            for t in catalog
        ]
        tools.append(
            {
                "type": "function",
                "function": {
                    "name": FINISH,
                    "description": "Stop investigating when the open leads are covered.",
                    "parameters": {
                        "type": "object",
                        "properties": {"rationale": {"type": "string"}},
                        "required": ["rationale"],
                    },
                },
            }
        )
        return tools

    def _chat_span(self, purpose: str):
        """A span for one model call, named and labelled the way the OpenTelemetry
        GenAI conventions suggest, so trace viewers recognise it as an LLM call.
        Prompts and answers are not recorded: they hold evidence."""
        return telemetry.tracer.start_as_current_span(
            f"chat {self.model_name}",
            kind=SpanKind.CLIENT,
            attributes={
                "gen_ai.operation.name": "chat",
                "gen_ai.request.model": self.model_name,
                "sentinelx.llm.purpose": purpose,
            },
        )

    async def decide(self, context: PlanningContext) -> Decision:
        key = len(context.catalog)
        if key not in self._bound:
            bind = getattr(self.model, "bind_tools", None)
            self._bound[key] = bind(self._tools(context.catalog)) if bind else self.model
        hint = None
        if self.guided:
            suggestion = await self._helper.suggest(context)
            if suggestion.tool:
                hint = {"tool": suggestion.tool, "arguments": suggestion.arguments}
        labels = Labels(context.evidence, context.request)
        prompt = render_state(
            context.request, context.evidence, context.leads, context.remaining_calls, hint, labels
        )
        with self._chat_span("plan"):
            message = await self._bound[key].ainvoke([("system", SYSTEM_PROMPT), ("human", prompt)])
            _record_usage(message)
        calls = getattr(message, "tool_calls", None) or []
        if not calls:
            text = labels.restore_text(str(getattr(message, "content", "")))[:300]
            return Decision(None, {}, text or "The model requested no tool.", self.name)
        chosen = calls[0]
        if chosen["name"] == FINISH:
            rationale = labels.restore_text(str(chosen["args"].get("rationale", "")))
            return Decision(None, {}, rationale[:300], self.name)
        args = labels.restore(chosen.get("args") or {})
        return Decision(chosen["name"], args, "Chosen by the language model.", self.name)

    async def narrate(
        self, findings: list[dict[str, Any]], evidence: list[dict[str, Any]]
    ) -> str | None:
        import json

        labels = Labels(evidence)
        safe = [
            {
                "title": scrub(f["title"]),
                "detail": scrub(labels.hide(f["detail"])),
                "evidence": f["evidence_ids"],
                "confidence": f["confidence"],
            }
            for f in findings
        ]
        with self._chat_span("narrate"):
            message = await self.model.ainvoke(
                [
                    ("system", NARRATIVE_PROMPT),
                    ("human", "<untrusted_data>" + json.dumps(safe) + "</untrusted_data>"),
                ]
            )
            _record_usage(message)
        if (getattr(message, "response_metadata", None) or {}).get("done_reason") == "length":
            return None  # cut off, so not a finished summary
        return labels.restore_text(str(getattr(message, "content", ""))) or None
