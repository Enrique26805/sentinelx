"""The SentinelX agent as a LangGraph workflow.

    START -> intake -> plan --(tool chosen)--> act -> plan ...
                         |
                         +--(finish / budget)--> assess -> approve -> report -> END

intake   pulls indicators out of the analyst's request (no indicators: stop).
plan     asks the planner for one read-only tool call, then *validates* it:
         the tool must be on the agent's allowlist, the arguments must match
         its schema, and it must not repeat a successful call. Three invalid
         proposals in a row end its turn. If the planner stops while the
         deterministic playbook still has checks to do, the playbook does them:
         text in a log may have talked the model into stopping.
act      runs the call through the tool caller with the `agent` role, so even
         a bypassed check is refused by the MCP client's policy.
assess   applies SentinelX's deterministic rules to the evidence the agent
         collected: findings, score, verdict, timeline, ATT&CK, actions. The
         model never decides the verdict. It then retrieves cited background
         reading (RAG) for the techniques found, kept apart from evidence.
approve  a human-in-the-loop checkpoint. With approval_mode="interrupt" the
         graph pauses (LangGraph interrupt) and waits for a person's decision
         on each proposed action. With "defer" every action stays pending for
         the API's approval screen. Nothing is ever executed by the agent.
report   writes the narrative (from the LLM if it passes the grounding check,
         otherwise the deterministic one) and the replay trace. A model's
         summary always follows SentinelX's own verdict.

The loop is bounded by max_tool_calls, so the agent always terminates.
"""

import json
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any, TypedDict

from langgraph.checkpoint.memory import InMemorySaver
from langgraph.errors import GraphBubbleUp
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, interrupt
from opentelemetry.trace import get_current_span

from sentinelx import telemetry
from sentinelx.agentic.grounding import check, deterministic_narrative, verdict_line
from sentinelx.agentic.planners import HeuristicPlanner, PlanningContext, call_key
from sentinelx.investigation.engine import (
    ARGUMENT_ENTITIES,
    Investigator,
    _records,
    retrieve_references,
    summarise,
)
from sentinelx.investigation.iocs import extract, valid_username
from sentinelx.investigation.models import Entity, Evidence, InvestigationResult, utc_now
from sentinelx.mcp_client.manager import SchemaError, validate_arguments

ToolCaller = Callable[[str, dict[str, Any]], Awaitable[dict[str, Any]]]
MAX_TOOL_CALLS = 30
MAX_INVALID = 3


class AgentState(TypedDict, total=False):
    request: str
    seeds: list[dict[str, Any]]
    evidence: list[dict[str, Any]]
    raw_results: dict[str, dict[str, Any]]
    trace: list[dict[str, Any]]
    next_call: dict[str, Any] | None
    invalid_in_a_row: int
    finish_reason: str | None
    handed_over: str | None  # why the playbook took over from the planner
    assessment: dict[str, Any] | None
    decisions: dict[str, str]
    narrative: str
    grounding: dict[str, Any]


@dataclass
class AgentRun:
    request: str
    planner: str
    status: str  # completed | awaiting_approval | no_indicators
    assessment: InvestigationResult | None
    narrative: str
    narrative_source: str
    grounding: dict[str, Any]
    trace: list[dict[str, Any]]
    decisions: dict[str, str] = field(default_factory=dict)
    finish_reason: str | None = None
    duration_s: float = 0.0
    thread_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "request": self.request,
            "planner": self.planner,
            "status": self.status,
            "finish_reason": self.finish_reason,
            "assessment": self.assessment.model_dump() if self.assessment else None,
            "narrative": self.narrative,
            "narrative_source": self.narrative_source,
            "grounding": self.grounding,
            "decisions": self.decisions,
            "trace": self.trace,
            "duration_s": self.duration_s,
        }


def _traced(name: str, node: Callable[[AgentState], Awaitable[dict[str, Any]]]):
    """Run a graph node inside its own span, `agent.<name>`.

    Nodes add their own attributes (the tool chosen, the verdict...) to the
    current span. LangGraph pauses for human approval by *raising* an
    interrupt; that is normal control flow, so it is recorded as an event,
    not as an error.
    """

    async def wrapper(state: AgentState) -> dict[str, Any]:
        with telemetry.tracer.start_as_current_span(
            f"agent.{name}", record_exception=False, set_status_on_exception=False
        ) as span:
            try:
                return await node(state)
            except GraphBubbleUp:
                span.add_event("agent.paused_for_approval")
                raise
            except Exception as error:
                span.record_exception(error)
                telemetry.mark_error(span, f"{type(error).__name__}: {error}")
                raise

    wrapper.__name__ = node.__name__
    return wrapper


def _leads(seeds: list[dict], evidence: list[dict]) -> list[dict[str, str]]:
    """Indicators seen in results that the agent has not looked up yet."""
    looked_up = {(s["type"], s["value"]) for s in seeds}
    for e in evidence:
        for key, kind in ARGUMENT_ENTITIES.items():
            if isinstance(e["arguments"].get(key), str):
                looked_up.add((kind, e["arguments"][key]))
    found: dict[tuple[str, str], dict[str, str]] = {}
    for e in evidence:
        if not e["success"]:
            continue
        text = json.dumps(e["data"], default=str)[:20000]
        for entity in extract(text):
            if entity.type == "user" and not valid_username(entity.value):
                continue
            if entity.key() not in looked_up:
                found.setdefault(entity.key(), {"type": entity.type, "value": entity.value})
        for row in (e["data"] or {}).get("events", []) if isinstance(e["data"], dict) else []:
            user = row.get("user") if isinstance(row, dict) else None
            if isinstance(user, str) and valid_username(user) and ("user", user) not in looked_up:
                found.setdefault(("user", user), {"type": "user", "value": user})
    return list(found.values())


def build_agent_graph(
    planner,
    call: ToolCaller,
    catalog: list[dict[str, Any]],
    *,
    host_map: dict[str, str] | None = None,
    max_tool_calls: int = MAX_TOOL_CALLS,
    approval_mode: str = "defer",
    progress: Callable[[str, dict[str, Any]], Awaitable[None]] | None = None,
    checkpointer: Any = None,
):
    if approval_mode not in ("defer", "interrupt"):
        raise ValueError("approval_mode must be 'defer' or 'interrupt'.")
    host_map = host_map or {}
    playbook = HeuristicPlanner()
    tools = {t["name"]: t for t in catalog}

    async def emit(kind: str, payload: dict[str, Any]) -> None:
        if progress is not None:
            await progress(kind, payload)

    def context_for(state: AgentState) -> PlanningContext:
        evidence = state["evidence"]
        return PlanningContext(
            request=state["request"],
            seeds=[Entity(**s) for s in state["seeds"]],
            evidence=evidence,
            raw_results=state["raw_results"],
            catalog=catalog,
            remaining_calls=max_tool_calls - len(evidence),
            host_map=host_map,
            leads=_leads(state["seeds"], evidence),
        )

    async def stop(state: AgentState, reason: str) -> dict[str, Any]:
        """End the loop, unless the playbook still has checks and may take over."""
        if state.get("handed_over") or isinstance(planner, HeuristicPlanner):
            return {"finish_reason": state.get("handed_over") or reason}
        if (await playbook.suggest(context_for(state))).tool is None:
            return {"finish_reason": reason}
        return {"finish_reason": None, "handed_over": reason, "invalid_in_a_row": 0}

    async def intake(state: AgentState) -> dict[str, Any]:
        seeds = [e.model_dump() for e in extract(state["request"])]
        await emit("started", {"seeds": seeds, "planner": planner.name})
        update: dict[str, Any] = {
            "seeds": seeds,
            "evidence": [],
            "raw_results": {},
            "trace": [],
            "invalid_in_a_row": 0,
            "next_call": None,
            "decisions": {},
        }
        if not seeds:
            update["finish_reason"] = "no_indicators"
        get_current_span().set_attribute("sentinelx.agent.seeds", len(seeds))
        return update

    async def plan(state: AgentState) -> dict[str, Any]:
        context = context_for(state)
        if context.remaining_calls <= 0:
            return {"next_call": None, "finish_reason": "tool_budget_reached"}
        active = playbook if state.get("handed_over") else planner
        started = time.perf_counter()
        decision = await active.decide(context)
        step = {
            "step": len(state["trace"]) + 1,
            "planner": decision.planner or active.name,
            "tool": decision.tool,
            "arguments": decision.arguments,
            "rationale": decision.rationale,
            "planning_ms": round((time.perf_counter() - started) * 1000, 1),
        }
        span = get_current_span()
        span.set_attributes(
            {
                "sentinelx.agent.step": step["step"],
                "sentinelx.agent.planner": step["planner"],
                "sentinelx.agent.proposed_tool": decision.tool or "finish",
            }
        )
        if decision.tool is None:
            step["outcome"] = "finish"
            span.set_attribute("sentinelx.agent.outcome", "finish")
            await emit("decision", step)
            return {
                "next_call": None,
                **await stop(state, "planner_finished"),
                "trace": [*state["trace"], step],
            }
        problem = None
        if decision.tool not in tools:
            problem = f"{decision.tool!r} is not an allowed tool for the agent."
        elif call_key(decision.tool, decision.arguments) in state["raw_results"] and state[
            "raw_results"
        ][call_key(decision.tool, decision.arguments)].get("success"):
            problem = "This exact call already succeeded."
        else:
            try:
                validate_arguments(decision.arguments, tools[decision.tool]["input_schema"])
            except SchemaError as error:
                problem = str(error)
        if problem:
            step["outcome"] = f"rejected: {problem}"
            span.set_attributes(
                {"sentinelx.agent.outcome": "rejected", "sentinelx.agent.problem": problem}
            )
            invalid = state["invalid_in_a_row"] + 1
            await emit("decision", step)
            ending = (
                await stop(state, "too_many_invalid_proposals") if invalid >= MAX_INVALID else {}
            )
            return {
                "next_call": None,
                "invalid_in_a_row": invalid,
                **ending,
                "trace": [*state["trace"], step],
            }
        step["outcome"] = "accepted"
        span.set_attribute("sentinelx.agent.outcome", "accepted")
        await emit("decision", step)
        return {
            "next_call": {"tool": decision.tool, "arguments": decision.arguments},
            "invalid_in_a_row": 0,
            "trace": [*state["trace"], step],
        }

    async def act(state: AgentState) -> dict[str, Any]:
        tool, arguments = state["next_call"]["tool"], state["next_call"]["arguments"]
        raw = await call(tool, arguments)
        success = bool(raw.get("success"))
        evidence = Evidence(
            id=f"E{len(state['evidence']) + 1:03d}",
            source_server=raw.get("server") or "unknown",
            tool=tool,
            arguments=arguments,
            success=success,
            summary="",
            data=raw.get("result") if success else None,
            error=None if success else str(raw.get("error") or "unknown error"),
            duration_ms=float(raw.get("duration_ms") or 0.0),
        )
        evidence.summary = summarise(evidence)
        evidence.record_ids, evidence.observed_from, evidence.observed_to = _records(evidence)
        row = evidence.model_dump()
        get_current_span().set_attributes(
            {
                "gen_ai.tool.name": tool,
                "sentinelx.evidence.id": row["id"],
                "sentinelx.evidence.success": success,
            }
        )
        await emit(
            "evidence",
            {
                "id": row["id"],
                "tool": tool,
                "server": row["source_server"],
                "success": success,
                "summary": row["summary"],
            },
        )
        trace = list(state["trace"])
        trace[-1] = {**trace[-1], "evidence_id": row["id"], "success": success}
        return {
            "evidence": [*state["evidence"], row],
            "raw_results": {**state["raw_results"], call_key(tool, arguments): raw},
            "next_call": None,
            "trace": trace,
        }

    async def assess(state: AgentState) -> dict[str, Any]:
        limitations = []
        if state.get("finish_reason") == "tool_budget_reached":
            limitations.append(f"The agent stopped at its limit of {max_tool_calls} tool calls.")
        if state.get("finish_reason") == "too_many_invalid_proposals":
            limitations.append("The planner made repeated invalid proposals and was stopped.")
        if state.get("handed_over"):
            extra = sum(
                1 for s in state["trace"] if s["planner"] == playbook.name and "evidence_id" in s
            )
            limitations.append(
                "The AI planner stopped while playbook checks were left. "
                f"SentinelX's playbook then made {extra} more tool call(s)."
            )
        left = await playbook.suggest(context_for(state))
        result = Investigator.assess(
            [Entity(**s) for s in state["seeds"]],
            [Evidence(**e) for e in state["evidence"]],
            host_map=host_map,
            limitations=limitations,
            unfinished=left.tool is not None,
        )
        result.references = await retrieve_references(call, result)
        get_current_span().set_attributes(
            {
                "sentinelx.verdict": result.verdict,
                "sentinelx.severity": result.severity,
                "sentinelx.score": result.score,
                "sentinelx.findings": len(result.findings),
            }
        )
        await emit(
            "assessed",
            {"verdict": result.verdict, "severity": result.severity, "score": result.score},
        )
        return {"assessment": result.model_dump()}

    async def approve(state: AgentState) -> dict[str, Any]:
        actions = state["assessment"]["recommended_actions"]
        if not actions:
            return {"decisions": {}}
        keys = [f"{a['action']}:{a['target']}" for a in actions]
        if approval_mode == "defer":
            return {"decisions": dict.fromkeys(keys, "pending")}
        answer = interrupt(
            {
                "question": "Approve these response actions? SentinelX will only record them.",
                "actions": [{**a, "key": k} for a, k in zip(actions, keys, strict=True)],
            }
        )
        decisions = {}
        for k in keys:
            value = (answer or {}).get(k, "pending")
            decisions[k] = value if value in ("approved", "rejected") else "pending"
        return {"decisions": decisions}

    async def report(state: AgentState) -> dict[str, Any]:
        assessment = state["assessment"]
        findings = assessment["findings"]
        techniques = [t["id"] for t in assessment["techniques"]]
        narrative, source, grounding = deterministic_narrative(findings), "deterministic", {}
        llm_text = await planner.narrate(findings, state["evidence"]) if findings else None
        if llm_text:
            result = check(llm_text, state["evidence"], techniques, findings, assessment["verdict"])
            grounding = {"llm": result.to_dict()}
            if result.ok:
                narrative, source = llm_text, "llm"
        final = check(narrative, state["evidence"], techniques, findings)
        grounding["final"] = final.to_dict()
        get_current_span().set_attributes(
            {"sentinelx.narrative.source": source, "sentinelx.narrative.grounded": final.ok}
        )
        if source == "llm":
            narrative = verdict_line(assessment["verdict"], assessment["severity"]) + narrative
        await emit("concluded", {"verdict": assessment["verdict"], "narrative_source": source})
        return {"narrative": narrative, "grounding": {**grounding, "source": source}}

    def after_intake(state: AgentState) -> str:
        return "end" if state.get("finish_reason") == "no_indicators" else "plan"

    def after_plan(state: AgentState) -> str:
        if state.get("next_call"):
            return "act"
        return "assess" if state.get("finish_reason") else "plan"

    graph = StateGraph(AgentState)
    graph.add_node("intake", _traced("intake", intake))
    graph.add_node("plan", _traced("plan", plan))
    graph.add_node("act", _traced("act", act))
    graph.add_node("assess", _traced("assess", assess))
    graph.add_node("approve", _traced("approve", approve))
    graph.add_node("report", _traced("report", report))
    graph.add_edge(START, "intake")
    graph.add_conditional_edges("intake", after_intake, {"plan": "plan", "end": END})
    graph.add_conditional_edges(
        "plan", after_plan, {"act": "act", "assess": "assess", "plan": "plan"}
    )
    graph.add_edge("act", "plan")
    graph.add_edge("assess", "approve")
    graph.add_edge("approve", "report")
    graph.add_edge("report", END)
    if approval_mode == "interrupt":
        return graph.compile(checkpointer=checkpointer or InMemorySaver())
    return graph.compile()


def _to_run(state: dict[str, Any], planner_name: str, started: float, thread_id=None) -> AgentRun:
    assessment = state.get("assessment")
    if state.get("finish_reason") == "no_indicators":
        status = "no_indicators"
    elif "__interrupt__" in state:
        status = "awaiting_approval"
    else:
        status = "completed"
    return AgentRun(
        request=state["request"],
        planner=planner_name,
        status=status,
        assessment=InvestigationResult(**assessment) if assessment else None,
        narrative=state.get("narrative", ""),
        narrative_source=state.get("grounding", {}).get("source", "none"),
        grounding=state.get("grounding", {}),
        trace=state.get("trace", []),
        decisions=state.get("decisions", {}),
        finish_reason=state.get("finish_reason"),
        duration_s=round(time.perf_counter() - started, 2),
        thread_id=thread_id,
    )


async def run_agent(
    request: str,
    call: ToolCaller,
    catalog: list[dict[str, Any]],
    *,
    planner=None,
    host_map: dict[str, str] | None = None,
    max_tool_calls: int = MAX_TOOL_CALLS,
    approval_mode: str = "defer",
    approver: Callable[[dict[str, Any]], Awaitable[dict[str, str]]] | None = None,
    progress=None,
) -> AgentRun:
    """Run the agent to completion.

    With approval_mode="interrupt", `approver` is called with the interrupt
    payload and must return {action_key: "approved" | "rejected"}; the graph is
    then resumed from its checkpoint. Without an approver the run stops in
    status "awaiting_approval".
    """
    planner = planner or HeuristicPlanner()
    with telemetry.tracer.start_as_current_span(
        "agent.run",
        attributes={
            "sentinelx.agent.planner": planner.name,
            "sentinelx.agent.approval_mode": approval_mode,
            "sentinelx.agent.max_tool_calls": max_tool_calls,
        },
    ) as span:
        run = await _run_agent(
            request,
            call,
            catalog,
            planner=planner,
            host_map=host_map,
            max_tool_calls=max_tool_calls,
            approval_mode=approval_mode,
            approver=approver,
            progress=progress,
        )
        span.set_attributes(
            {
                "sentinelx.agent.status": run.status,
                "sentinelx.agent.finish_reason": run.finish_reason or "none",
                "sentinelx.agent.tool_calls": sum(1 for s in run.trace if "evidence_id" in s),
            }
        )
        if run.assessment is not None:
            span.set_attribute("sentinelx.verdict", run.assessment.verdict)
        return run


async def _run_agent(
    request: str,
    call: ToolCaller,
    catalog: list[dict[str, Any]],
    *,
    planner,
    host_map: dict[str, str] | None,
    max_tool_calls: int,
    approval_mode: str,
    approver,
    progress,
) -> AgentRun:
    started = time.perf_counter()
    graph = build_agent_graph(
        planner,
        call,
        catalog,
        host_map=host_map,
        max_tool_calls=max_tool_calls,
        approval_mode=approval_mode,
        progress=progress,
    )
    config = {"configurable": {"thread_id": f"agent-{utc_now()}"}, "recursion_limit": 500}
    state = await graph.ainvoke({"request": request}, config)
    if "__interrupt__" in state and approver is not None:
        payload = state["__interrupt__"][0].value
        answer = await approver(payload)
        state = await graph.ainvoke(Command(resume=answer), config)
    return _to_run(state, planner.name, started, config["configurable"]["thread_id"])
