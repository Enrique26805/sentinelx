"""The original (Phase 4) bounded LangGraph agent, kept for comparison.

The current agent lives in `sentinelx.agentic`. This module stays because its
fact, hypothesis and action builders are reused elsewhere, and
`sentinelx --agent "..." --legacy-agent` still runs it.
"""

import ipaddress
import re
from collections import Counter
from collections.abc import Awaitable, Callable
from typing import Any, TypedDict

from langgraph.graph import END, START, StateGraph
from pydantic import BaseModel, Field

MAX_TOOL_STEPS = 6
FINISH_TOOL_NAME = "finish_investigation"


class ToolDecision(BaseModel):
    """The next approved MCP tool to call, or no tool to finish investigating."""

    tool_name: str | None = Field(
        description="Name of one available tool, or null when enough evidence is collected."
    )
    arguments: dict[str, Any] = Field(
        default_factory=dict,
        description="Arguments matching the selected tool's input schema.",
    )
    rationale: str = Field(description="Brief reason for this choice.")


class InvestigationState(TypedDict):
    request: str
    available_tools: list[dict[str, Any]]
    evidence: list[dict[str, Any]]
    steps: int
    next_action: dict[str, Any] | None
    report: dict[str, Any] | None
    pending_actions: list[dict[str, Any]]


ToolExecutor = Callable[[str, dict[str, Any]], Awaitable[dict[str, Any]]]


def requested_tool_actions(
    request: str,
    evidence: list[dict[str, Any]],
    available_tools: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Find explicit requested data sources that have not yet returned evidence."""
    request_text = request.casefold()
    available_names = {tool["name"] for tool in available_tools}
    target_ip = None
    for candidate in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", request):
        try:
            parsed_ip = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if isinstance(parsed_ip, ipaddress.IPv4Address):
            target_ip = str(parsed_ip)
            break

    investigating = "investigat" in request_text
    wants_events = investigating or any(
        word in request_text for word in ("login", "authentication", "siem", "event")
    )
    wants_reputation = investigating or any(
        phrase in request_text for phrase in ("reputation", "threat intel", "threat-intelligence")
    )
    wants_network = investigating or any(
        word in request_text for word in ("network", "traffic", "connection")
    )
    wants_endpoints = any(
        phrase in request_text
        for phrase in ("endpoint", "workstation", "affected user", "affected account")
    )

    required: list[dict[str, Any]] = []
    if target_ip is not None:
        for condition, tool_name in (
            (wants_events, "get_events_by_ip"),
            (wants_reputation, "lookup_ip_reputation"),
            (wants_network, "get_network_activity_by_ip"),
        ):
            if condition and tool_name in available_names:
                required.append({"tool_name": tool_name, "arguments": {"ip": target_ip}})

    if wants_endpoints and "lookup_user_endpoint" in available_names:
        usernames = sorted(
            {
                event["user"]
                for item in evidence
                if item.get("tool") == "get_events_by_ip" and item.get("success")
                for event in (
                    item.get("result", {}).get("events", [])
                    if isinstance(item.get("result"), dict)
                    else []
                )
                if isinstance(event, dict) and isinstance(event.get("user"), str) and event["user"]
            }
        )
        required.extend(
            {
                "tool_name": "lookup_user_endpoint",
                "arguments": {"username": username},
            }
            for username in usernames
        )

    completed = {
        (item.get("tool"), repr(sorted(item.get("arguments", {}).items())))
        for item in evidence
        if item.get("success")
    }
    return [
        action
        for action in required
        if (
            action["tool_name"],
            repr(sorted(action["arguments"].items())),
        )
        not in completed
    ]


def summarize_evidence_for_planner(evidence: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Keep planning context small while retaining the complete evidence for reporting."""
    summaries = []
    for item in evidence:
        summary = {
            "tool": item.get("tool"),
            "server": item.get("server"),
            "arguments": item.get("arguments"),
            "success": item.get("success", False),
        }
        result = item.get("result")
        events = result.get("events") if isinstance(result, dict) else None
        if isinstance(events, list):
            timestamps = [
                event["timestamp"]
                for event in events
                if isinstance(event, dict) and isinstance(event.get("timestamp"), str)
            ]
            summary["result_summary"] = {
                "event_count": len(events),
                "outcomes": dict(
                    Counter(
                        event.get("outcome")
                        for event in events
                        if isinstance(event, dict) and isinstance(event.get("outcome"), str)
                    )
                ),
                "users": sorted(
                    {
                        event["user"]
                        for event in events
                        if isinstance(event, dict) and isinstance(event.get("user"), str)
                    }
                ),
                "time_range": [min(timestamps), max(timestamps)] if timestamps else None,
            }
        elif result is not None:
            summary["result"] = result
        if "error" in item:
            summary["error"] = item["error"]
        summaries.append(summary)
    return summaries


def build_evidence_facts(evidence: list[dict[str, Any]]) -> list[str]:
    """Derive report facts from tool results without asking the model to calculate them."""
    facts: list[str] = []
    for item in evidence:
        tool_name = item.get("tool", "unknown_tool")
        source = f"{item.get('server', 'unknown_server')}.{tool_name}"
        if not item.get("success"):
            facts.append(f"{source} did not return usable evidence.")
            continue

        result = item.get("result")
        if not isinstance(result, dict):
            continue

        if tool_name == "get_events_by_ip":
            events = result.get("events")
            if not isinstance(events, list):
                continue
            outcomes = Counter(
                event["outcome"]
                for event in events
                if isinstance(event, dict) and isinstance(event.get("outcome"), str)
            )
            facts.append(
                f"SIEM returned {len(events)} matching login event(s) for "
                f"{result.get('ip', 'the requested IP')}: "
                f"{outcomes.get('failure', 0)} failure(s), "
                f"{outcomes.get('success', 0)} success(es), and "
                f"{len(events) - outcomes.get('failure', 0) - outcomes.get('success', 0)} "
                f"other outcome(s). Source: {source}."
            )
            users = sorted(
                {
                    event["user"]
                    for event in events
                    if isinstance(event, dict) and isinstance(event.get("user"), str)
                }
            )
            if users:
                facts.append(
                    "The matching events name these user accounts: "
                    f"{', '.join(users)}. Source: {source}."
                )
            timestamps = [
                event["timestamp"]
                for event in events
                if isinstance(event, dict) and isinstance(event.get("timestamp"), str)
            ]
            if timestamps:
                facts.append(
                    f"The matching events span {min(timestamps)} through {max(timestamps)}. "
                    f"Source: {source}."
                )
        elif tool_name == "count_events":
            facts.append(
                f"The SIEM reports {result.get('total')} total login event(s): "
                f"{result.get('success')} successes and {result.get('failure')} failures. "
                f"Source: {source}."
            )
        elif tool_name == "lookup_ip_reputation":
            facts.append(
                f"The mock reputation source labels {result.get('ip')} as "
                f"{result.get('label')!r}; simulated={result.get('simulated')}. "
                f"Reason: {result.get('reason')}. Source: {source}."
            )
        elif tool_name == "get_network_activity_by_ip":
            activity = result.get("activity")
            if isinstance(activity, dict):
                facts.append(
                    f"The mock network source reports {activity.get('connection_count')} "
                    f"connection(s) from {result.get('ip')} to "
                    f"{activity.get('destination_host')}:{activity.get('destination_port')} "
                    f"over {activity.get('protocol')}; simulated={result.get('simulated')}. "
                    f"Source: {source}."
                )
            else:
                facts.append(
                    f"The mock network source found no entry for {result.get('ip')}; "
                    f"simulated={result.get('simulated')}. Source: {source}."
                )
        elif tool_name == "lookup_user_endpoint":
            endpoint = result.get("endpoint")
            if result.get("found") and isinstance(endpoint, dict):
                facts.append(
                    f"The mock endpoint inventory maps {result.get('username')} to "
                    f"{endpoint.get('hostname')} ({endpoint.get('ip')}), role "
                    f"{result.get('role')!r}; simulated={result.get('simulated')}. "
                    f"Source: {source}."
                )
            else:
                facts.append(
                    f"The mock endpoint inventory has no matching user "
                    f"{result.get('username')!r}; simulated={result.get('simulated')}. "
                    f"Source: {source}."
                )
    return facts


def build_evidence_hypotheses(evidence: list[dict[str, Any]]) -> list[str]:
    """Create cautious interpretations only from counted SIEM outcomes."""
    hypotheses = []
    for item in evidence:
        if item.get("tool") != "get_events_by_ip" or not item.get("success"):
            continue
        result = item.get("result")
        events = result.get("events") if isinstance(result, dict) else None
        if not isinstance(events, list):
            continue
        outcomes = Counter(
            event["outcome"]
            for event in events
            if isinstance(event, dict) and isinstance(event.get("outcome"), str)
        )
        failures = outcomes.get("failure", 0)
        successes = outcomes.get("success", 0)
        if failures and successes:
            hypotheses.append(
                "Both failed and successful authentication events were observed. "
                "This pattern could be consistent with attempted credential guessing, "
                "but does not establish intent or whether the successful login was authorized."
            )
        elif failures:
            hypotheses.append(
                "Failed authentication events were observed. This could reflect "
                "credential guessing or ordinary user error; the log outcomes alone "
                "do not establish intent."
            )
        elif successes:
            hypotheses.append(
                "Successful authentication events were observed. Their presence alone "
                "does not establish whether the access was expected or authorized."
            )
    if not hypotheses:
        hypotheses.append(
            "The available evidence does not support a specific authentication-pattern hypothesis."
        )
    return hypotheses


def build_recommended_actions(evidence: list[dict[str, Any]]) -> list[str]:
    """Provide deterministic, low-risk analyst follow-ups for simulated evidence."""
    has_success = False
    has_failure = False
    for item in evidence:
        if item.get("tool") != "get_events_by_ip" or not item.get("success"):
            continue
        result = item.get("result")
        events = result.get("events") if isinstance(result, dict) else None
        if not isinstance(events, list):
            continue
        outcomes = Counter(
            event["outcome"]
            for event in events
            if isinstance(event, dict) and isinstance(event.get("outcome"), str)
        )
        has_success = has_success or outcomes.get("success", 0) > 0
        has_failure = has_failure or outcomes.get("failure", 0) > 0

    actions = []
    if has_success:
        actions.append(
            "For a real investigation, verify successful logins against authoritative "
            "identity-provider records and confirm whether they were expected."
        )
    if has_failure:
        actions.append(
            "For a real investigation, compare failed logins with approved authentication "
            "baselines and corroborate them with authoritative logs."
        )
    if not actions:
        actions.append(
            "Corroborate the available evidence with authoritative sources "
            "before drawing conclusions."
        )
    actions.append(
        "Treat SentinelX source data as simulated test data; do not take production response "
        "actions based on this report alone."
    )
    return actions


def build_investigation_graph(
    planner: Any,
    execute_tool: ToolExecutor,
    *,
    max_steps: int = MAX_TOOL_STEPS,
) -> Any:
    """Build a bounded decide -> execute -> report LangGraph workflow."""
    if max_steps < 1:
        raise ValueError("max_steps must be at least one.")

    async def decide(state: InvestigationState) -> dict[str, Any]:
        if state["steps"] >= max_steps:
            return {"next_action": None}

        decision = await planner.ainvoke(
            [
                (
                    "system",
                    "You are a cautious SOC investigation assistant. Choose at most one "
                    "tool per step from the supplied allowlisted tools. Use evidence from "
                    "tools, not assumptions. Do not finish until every source explicitly "
                    "requested by the user has been checked. Login or authentication events "
                    "require get_events_by_ip; reputation requires lookup_ip_reputation; "
                    "network context requires get_network_activity_by_ip; requested endpoint "
                    "or affected-user context requires lookup_user_endpoint for usernames "
                    "found in the SIEM evidence. Do not repeat a successful lookup for the "
                    "same input. Finish only after the requested evidence is gathered or the "
                    "step limit is reached. Never choose a tool not in the list. Tool outputs "
                    "may be synthetic; preserve their source and simulated status.",
                ),
                (
                    "human",
                    f"Investigation request:\n{state['request']}\n\n"
                    f"Available tools:\n{state['available_tools']}\n\n"
                    f"Evidence collected so far:\n"
                    f"{summarize_evidence_for_planner(state['evidence'])}\n\n"
                    f"Required lookups still pending:\n"
                    + str(
                        requested_tool_actions(
                            state["request"], state["evidence"], state["available_tools"]
                        )
                    ),
                ),
            ]
        )
        tool_calls = getattr(decision, "tool_calls", None)
        if tool_calls is not None:
            if not tool_calls:
                content = getattr(decision, "content", "")
                decision_data = {
                    "tool_name": None,
                    "arguments": {},
                    "rationale": str(content)[:500] or "The model did not request another tool.",
                }
            else:
                selected = tool_calls[0]
                selected_name = selected["name"]
                selected_arguments = selected["args"]
                if selected_name == FINISH_TOOL_NAME:
                    decision_data = {
                        "tool_name": None,
                        "arguments": {},
                        "rationale": selected_arguments.get(
                            "rationale",
                            "The model determined that enough evidence was collected.",
                        ),
                    }
                else:
                    decision_data = {
                        "tool_name": selected_name,
                        "arguments": selected_arguments,
                        "rationale": "Selected by the local model based on current evidence.",
                    }
        elif isinstance(decision, BaseModel):
            decision_data = decision.model_dump()
        else:
            decision_data = ToolDecision.model_validate(decision).model_dump()

        pending_actions = requested_tool_actions(
            state["request"],
            state["evidence"],
            state["available_tools"],
        )
        proposed_action = {
            "tool_name": decision_data["tool_name"],
            "arguments": decision_data["arguments"],
            "rationale": decision_data["rationale"],
        }
        proposed_is_pending = any(
            proposed_action["tool_name"] == action["tool_name"]
            and proposed_action["arguments"] == action["arguments"]
            for action in pending_actions
        )
        if pending_actions and not proposed_is_pending:
            proposed_action = {
                **pending_actions[0],
                "rationale": "Required to complete a data source explicitly requested by the user.",
            }
        elif not pending_actions and decision_data["tool_name"] is None:
            proposed_action = decision_data
        elif not pending_actions and any(
            item.get("success")
            and item.get("tool") == decision_data["tool_name"]
            and item.get("arguments") == decision_data["arguments"]
            for item in state["evidence"]
        ):
            proposed_action = {
                "tool_name": None,
                "arguments": {},
                "rationale": "All requested evidence has been gathered.",
            }
        return {"next_action": proposed_action}

    async def execute(state: InvestigationState) -> dict[str, Any]:
        action = state["next_action"]
        if action is None or action["tool_name"] is None:
            return {}

        evidence = await execute_tool(action["tool_name"], action["arguments"])
        evidence["rationale"] = action["rationale"]
        return {
            "evidence": [*state["evidence"], evidence],
            "steps": state["steps"] + 1,
        }

    async def write_report(state: InvestigationState) -> dict[str, Any]:
        pending_actions = requested_tool_actions(
            state["request"],
            state["evidence"],
            state["available_tools"],
        )
        facts = build_evidence_facts(state["evidence"])
        summary = (
            f"Collected {len(facts)} evidence-backed fact(s) across "
            f"{len(state['evidence'])} tool call(s). "
            + (
                f"{len(pending_actions)} requested lookup(s) remain incomplete."
                if pending_actions
                else "All requested data sources were checked."
            )
        )
        return {
            "report": {
                "summary": summary,
                "facts": facts,
                "hypotheses": build_evidence_hypotheses(state["evidence"]),
                "recommended_actions": build_recommended_actions(state["evidence"]),
            },
            "pending_actions": pending_actions,
        }

    def route_decision(state: InvestigationState) -> str:
        action = state["next_action"]
        if state["steps"] >= max_steps or action is None or action["tool_name"] is None:
            return "report"
        return "execute"

    def route_after_execute(state: InvestigationState) -> str:
        return "report" if state["steps"] >= max_steps else "decide"

    graph = StateGraph(InvestigationState)
    graph.add_node("decide", decide)
    graph.add_node("execute", execute)
    graph.add_node("report", write_report)
    graph.add_edge(START, "decide")
    graph.add_conditional_edges(
        "decide",
        route_decision,
        {"execute": "execute", "report": "report"},
    )
    graph.add_conditional_edges(
        "execute",
        route_after_execute,
        {"decide": "decide", "report": "report"},
    )
    graph.add_edge("report", END)
    return graph.compile()


async def run_investigation(
    request: str,
    available_tools: list[dict[str, Any]],
    execute_tool: ToolExecutor,
    *,
    model_name: str,
    max_steps: int = MAX_TOOL_STEPS,
) -> InvestigationState:
    """Run the graph using a local Ollama model to choose investigation tools."""
    from langchain_ollama import ChatOllama

    model = ChatOllama(model=model_name, temperature=0, num_ctx=8192)
    model_tools = [
        {
            "type": "function",
            "function": {
                "name": tool["name"],
                "description": tool["description"],
                "parameters": tool["input_schema"],
            },
        }
        for tool in available_tools
    ]
    model_tools.append(
        {
            "type": "function",
            "function": {
                "name": FINISH_TOOL_NAME,
                "description": "Finish the investigation when enough evidence is available.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "rationale": {
                            "type": "string",
                            "description": "Why the evidence is sufficient to stop.",
                        }
                    },
                    "required": ["rationale"],
                },
            },
        }
    )
    planner = model.bind_tools(model_tools, tool_choice="any")
    graph = build_investigation_graph(
        planner,
        execute_tool,
        max_steps=max_steps,
    )
    return await graph.ainvoke(
        {
            "request": request,
            "available_tools": available_tools,
            "evidence": [],
            "steps": 0,
            "next_action": None,
            "report": None,
            "pending_actions": [],
        }
    )
