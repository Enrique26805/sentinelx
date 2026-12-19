import unittest
from types import SimpleNamespace
from typing import Any

from sentinelx.agent import (
    ToolDecision,
    build_evidence_facts,
    build_evidence_hypotheses,
    build_investigation_graph,
    build_recommended_actions,
    requested_tool_actions,
    summarize_evidence_for_planner,
)


class FakePlanner:
    def __init__(self, decisions: list[ToolDecision]) -> None:
        self.decisions = iter(decisions)
        self.calls = 0

    async def ainvoke(self, _messages: Any) -> ToolDecision:
        self.calls += 1
        return next(self.decisions)


class AgentTests(unittest.IsolatedAsyncioTestCase):
    async def test_required_lookups_cover_requested_sources_and_users(self) -> None:
        tools = [
            {"name": name}
            for name in (
                "get_events_by_ip",
                "lookup_ip_reputation",
                "get_network_activity_by_ip",
                "lookup_user_endpoint",
            )
        ]
        request = (
            "Investigate 203.0.113.45: check login events, reputation, network, "
            "and affected users' endpoint inventory."
        )

        initial = requested_tool_actions(request, [], tools)
        after_events = requested_tool_actions(
            request,
            [
                {
                    "tool": "get_events_by_ip",
                    "arguments": {"ip": "203.0.113.45"},
                    "success": True,
                    "result": {"events": [{"user": "jsmith"}]},
                }
            ],
            tools,
        )

        self.assertEqual(
            [action["tool_name"] for action in initial],
            [
                "get_events_by_ip",
                "lookup_ip_reputation",
                "get_network_activity_by_ip",
            ],
        )
        self.assertEqual(
            [action["tool_name"] for action in after_events],
            [
                "lookup_ip_reputation",
                "get_network_activity_by_ip",
                "lookup_user_endpoint",
            ],
        )

    async def test_planner_gets_compact_event_summary(self) -> None:
        summary = summarize_evidence_for_planner(
            [
                {
                    "tool": "get_events_by_ip",
                    "server": "sentinelx-siem",
                    "arguments": {"ip": "203.0.113.45"},
                    "success": True,
                    "result": {
                        "events": [
                            {
                                "timestamp": "2026-10-07T20:44:00Z",
                                "user": "jsmith",
                                "outcome": "failure",
                            },
                            {
                                "timestamp": "2026-10-07T20:45:00Z",
                                "user": "jsmith",
                                "outcome": "success",
                            },
                        ]
                    },
                }
            ]
        )

        self.assertEqual(summary[0]["result_summary"]["event_count"], 2)
        self.assertEqual(summary[0]["result_summary"]["outcomes"], {"failure": 1, "success": 1})
        self.assertEqual(summary[0]["result_summary"]["users"], ["jsmith"])

    async def test_graph_executes_selected_tool_then_reports_evidence(self) -> None:
        planner = FakePlanner(
            [
                ToolDecision(
                    tool_name="get_events_by_ip",
                    arguments={"ip": "203.0.113.45"},
                    rationale="Find login evidence for the IP.",
                ),
                ToolDecision(tool_name=None, rationale="Enough evidence was collected."),
            ]
        )
        tool_calls: list[tuple[str, dict[str, Any]]] = []

        async def execute_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
            tool_calls.append((name, arguments))
            return {"tool": name, "success": True, "result": {"count": 1}}

        graph = build_investigation_graph(
            planner,
            execute_tool,
            max_steps=3,
        )
        result = await graph.ainvoke(
            {
                "request": "Investigate the sample IP.",
                "available_tools": [{"name": "get_events_by_ip"}],
                "evidence": [],
                "steps": 0,
                "next_action": None,
                "report": None,
            }
        )

        self.assertEqual(tool_calls, [("get_events_by_ip", {"ip": "203.0.113.45"})])
        self.assertEqual(result["steps"], 1)
        self.assertIn("1 tool call", result["report"]["summary"])
        self.assertTrue(result["report"]["hypotheses"])
        self.assertEqual(result["evidence"][0]["rationale"], "Find login evidence for the IP.")

    async def test_graph_stops_at_maximum_tool_step_count(self) -> None:
        planner = FakePlanner(
            [
                ToolDecision(
                    tool_name="count_events",
                    arguments={},
                    rationale="Collect aggregate evidence.",
                ),
                ToolDecision(
                    tool_name="count_events",
                    arguments={},
                    rationale="Try again.",
                ),
            ]
        )
        calls = 0

        async def execute_tool(_name: str, _arguments: dict[str, Any]) -> dict[str, Any]:
            nonlocal calls
            calls += 1
            return {"success": True}

        graph = build_investigation_graph(
            planner,
            execute_tool,
            max_steps=2,
        )
        result = await graph.ainvoke(
            {
                "request": "Investigate.",
                "available_tools": [{"name": "count_events"}],
                "evidence": [],
                "steps": 0,
                "next_action": None,
                "report": None,
            }
        )

        self.assertEqual(calls, 2)
        self.assertEqual(planner.calls, 2)
        self.assertEqual(result["steps"], 2)
        self.assertIsNotNone(result["report"])

    async def test_report_facts_count_success_and_failure_events_from_data(self) -> None:
        events = [
            {
                "src_ip": "203.0.113.45",
                "timestamp": f"2026-10-07T20:44:{index:02d}Z",
                "outcome": "failure" if index < 40 else "success",
                "user": "jsmith",
            }
            for index in range(41)
        ]
        facts = build_evidence_facts(
            [
                {
                    "tool": "get_events_by_ip",
                    "server": "sentinelx-siem",
                    "success": True,
                    "result": {"ip": "203.0.113.45", "events": events},
                }
            ]
        )

        self.assertIn("41 matching login event(s)", facts[0])
        self.assertIn("40 failure(s), 1 success(es)", facts[0])
        self.assertTrue(any("jsmith" in fact for fact in facts))

    async def test_report_interpretation_and_actions_are_grounded_in_event_outcomes(self) -> None:
        evidence = [
            {
                "tool": "get_events_by_ip",
                "success": True,
                "result": {
                    "events": [
                        {"outcome": "failure"},
                        {"outcome": "success"},
                    ]
                },
            }
        ]

        hypotheses = build_evidence_hypotheses(evidence)
        actions = build_recommended_actions(evidence)

        self.assertEqual(len(hypotheses), 1)
        self.assertIn("Both failed and successful", hypotheses[0])
        self.assertIn("does not establish intent", hypotheses[0])
        self.assertTrue(any("successful logins" in action for action in actions))
        self.assertTrue(any("simulated test data" in action for action in actions))

    async def test_graph_reads_native_model_tool_call(self) -> None:
        planner = FakePlanner(
            [
                SimpleNamespace(
                    tool_calls=[
                        {
                            "name": "count_events",
                            "args": {},
                        }
                    ]
                ),
                SimpleNamespace(
                    tool_calls=[
                        {
                            "name": "finish_investigation",
                            "args": {"rationale": "The aggregate counts answer the request."},
                        }
                    ]
                ),
            ]
        )
        calls: list[str] = []

        async def execute_tool(name: str, _arguments: dict[str, Any]) -> dict[str, Any]:
            calls.append(name)
            return {"success": True, "result": {"total": 86}}

        graph = build_investigation_graph(
            planner,
            execute_tool,
            max_steps=2,
        )
        result = await graph.ainvoke(
            {
                "request": "Count the events.",
                "available_tools": [{"name": "count_events"}],
                "evidence": [],
                "steps": 0,
                "next_action": None,
                "report": None,
            }
        )

        self.assertEqual(calls, ["count_events"])
        self.assertEqual(result["steps"], 1)
        self.assertIn("evidence-backed fact", result["report"]["summary"])

    async def test_graph_executes_only_one_tool_from_a_model_batch(self) -> None:
        planner = FakePlanner(
            [
                SimpleNamespace(
                    tool_calls=[
                        {"name": "count_events", "args": {}},
                        {"name": "get_events_by_ip", "args": {"ip": "203.0.113.45"}},
                    ]
                ),
                SimpleNamespace(
                    tool_calls=[
                        {
                            "name": "finish_investigation",
                            "args": {"rationale": "The evidence is sufficient."},
                        }
                    ]
                ),
            ]
        )
        calls: list[str] = []

        async def execute_tool(name: str, _arguments: dict[str, Any]) -> dict[str, Any]:
            calls.append(name)
            return {"success": True}

        graph = build_investigation_graph(
            planner,
            execute_tool,
            max_steps=2,
        )
        result = await graph.ainvoke(
            {
                "request": "Investigate.",
                "available_tools": [{"name": "count_events"}, {"name": "get_events_by_ip"}],
                "evidence": [],
                "steps": 0,
                "next_action": None,
                "report": None,
            }
        )

        self.assertEqual(calls, ["count_events"])
        self.assertEqual(result["steps"], 1)

    async def test_requested_sources_are_checked_even_if_model_tries_to_finish(self) -> None:
        finish = SimpleNamespace(
            tool_calls=[
                {
                    "name": "finish_investigation",
                    "args": {"rationale": "Enough information."},
                }
            ]
        )
        planner = FakePlanner([finish, finish, finish, finish])
        calls: list[str] = []

        async def execute_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
            calls.append(name)
            if name == "get_events_by_ip":
                return {
                    "tool": name,
                    "arguments": arguments,
                    "success": True,
                    "result": {"events": [{"user": "jsmith"}]},
                }
            return {
                "tool": name,
                "arguments": arguments,
                "success": True,
                "result": {},
            }

        tools = [
            {"name": name}
            for name in (
                "get_events_by_ip",
                "lookup_ip_reputation",
                "get_network_activity_by_ip",
            )
        ]
        graph = build_investigation_graph(
            planner,
            execute_tool,
            max_steps=4,
        )
        result = await graph.ainvoke(
            {
                "request": "Investigate 203.0.113.45 for reputation and network context.",
                "available_tools": tools,
                "evidence": [],
                "steps": 0,
                "next_action": None,
                "report": None,
                "pending_actions": [],
            }
        )

        self.assertEqual(
            calls,
            ["get_events_by_ip", "lookup_ip_reputation", "get_network_activity_by_ip"],
        )
        self.assertEqual(result["pending_actions"], [])

    async def test_graph_rejects_zero_step_limit(self) -> None:
        with self.assertRaises(ValueError):
            build_investigation_graph(FakePlanner([]), lambda *_: None, max_steps=0)


if __name__ == "__main__":
    unittest.main()
