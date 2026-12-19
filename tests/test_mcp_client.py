import asyncio
import json
import tempfile
import unittest
from pathlib import Path

from sentinelx.mcp_client import MCPConnectionManager, ToolPolicy
from sentinelx.mcp_client.audit import read_audit, redact, write_audit
from sentinelx.mcp_client.manager import SchemaError, validate_arguments
from sentinelx.mcp_client.registry import DEFAULT_SERVERS, ServerSpec


class PolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = ToolPolicy()

    def test_agent_reads_but_never_writes(self) -> None:
        self.assertTrue(self.policy.check("agent", "sentinelx-siem", "search_logs").allowed)
        self.assertFalse(
            self.policy.check("agent", "sentinelx-incident-response", "create_incident").allowed
        )
        self.assertFalse(
            self.policy.check(
                "agent", "sentinelx-incident-response", "request_response_approval"
            ).allowed
        )

    def test_response_requests_are_flagged_for_a_person(self) -> None:
        decision = self.policy.check(
            "workflow", "sentinelx-incident-response", "request_response_approval"
        )
        self.assertTrue(decision.allowed)
        self.assertTrue(decision.needs_human_approval)

    def test_unknown_tools_and_roles_are_denied(self) -> None:
        self.assertFalse(self.policy.check("admin", "sentinelx-siem", "delete_logs").allowed)
        self.assertFalse(self.policy.check("root", "sentinelx-siem", "search_logs").allowed)

    def test_every_registered_server_has_a_policy(self) -> None:
        for spec in DEFAULT_SERVERS:
            self.assertIn(spec.name, self.policy.tool_classes)


class SchemaTests(unittest.TestCase):
    schema = {
        "type": "object",
        "properties": {
            "ip": {"type": "string"},
            "limit": {"type": "integer"},
            "start": {"anyOf": [{"type": "string"}, {"type": "null"}]},
            "tags": {"type": "array", "items": {"type": "string"}},
        },
        "required": ["ip"],
    }

    def test_valid_arguments_pass(self) -> None:
        validate_arguments({"ip": "1.2.3.4", "limit": 5, "start": None, "tags": ["a"]}, self.schema)

    def test_invalid_arguments_fail(self) -> None:
        for bad in (
            {},
            {"ip": "1.2.3.4", "extra": 1},
            {"ip": 7},
            {"ip": "1.2.3.4", "limit": True},
            {"ip": "  "},
            {"ip": "1.2.3.4", "tags": [1]},
            "not an object",
        ):
            with self.assertRaises(SchemaError, msg=bad):
                validate_arguments(bad, self.schema)


class AuditTests(unittest.TestCase):
    def test_secrets_are_redacted_and_long_values_shortened(self) -> None:
        out = redact({"api_key": "abc", "nested": {"password": "x"}, "note": "y" * 600})
        self.assertEqual(out["api_key"], "[redacted]")
        self.assertEqual(out["nested"]["password"], "[redacted]")
        self.assertLess(len(out["note"]), 600)

    def test_audit_is_append_only_json_lines(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.jsonl"
            write_audit({"event": "a", "token": "secret"}, path)
            write_audit({"event": "b"}, path)
            rows = read_audit(path=path)
            self.assertEqual([r["event"] for r in rows], ["a", "b"])
            self.assertNotIn("secret", path.read_text())
            json.loads(path.read_text().splitlines()[0])


class LiveManagerTests(unittest.TestCase):
    """Starts the real MCP servers over stdio: the full protocol path."""

    def test_connects_discovers_routes_and_enforces_policy(self) -> None:
        async def scenario():
            async with MCPConnectionManager() as manager:
                health = {h["server"]: h for h in manager.health()}
                self.assertTrue(all(h["healthy"] for h in health.values()), health)
                self.assertEqual(sum(h["tools"] for h in health.values()), 41)
                ok = await manager.call("correlate_ip_activity", {"ip": "203.0.113.45"}, "agent")
                self.assertTrue(ok.success, ok.error)
                self.assertEqual(ok.result["users"]["jsmith"]["failure"], 40)
                denied = await manager.call(
                    "create_incident", {"title": "t", "summary": "s"}, "agent"
                )
                self.assertTrue(denied.denied)
                bad = await manager.call("get_events_by_ip", {"ip": 1}, "agent")
                self.assertTrue(bad.denied)
                tool_error = await manager.call("get_events_by_ip", {"ip": "not-an-ip"}, "agent")
                self.assertFalse(tool_error.success)
                self.assertFalse(tool_error.denied)
                summary = await manager.read_resource("sentinelx-siem", "siem://events/summary")
                self.assertEqual(json.loads(summary)["total"], 92)
                self.assertEqual(manager.owner("create_incident"), "sentinelx-incident-response")

        asyncio.run(scenario())

    def test_broken_optional_server_is_reported_not_fatal(self) -> None:
        broken = ServerSpec("broken", "does not exist", module="sentinelx.servers.no_such_server")

        async def scenario():
            async with MCPConnectionManager(servers=(DEFAULT_SERVERS[0], broken)) as manager:
                health = {h["server"]: h for h in manager.health()}
                self.assertTrue(health["sentinelx-siem"]["healthy"])
                self.assertFalse(health["broken"]["healthy"])
                self.assertTrue(health["broken"]["error"])

        asyncio.run(scenario())


if __name__ == "__main__":
    unittest.main()
