import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from sentinelx.host import (
    extract_usernames,
    format_tool_result,
    validate_agent_tool_arguments,
    validate_tool_request,
    write_audit_record,
)


class HostTests(unittest.TestCase):
    def test_allowed_tool_arguments(self) -> None:
        self.assertEqual(validate_tool_request("count_events", None), {})
        self.assertEqual(
            validate_tool_request("get_events_by_ip", "203.0.113.45"),
            {"ip": "203.0.113.45"},
        )
        self.assertEqual(
            validate_tool_request("lookup_ip_reputation", "203.0.113.45"),
            {"ip": "203.0.113.45"},
        )
        self.assertEqual(
            validate_tool_request("lookup_user_endpoint", username="jsmith"),
            {"username": "jsmith"},
        )

    def test_unknown_tool_is_denied(self) -> None:
        with self.assertRaises(PermissionError):
            validate_tool_request("delete_logs", None)

    def test_ip_is_required_for_ip_search(self) -> None:
        with self.assertRaises(ValueError):
            validate_tool_request("get_events_by_ip", None)

    def test_username_is_required_for_endpoint_lookup(self) -> None:
        with self.assertRaises(ValueError):
            validate_tool_request("lookup_user_endpoint")

    def test_agent_tool_arguments_match_server_schema(self) -> None:
        schema = {
            "type": "object",
            "properties": {"ip": {"type": "string"}},
            "required": ["ip"],
        }

        validate_agent_tool_arguments(
            "sentinelx-siem",
            "get_events_by_ip",
            {"ip": "203.0.113.45"},
            schema,
        )

    def test_agent_cannot_call_unapproved_tool_or_send_extra_arguments(self) -> None:
        schema = {
            "type": "object",
            "properties": {"ip": {"type": "string"}},
            "required": ["ip"],
        }
        with self.assertRaises(PermissionError):
            validate_agent_tool_arguments(
                "sentinelx-siem",
                "delete_logs",
                {},
                {"type": "object", "properties": {}, "required": []},
            )
        with self.assertRaises(ValueError):
            validate_agent_tool_arguments(
                "sentinelx-siem",
                "get_events_by_ip",
                {"ip": "203.0.113.45", "extra": "value"},
                schema,
            )

    def test_agent_ip_must_be_valid_ipv4(self) -> None:
        with self.assertRaises(ValueError):
            validate_agent_tool_arguments(
                "sentinelx-siem",
                "get_events_by_ip",
                {"ip": "not-an-ip"},
                {
                    "type": "object",
                    "properties": {"ip": {"type": "string"}},
                    "required": ["ip"],
                },
            )

    def test_format_tool_result_decodes_json_text(self) -> None:
        result = SimpleNamespace(
            structured_content=None,
            content=[SimpleNamespace(text='{"total": 86}')],
        )

        self.assertEqual(format_tool_result(result), {"total": 86})

    def test_extract_usernames_deduplicates_and_ignores_invalid_events(self) -> None:
        result = {
            "events": [
                {"user": "jsmith"},
                {"user": "jsmith"},
                {"user": "adoe"},
                {"user": None},
                "invalid event",
            ]
        }

        self.assertEqual(extract_usernames(result), ["adoe", "jsmith"])

    def test_audit_record_is_appended_as_json_lines(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            audit_log = Path(temporary_directory) / "audit" / "calls.jsonl"
            with patch("sentinelx.host.AUDIT_LOG", audit_log):
                write_audit_record(
                    "tool_call_started",
                    "get_events_by_ip",
                    {"ip": "203.0.113.45"},
                    server_name="sentinelx-siem",
                )

            record = json.loads(audit_log.read_text(encoding="utf-8"))

        self.assertEqual(record["event"], "tool_call_started")
        self.assertEqual(record["tool"], "get_events_by_ip")
        self.assertEqual(record["server"], "sentinelx-siem")
        self.assertEqual(record["arguments"], {"ip": "203.0.113.45"})
        self.assertIn("timestamp", record)


if __name__ == "__main__":
    unittest.main()
