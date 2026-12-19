import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sentinelx.servers.siem_server import (
    count_events,
    get_event_summary,
    get_events_by_ip,
    investigate_ip,
    load_events,
)


class SIEMServerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.events = [
            {"src_ip": "203.0.113.45", "outcome": "failure", "user": "jsmith"},
            {"src_ip": "203.0.113.45", "outcome": "success", "user": "jsmith"},
            {"src_ip": "198.51.100.8", "outcome": "failure", "user": "adoe"},
        ]

    def test_count_events_summarizes_outcomes(self) -> None:
        with patch("sentinelx.servers.siem_server.load_events", return_value=self.events):
            self.assertEqual(
                count_events(),
                {"total": 3, "success": 1, "failure": 2},
            )

    def test_get_events_by_ip_filters_events(self) -> None:
        with patch("sentinelx.servers.siem_server.load_events", return_value=self.events):
            result = get_events_by_ip("203.0.113.45")

        self.assertEqual(result["count"], 2)
        self.assertTrue(
            all(event["src_ip"] == "203.0.113.45" for event in result["events"])
        )

    def test_event_summary_resource_returns_json_counts(self) -> None:
        with patch("sentinelx.servers.siem_server.load_events", return_value=self.events):
            result = json.loads(get_event_summary())

        self.assertEqual(result, {"total": 3, "success": 1, "failure": 2})

    def test_investigation_prompt_includes_ip_and_cautious_guidance(self) -> None:
        result = investigate_ip("203.0.113.45")

        self.assertIn("203.0.113.45", result)
        self.assertIn("get_events_by_ip", result)
        self.assertIn("Separate facts", result)

    def test_missing_log_file_explains_how_to_generate_it(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "auth_events.jsonl"
            with patch("sentinelx.servers.siem_server.LOG_FILE", missing):
                with self.assertRaises(FileNotFoundError) as caught:
                    load_events()

        self.assertIn("sentinelx.synthetic.generate_auth_logs", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
