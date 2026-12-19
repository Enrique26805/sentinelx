import tempfile
import unittest
from pathlib import Path

from sentinelx.incidents.store import IncidentStore
from sentinelx.servers import incident_response_server as ir


class IncidentStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.store = IncidentStore(Path(self.tmp.name) / "incidents.db")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_create_and_read_back_an_incident(self) -> None:
        inc = self.store.create_incident(
            "Brute force on jsmith", "40 failures then success", "high", ["203.0.113.45"]
        )
        self.assertEqual(inc["id"], "INC-0001")
        self.assertEqual(inc["status"], "open")
        self.assertEqual(inc["indicators"], ["203.0.113.45"])
        self.assertEqual(self.store.list_incidents()[0]["id"], "INC-0001")

    def test_invalid_values_are_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self.store.create_incident("t", "s", severity="apocalyptic")
        with self.assertRaises(ValueError):
            self.store.create_incident("  ", "s")
        inc = self.store.create_incident("t", "s")
        with self.assertRaises(ValueError):
            self.store.update_incident(inc["id"], status="deleted")
        with self.assertRaises(KeyError):
            self.store.get_incident("INC-9999")

    def test_evidence_keeps_provenance(self) -> None:
        inc = self.store.create_incident("t", "s")
        self.store.add_evidence(
            inc["id"],
            "sentinelx-siem",
            "get_events_by_ip",
            "41 events",
            "evt-1",
            "2026-10-07T20:44:00Z",
        )
        ev = self.store.get_incident(inc["id"])["evidence"][0]
        self.assertEqual(ev["source_server"], "sentinelx-siem")
        self.assertEqual(ev["reference"], "evt-1")
        self.assertEqual(ev["confidence"], "observed")
        self.assertTrue(ev["collected_at"])

    def test_approval_is_recorded_not_executed_and_decided_once(self) -> None:
        inc = self.store.create_incident("t", "s")
        approval = self.store.request_approval(
            inc["id"], "disable_account", "jsmith", "Compromised"
        )
        self.assertEqual(approval["status"], "pending")
        with self.assertRaises(ValueError):
            self.store.request_approval(inc["id"], "wipe_disk", "WS-001", "no such action")
        decided = self.store.decide_approval(approval["id"], True, "analyst1", "confirmed")
        self.assertEqual(decided["status"], "approved")
        with self.assertRaises(ValueError):
            self.store.decide_approval(approval["id"], False, "analyst2")
        notes = " ".join(n["note"] for n in self.store.get_incident(inc["id"])["notes"])
        self.assertIn("No action was executed", notes)

    def test_report_contains_evidence_and_limitations(self) -> None:
        inc = self.store.create_incident(
            "Phishing on WS-004", "Malware ran", "critical", ["invoice-portal.example"]
        )
        self.store.add_evidence(
            inc["id"], "sentinelx-endpoint", "get_endpoint_alerts", "Known malicious | file ran"
        )
        report = self.store.render_report(inc["id"])
        self.assertIn("# INC-0001: Phishing on WS-004", report)
        self.assertIn("Known malicious \\| file ran", report)  # table-safe
        self.assertIn("does not execute response actions", report)


class IncidentServerTests(unittest.TestCase):
    def test_request_response_approval_never_executes(self) -> None:
        inc = ir.create_incident("Server test", "summary", "low")
        result = ir.request_response_approval(inc["id"], "block_ip", "203.0.113.45", "attacker")
        self.assertFalse(result["executed"])
        self.assertEqual(ir.get_approval_status(result["id"])["status"], "pending")

    def test_approved_change_explains_the_scan(self) -> None:
        result = ir.list_approved_changes("10.10.1.5", "2026-10-08T10:00:00Z")
        self.assertEqual(result["changes"][0]["change_id"], "CHG-1042")
        self.assertEqual(ir.list_approved_changes("10.10.1.5", "2026-10-09T10:00:00Z")["count"], 0)

    def test_playbook_resource_reads_files_and_blocks_path_tricks(self) -> None:
        self.assertIn("Brute force", ir.playbook("brute_force"))
        with self.assertRaises(ValueError):
            ir.playbook("../../etc/passwd")
        with self.assertRaises(ValueError):
            ir.playbook("nope")


if __name__ == "__main__":
    unittest.main()
