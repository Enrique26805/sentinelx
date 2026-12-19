"""The servers answer correctly over the generated lab (see conftest.py)."""

import unittest

from sentinelx.servers import endpoint_server as edr
from sentinelx.servers import network_server as net
from sentinelx.servers import siem_server as siem
from sentinelx.servers import threat_intel_server as ti
from sentinelx.synthetic.company import ATTACKER_IPS, MALICIOUS_HASHES


class SiemLabTests(unittest.TestCase):
    def test_correlation_flags_success_after_failures(self) -> None:
        result = siem.correlate_ip_activity(ATTACKER_IPS["brute_force"])
        self.assertEqual(result["users"]["jsmith"], {"failure": 40, "success": 1})
        self.assertEqual(result["success_after_failures"][0]["prior_failures"], 40)

    def test_search_combines_filters_and_limits(self) -> None:
        result = siem.search_logs(user="kchen", outcome="success", limit=2)
        self.assertEqual(result["returned"], 2)
        self.assertTrue(result["truncated"])
        with self.assertRaises(ValueError):
            siem.search_logs(outcome="maybe")
        with self.assertRaises(ValueError):
            siem.search_logs(limit=0)

    def test_time_range_filter(self) -> None:
        result = siem.get_successful_logins("2026-10-10T21:00:00Z", "2026-10-10T23:00:00Z")
        users = {e["user"] for e in result["events"]}
        self.assertEqual(users, {"kchen", "svc-backup2"})

    def test_detection_alerts_tool(self) -> None:
        self.assertEqual(siem.get_detection_alerts()["count"], 2)


class ThreatIntelLabTests(unittest.TestCase):
    def test_domain_hash_and_cve_lookups(self) -> None:
        self.assertEqual(
            ti.check_domain_reputation("Invoice-Portal.example.")["label"], "malicious"
        )
        self.assertEqual(ti.check_domain_reputation("unseen.example")["label"], "unknown")
        sha = next(iter(MALICIOUS_HASHES))
        self.assertEqual(ti.lookup_file_hash(sha.upper())["label"], "malicious")
        self.assertTrue(ti.check_known_exploited_vulnerability("cve-2021-44228")["in_sample"])
        with self.assertRaises(ValueError):
            ti.lookup_file_hash("abc")
        with self.assertRaises(ValueError):
            ti.check_domain_reputation("not a domain")

    def test_internal_ip_reputation_is_not_applicable(self) -> None:
        self.assertEqual(ti.lookup_ip_reputation("10.10.4.21")["label"], "not_applicable")

    def test_credential_misuse_ip_is_unknown_to_intel(self) -> None:
        self.assertEqual(ti.lookup_ip_reputation("192.0.2.50")["label"], "unknown")


class NetworkLabTests(unittest.TestCase):
    def test_beaconing_finds_the_malware_and_nothing_else(self) -> None:
        findings = net.detect_beaconing()["findings"]
        self.assertEqual([f["dst_ip"] for f in findings], [ATTACKER_IPS["malware_c2"]])
        self.assertEqual(findings[0]["src_host"], "WS-004")
        self.assertEqual(findings[0]["interval_seconds"], 60.0)

    def test_port_scan_finds_only_the_scanner(self) -> None:
        findings = net.detect_port_scan()["findings"]
        self.assertEqual([f["src_host"] for f in findings], ["scan-01"])

    def test_largest_upload_is_the_exfiltration(self) -> None:
        top = net.summarise_network_flows()["largest_uploads"][0]
        self.assertEqual(top["dst_ip"], ATTACKER_IPS["exfil_server"])
        self.assertEqual(top["src_host"], "WS-001")

    def test_dns_and_unusual_ports(self) -> None:
        queries = net.get_dns_queries(domain="invoice-portal.example")["queries"]
        self.assertEqual(queries[0]["src_host"], "WS-004")
        ports = {f["dst_port"] for f in net.identify_unusual_ports(ip="10.10.4.21")["findings"]}
        self.assertIn(3389, ports)


class EndpointLabTests(unittest.TestCase):
    def test_critical_alerts(self) -> None:
        alerts = edr.get_endpoint_alerts(min_severity="critical")["alerts"]
        self.assertEqual({a["host"] for a in alerts}, {"WS-001", "WS-004"})

    def test_process_chain_on_phished_host(self) -> None:
        procs = edr.get_process_history(
            "WS-004", start="2026-10-08T06:00:00Z", end="2026-10-08T07:00:00Z"
        )
        chain = [(p["parent_name"], p["name"]) for p in procs["processes"]]
        self.assertIn(("winword.exe", "cmd.exe"), chain)

    def test_account_changes_show_new_domain_admin(self) -> None:
        changes = edr.get_account_changes("dc-01")["changes"]
        self.assertIn("Domain Admins", {c["group"] for c in changes})

    def test_status_is_read_only_and_unknown_hosts_rejected(self) -> None:
        status = edr.get_endpoint_status("WS-004")
        self.assertEqual(status["isolation_state"], "not_isolated")
        self.assertEqual(status["highest_alert_severity"], "critical")
        with self.assertRaises(ValueError):
            edr.get_endpoint_status("../../secret")


if __name__ == "__main__":
    unittest.main()
