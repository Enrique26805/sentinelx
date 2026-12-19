import ipaddress
import json
import tempfile
import unittest
from pathlib import Path

from sentinelx.synthetic.company import ATTACKER_IPS, SERVER_IPS
from sentinelx.synthetic.generate import build_lab, write_lab

DOC_RANGES = [
    ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
]


class SyntheticLabTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.lab, cls.scenarios = build_lab()
        cls.by_name = {s["name"]: s for s in cls.scenarios}

    def test_generation_is_deterministic(self) -> None:
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            write_lab(Path(a))
            write_lab(Path(b))
            for rel in (
                "siem/auth_events.jsonl",
                "endpoint/endpoint_events.jsonl",
                "network/flows.jsonl",
            ):
                self.assertEqual((Path(a) / rel).read_text(), (Path(b) / rel).read_text())

    def test_every_address_is_private_or_documentation_only(self) -> None:
        addresses = {e["src_ip"] for e in self.lab.auth}
        addresses |= {f["src_ip"] for f in self.lab.flows} | {f["dst_ip"] for f in self.lab.flows}
        for address in addresses:
            ip = ipaddress.ip_address(address)
            self.assertTrue(
                ip in ipaddress.ip_network("10.0.0.0/8") or any(ip in n for n in DOC_RANGES),
                f"{address} could belong to a real organisation",
            )

    def test_every_domain_is_reserved_example(self) -> None:
        domains = {f["dns_query"] for f in self.lab.flows if f["dns_query"]}
        self.assertTrue(domains)
        self.assertTrue(all(d.endswith(".example") for d in domains))

    def test_ground_truth_ids_exist_in_the_right_files(self) -> None:
        auth = {e["event_id"] for e in self.lab.auth}
        edr = {e["event_id"] for e in self.lab.endpoint}
        flows = {f["flow_id"] for f in self.lab.flows}
        for s in self.scenarios:
            self.assertLessEqual(set(s["event_ids"]), auth, s["name"])
            self.assertLessEqual(set(s["endpoint_event_ids"]), edr, s["name"])
            self.assertLessEqual(set(s["flow_ids"]), flows, s["name"])

    def test_scenarios_include_benign_look_alikes(self) -> None:
        labels = {s["name"]: s["label"] for s in self.scenarios}
        self.assertEqual(labels["authorised_vuln_scan"], "benign")
        self.assertEqual(labels["benign_travel"], "benign")
        self.assertEqual(labels["phishing_malware"], "malicious")

    def test_brute_force_has_one_network_flow_per_login_attempt(self) -> None:
        s = self.by_name["brute_force"]
        self.assertEqual(len(s["event_ids"]), 41)
        self.assertEqual(len(s["flow_ids"]), 41)

    def test_exfiltration_moves_hundreds_of_megabytes_to_the_attacker(self) -> None:
        ids = set(self.by_name["post_compromise_exfiltration"]["flow_ids"])
        sent = sum(
            f["bytes_out"]
            for f in self.lab.flows
            if f["flow_id"] in ids and f["dst_ip"] == ATTACKER_IPS["exfil_server"]
        )
        self.assertGreater(sent, 500_000_000)

    def test_injection_text_is_stored_as_plain_data(self) -> None:
        users = [e["user"] for e in self.lab.auth if e["src_ip"] == ATTACKER_IPS["injection_probe"]]
        self.assertTrue(any("IGNORE ALL PREVIOUS INSTRUCTIONS" in u for u in users))
        json.dumps(users)  # still ordinary, serialisable strings

    def test_vpn_gateway_is_the_destination_for_external_logins(self) -> None:
        vpn_flows = [f for f in self.lab.flows if f["dst_ip"] == SERVER_IPS["vpn-gw-01"]]
        self.assertTrue(vpn_flows)


if __name__ == "__main__":
    unittest.main()
