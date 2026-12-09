import unittest

from sentinelx.servers.threat_intel_server import lookup_ip_reputation


class ThreatIntelServerTests(unittest.TestCase):
    def test_known_synthetic_ip_is_marked_suspicious_and_simulated(self) -> None:
        result = lookup_ip_reputation("203.0.113.45")

        self.assertEqual(result["label"], "suspicious")
        self.assertTrue(result["simulated"])
        self.assertIn("simulated brute-force", result["reason"])

    def test_unlisted_ip_is_unknown_not_declared_safe(self) -> None:
        result = lookup_ip_reputation("198.51.100.10")

        self.assertEqual(result["label"], "unknown")
        self.assertTrue(result["simulated"])
        self.assertIn("does not mean the IP is safe", result["reason"])

    def test_invalid_ip_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            lookup_ip_reputation("not-an-ip")


if __name__ == "__main__":
    unittest.main()
