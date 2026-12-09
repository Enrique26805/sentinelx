import unittest

from sentinelx.servers.network_server import get_network_activity_by_ip


class NetworkServerTests(unittest.TestCase):
    def test_known_synthetic_ip_returns_network_activity(self) -> None:
        result = get_network_activity_by_ip("203.0.113.45")

        self.assertTrue(result["found"])
        self.assertTrue(result["simulated"])
        self.assertEqual(result["activity"]["destination_host"], "vpn-gw-01")
        self.assertEqual(result["activity"]["connection_count"], 41)

    def test_unlisted_ip_has_no_mock_activity_and_is_not_called_safe(self) -> None:
        result = get_network_activity_by_ip("198.51.100.10")

        self.assertFalse(result["found"])
        self.assertIsNone(result["activity"])
        self.assertIn("does not mean the IP is safe", result["message"])

    def test_invalid_ip_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            get_network_activity_by_ip("not-an-ip")


if __name__ == "__main__":
    unittest.main()
