import unittest

from sentinelx.servers.endpoint_server import lookup_user_endpoint


class EndpointServerTests(unittest.TestCase):
    def test_known_user_returns_synthetic_endpoint_inventory(self) -> None:
        result = lookup_user_endpoint("jsmith")

        self.assertTrue(result["found"])
        self.assertEqual(result["endpoint"]["hostname"], "WS-001")
        self.assertEqual(result["endpoint"]["ip"], "10.10.4.21")
        self.assertTrue(result["simulated"])
        self.assertIn("not live endpoint telemetry", result["message"])

    def test_unknown_user_is_reported_as_not_found(self) -> None:
        result = lookup_user_endpoint("not-a-real-user")

        self.assertFalse(result["found"])
        self.assertTrue(result["simulated"])


if __name__ == "__main__":
    unittest.main()
