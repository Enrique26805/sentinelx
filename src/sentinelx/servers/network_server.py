"""Mock network-telemetry MCP server using fictional documentation-only IPs."""

import ipaddress

from mcp.server import MCPServer

from sentinelx.synthetic.company import ATTACKER_IPS

mcp = MCPServer("sentinelx-network")

MOCK_NETWORK_ACTIVITY = {
    ATTACKER_IPS["brute_force"]: {
        "connection_count": 41,
        "destination_host": "vpn-gw-01",
        "destination_port": 443,
        "protocol": "TCP",
        "observation": "Simulated repeated connections during the brute-force scenario.",
    },
    ATTACKER_IPS["password_spray"]: {
        "connection_count": 9,
        "destination_host": "vpn-gw-01",
        "destination_port": 443,
        "protocol": "TCP",
        "observation": "Simulated connections during the password-spray scenario.",
    },
}


@mcp.tool()
def get_network_activity_by_ip(ip: str) -> dict:
    """Look up fictional network observations; this is not live network telemetry."""
    parsed_ip = ipaddress.ip_address(ip)
    if not isinstance(parsed_ip, ipaddress.IPv4Address):
        raise ValueError("This mock dataset only supports IPv4 addresses.")

    activity = MOCK_NETWORK_ACTIVITY.get(ip)
    return {
        "ip": ip,
        "source": "SentinelX mock network data",
        "simulated": True,
        "found": activity is not None,
        "activity": activity,
        "message": (
            "This is simulated network data, not a live network observation."
            if activity
            else "No entry in the local mock dataset; this does not mean the IP is safe."
        ),
    }


if __name__ == "__main__":
    mcp.run()
