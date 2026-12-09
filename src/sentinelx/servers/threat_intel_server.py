"""Mock threat-intelligence MCP server using fictional, documentation-only IPs."""

import ipaddress

from mcp.server import MCPServer

mcp = MCPServer("sentinelx-threat-intel")

MOCK_REPUTATION = {
    "203.0.113.45": {
        "label": "suspicious",
        "reason": "Included in SentinelX's simulated brute-force scenario.",
    },
    "203.0.113.77": {
        "label": "suspicious",
        "reason": "Included in SentinelX's simulated password-spray scenario.",
    },
}


@mcp.tool()
def lookup_ip_reputation(ip: str) -> dict:
    """Look up an IP in fictional local data; this is not a real reputation check."""
    parsed_ip = ipaddress.ip_address(ip)
    if not isinstance(parsed_ip, ipaddress.IPv4Address):
        raise ValueError("This mock dataset only supports IPv4 addresses.")

    match = MOCK_REPUTATION.get(ip)
    return {
        "ip": ip,
        "source": "SentinelX mock threat-intelligence data",
        "simulated": True,
        "label": match["label"] if match else "unknown",
        "reason": (
            match["reason"]
            if match
            else "No entry in the local mock dataset; this does not mean the IP is safe."
        ),
    }


if __name__ == "__main__":
    mcp.run()
