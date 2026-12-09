"""Mock endpoint-inventory MCP server built from SentinelX's fictional company data."""

from mcp.server import MCPServer

from sentinelx.synthetic.company import EMPLOYEES, WORKSTATION_IPS

mcp = MCPServer("sentinelx-endpoint")


@mcp.tool()
def lookup_user_endpoint(username: str) -> dict:
    """Look up a user's fictional workstation assignment, not live endpoint telemetry."""
    employee = EMPLOYEES.get(username)
    if employee is None:
        return {
            "username": username,
            "found": False,
            "source": "SentinelX mock endpoint inventory",
            "simulated": True,
            "message": "No matching user exists in the fictional inventory.",
        }

    workstation = employee["workstation"]
    return {
        "username": username,
        "found": True,
        "employee_name": employee["name"],
        "role": employee["role"],
        "endpoint": {
            "hostname": workstation,
            "ip": WORKSTATION_IPS[workstation],
        },
        "source": "SentinelX mock endpoint inventory",
        "simulated": True,
        "message": "This is an inventory record, not live endpoint telemetry.",
    }


if __name__ == "__main__":
    mcp.run()
