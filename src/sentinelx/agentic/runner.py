"""Run the agent in-process (tests, evaluation) or against the live MCP servers."""

import json
from typing import Any

from sentinelx.agentic.graph import AgentRun, run_agent
from sentinelx.investigation.runner import lab_host_map, local_caller
from sentinelx.mcp_client import MCPConnectionManager
from sentinelx.mcp_client.policy import ToolPolicy

AGENT_ROLE = "agent"


async def local_catalog(role: str = AGENT_ROLE) -> list[dict[str, Any]]:
    """The tools a role may use, read from the server objects in this process."""
    from sentinelx.servers import (
        endpoint_server,
        incident_response_server,
        network_server,
        siem_server,
        threat_intel_server,
    )

    policy = ToolPolicy()
    catalog = []
    for module in (
        siem_server,
        threat_intel_server,
        network_server,
        endpoint_server,
        incident_response_server,
    ):
        server = module.mcp.name
        for tool in await module.mcp.list_tools():
            if policy.check(role, server, tool.name).allowed:
                catalog.append(
                    {
                        "name": tool.name,
                        "server": server,
                        "description": tool.description or "",
                        "input_schema": tool.input_schema,
                    }
                )
    return catalog


async def run_agent_local(request: str, **kwargs) -> AgentRun:
    unavailable = kwargs.pop("unavailable", None)
    return await run_agent(
        request,
        local_caller(role=AGENT_ROLE, unavailable=unavailable),
        await local_catalog(),
        host_map=lab_host_map(),
        **kwargs,
    )


async def run_agent_live(
    request: str, *, manager: MCPConnectionManager | None = None, **kwargs
) -> AgentRun:
    owns = manager is None
    manager = manager or MCPConnectionManager()
    if owns:
        await manager.connect_all()
    try:
        host_map = {}
        if manager.states.get("sentinelx-network") and manager.states["sentinelx-network"].healthy:
            host_map = json.loads(
                await manager.read_resource("sentinelx-network", "network://hosts")
            )

        async def call(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
            return (await manager.call(tool, arguments, AGENT_ROLE)).to_dict()

        return await run_agent(
            request, call, manager.tool_catalog(role=AGENT_ROLE), host_map=host_map, **kwargs
        )
    finally:
        if owns:
            await manager.close()
