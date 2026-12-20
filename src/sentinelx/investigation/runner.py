"""Run an investigation against the live MCP servers, or in-process for tests.

`investigate_live` is what the CLI and the API use: it starts every MCP
server, learns the IP-to-hostname map from the network server's resource,
and runs the engine with the `workflow` role.

`local_caller` calls the server functions directly in this process. It
applies the same policy check but skips the stdio transport, which makes
the end-to-end scenario tests fast.
"""

import inspect
import json
import time
from typing import Any

from sentinelx import telemetry
from sentinelx.investigation.case import open_case
from sentinelx.investigation.engine import Investigator, ProgressCallback, ToolCaller
from sentinelx.investigation.models import Entity, InvestigationResult
from sentinelx.mcp_client import MCPConnectionManager
from sentinelx.mcp_client.policy import ToolPolicy

ROLE = "workflow"


async def investigate_live(
    seeds: list[Entity],
    *,
    create_case: bool = False,
    progress: ProgressCallback | None = None,
    manager: MCPConnectionManager | None = None,
) -> InvestigationResult:
    owns_manager = manager is None
    manager = manager or MCPConnectionManager()
    if owns_manager:
        await manager.connect_all()
    try:
        host_map: dict[str, str] = {}
        if manager.states.get("sentinelx-network") and manager.states["sentinelx-network"].healthy:
            host_map = json.loads(
                await manager.read_resource("sentinelx-network", "network://hosts")
            )

        async def call(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
            return (await manager.call(tool, arguments, ROLE)).to_dict()

        with telemetry.tracer.start_as_current_span(
            "engine.investigate", attributes={"sentinelx.seeds": len(seeds)}
        ) as span:
            investigator = Investigator(call, host_map=host_map, progress=progress)
            result = await investigator.investigate(seeds)
            span.set_attributes(
                {
                    "sentinelx.verdict": result.verdict,
                    "sentinelx.severity": result.severity,
                    "sentinelx.tool_calls": investigator.tool_calls,
                }
            )
        if create_case:
            case = await open_case(result, call)
            result.incident_id = case.get("incident_id")
        return result
    finally:
        if owns_manager:
            await manager.close()


def local_caller(role: str = ROLE, unavailable: set[str] | None = None) -> ToolCaller:
    """A ToolCaller that runs the server functions in-process."""
    modules = server_modules()
    policy = ToolPolicy()
    unavailable = unavailable or set()

    async def call(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
        server = next((s for s, tools in policy.tool_classes.items() if tool in tools), None)
        started = time.perf_counter()
        base = {"tool": tool, "server": server, "arguments": arguments}
        if server is None or not policy.check(role, server, tool).allowed:
            return {**base, "success": False, "denied": True, "error": "Denied by policy."}
        if server in unavailable:
            return {**base, "success": False, "error": f"{server} is unavailable: simulated outage"}
        function = getattr(modules[server], tool)
        try:
            result = function(**arguments)
            if inspect.isawaitable(result):
                result = await result
        except (ValueError, KeyError) as error:
            return {**base, "success": False, "error": str(error)}
        duration = round((time.perf_counter() - started) * 1000, 1)
        return {**base, "success": True, "result": result, "duration_ms": duration}

    return call


def server_modules() -> dict:
    """Every MCP server module, by server name, for in-process calls."""
    from sentinelx.servers import (
        anomaly_server,
        endpoint_server,
        incident_response_server,
        knowledge_server,
        network_server,
        siem_server,
        threat_intel_server,
    )

    return {
        module.mcp.name: module
        for module in (
            siem_server,
            threat_intel_server,
            network_server,
            endpoint_server,
            incident_response_server,
            anomaly_server,
            knowledge_server,
        )
    }


def lab_host_map() -> dict[str, str]:
    from sentinelx.servers.network_server import KNOWN_HOSTS

    return dict(KNOWN_HOSTS)


async def investigate_local(
    seeds: list[Entity], *, create_case: bool = False, unavailable: set[str] | None = None
) -> InvestigationResult:
    call = local_caller(unavailable=unavailable)
    result = await Investigator(call, host_map=lab_host_map()).investigate(seeds)
    if create_case:
        result.incident_id = (await open_case(result, call)).get("incident_id")
    return result
