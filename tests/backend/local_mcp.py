"""In-process stand-ins for the live MCP connections, so backend tests are fast.

They call the server functions directly but keep the MCP client's policy
check (via local_caller), so a test still fails if a role may not use a tool.
"""

import inspect
from contextlib import asynccontextmanager

from sentinelx.agentic.runner import run_agent_local
from sentinelx.backend.investigations import AgentTools, EngineTools
from sentinelx.investigation.case import open_case
from sentinelx.investigation.engine import Investigator
from sentinelx.investigation.runner import lab_host_map, local_caller
from sentinelx.mcp_client.policy import ToolPolicy
from sentinelx.servers import anomaly_server, knowledge_server

EXTRA_SERVERS = {
    "sentinelx-anomaly": anomaly_server,
    "sentinelx-knowledge": knowledge_server,
}


def caller(role: str, unavailable: set[str] | None = None):
    """local_caller plus the anomaly and knowledge servers, with the same policy check."""
    base = local_caller(role=role, unavailable=unavailable)
    policy = ToolPolicy()
    unavailable = unavailable or set()

    async def call(tool, arguments):
        for server, module in EXTRA_SERVERS.items():
            if hasattr(module, tool) and tool in policy.tool_classes.get(server, {}):
                info = {"tool": tool, "server": server, "arguments": arguments}
                if not policy.check(role, server, tool).allowed:
                    return {**info, "success": False, "denied": True, "error": "Denied by policy."}
                if server in unavailable:
                    return {**info, "success": False, "error": f"{server} is unavailable"}
                try:
                    result = getattr(module, tool)(**arguments)
                    if inspect.isawaitable(result):
                        result = await result
                except (ValueError, KeyError) as error:
                    return {**info, "success": False, "error": str(error)}
                return {**info, "success": True, "result": result}
        return await base(tool, arguments)

    return call


def engine_tools(unavailable: set[str] | None = None):
    @asynccontextmanager
    async def tools():
        workflow = caller("workflow", unavailable)

        async def investigate(seeds, *, create_case=False, progress=None):
            result = await Investigator(
                workflow, host_map=lab_host_map(), progress=progress
            ).investigate(seeds)
            if create_case:
                result.incident_id = (await open_case(result, workflow)).get("incident_id")
            return result

        yield EngineTools(investigate, workflow)

    return tools


def agent_tools():
    @asynccontextmanager
    async def tools():
        async def run_agent(request, **kwargs):
            return await run_agent_local(request, **kwargs)

        yield AgentTools(run_agent, caller("workflow"))

    return tools


class LocalGateway:
    def __init__(self, unavailable: set[str] | None = None):
        self.call_tool = caller("viewer", unavailable)

    async def call(self, tool, arguments):
        return await self.call_tool(tool, arguments)

    async def read_resource(self, server, uri):
        assert (server, uri) == ("sentinelx-anomaly", "anomaly://model-card")
        return anomaly_server.get_model_card()

    async def health(self):
        return [
            {
                "server": "sentinelx-siem",
                "description": "SIEM",
                "transport": "stdio",
                "healthy": True,
                "error": None,
                "tools": 9,
                "calls": 0,
                "failures": 0,
            }
        ]

    async def catalog(self):
        return [
            {
                "name": "get_anomalies",
                "server": "sentinelx-anomaly",
                "description": "",
                "class": "read",
            }
        ]

    async def close(self):
        pass


__all__ = ["LocalGateway", "agent_tools", "caller", "engine_tools"]
