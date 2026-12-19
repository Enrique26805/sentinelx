"""Give the backend access to SentinelX's MCP tools.

The backend never reads the security data itself: it starts the same MCP
servers the command-line host uses, and every call goes through the host's
allowlist, schema check and audit log. That keeps one permission boundary for
the whole system instead of a second, weaker one in the API.
"""

import os
import sys
import time
from collections.abc import AsyncIterator
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, get_default_environment, stdio_client

from sentinelx import host
from sentinelx.config import PROJECT_ROOT


@dataclass
class ToolOutcome:
    """The result of one tool call, successful or not, ready to be recorded."""

    server: str | None
    tool: str
    arguments: dict[str, Any]
    success: bool
    result: Any = None
    error: str | None = None
    denied: bool = False
    duration_ms: int = 0
    extra: dict[str, Any] = field(default_factory=dict)


class ToolBox:
    """Connected MCP sessions plus the host's rules for using them."""

    def __init__(self) -> None:
        self._tools: dict[str, tuple[str, ClientSession, Any]] = {}

    def register(self, server_name: str, session: ClientSession, tool: Any) -> None:
        if tool.name in self._tools:
            raise RuntimeError(f"Multiple MCP servers expose {tool.name!r}.")
        self._tools[tool.name] = (server_name, session, tool)

    def available_tools(self) -> list[dict[str, Any]]:
        """Allowed tools in the shape the LangGraph agent expects."""
        return [
            {
                "name": tool.name,
                "server": server_name,
                "description": tool.description or "",
                "input_schema": tool.input_schema,
            }
            for name, (server_name, _, tool) in self._tools.items()
            if name in host.ALLOWED_TOOLS.get(server_name, frozenset())
        ]

    async def call(self, tool_name: str, arguments: dict[str, Any]) -> ToolOutcome:
        entry = self._tools.get(tool_name)
        if entry is None:
            reason = "Tool is not available from a connected server."
            host.write_audit_record("tool_call_denied", tool_name, arguments, error=reason)
            return ToolOutcome(None, tool_name, arguments, False, error=reason, denied=True)

        server_name, session, tool = entry
        try:
            host.validate_agent_tool_arguments(server_name, tool_name, arguments, tool.input_schema)
        except (PermissionError, ValueError, TypeError) as error:
            host.write_audit_record(
                "tool_call_denied", tool_name, arguments, server_name=server_name, error=str(error)
            )
            return ToolOutcome(
                server_name, tool_name, arguments, False, error=str(error), denied=True
            )

        started = time.monotonic()
        try:
            result, succeeded = await host.call_tool(session, server_name, tool_name, arguments)
        except Exception as error:  # the server crashed or the connection broke
            return ToolOutcome(
                server_name,
                tool_name,
                arguments,
                False,
                error=str(error),
                duration_ms=int((time.monotonic() - started) * 1000),
            )
        return ToolOutcome(
            server_name,
            tool_name,
            arguments,
            succeeded,
            result=result,
            error=None if succeeded else str(result),
            duration_ms=int((time.monotonic() - started) * 1000),
        )


def _server_environment() -> dict[str, str]:
    """Pass the MCP servers only safe defaults plus SentinelX's own settings.

    Child processes should not inherit every secret in the API's environment
    (database passwords, API keys); this is least privilege for processes.
    """
    env = get_default_environment()
    env.update({k: v for k, v in os.environ.items() if k.startswith("SENTINELX_")})
    env.pop("SENTINELX_DATABASE_URL", None)
    return env


@asynccontextmanager
async def open_toolbox(servers: dict[str, Path] | None = None) -> AsyncIterator[ToolBox]:
    """Start every configured MCP server, connect, discover tools, and clean up after."""
    box = ToolBox()
    async with AsyncExitStack() as stack:
        for server_name, script in (servers or host.SERVER_SCRIPTS).items():
            params = StdioServerParameters(
                command=sys.executable,
                args=["-m", f"sentinelx.servers.{script.stem}"],
                cwd=PROJECT_ROOT,
                env=_server_environment(),
            )
            read_stream, write_stream = await stack.enter_async_context(
                stdio_client(params, errlog=sys.stderr)
            )
            session = await stack.enter_async_context(ClientSession(read_stream, write_stream))
            await session.initialize()
            for tool in (await session.list_tools()).tools:
                box.register(server_name, session, tool)
        yield box
