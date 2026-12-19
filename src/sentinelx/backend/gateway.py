"""A long-lived MCP connection for the API's read-only lookups.

Starting seven MCP servers takes seconds, which is fine for an investigation
but far too slow for a dashboard asking "what is this IP's reputation?". So
the API keeps one `MCPConnectionManager` open for its whole life, connects on
first use, and reconnects a server that has died. Every call still goes
through the MCP client's policy and audit log, with the read-only "viewer"
role, so the API cannot use these lookups to change anything.
"""

import asyncio
from typing import Any, Protocol

from sentinelx.mcp_client import MCPConnectionManager

GATEWAY_ROLE = "viewer"


class Gateway(Protocol):
    async def call(self, tool: str, arguments: dict[str, Any]) -> dict[str, Any]: ...
    async def read_resource(self, server: str, uri: str) -> str: ...
    async def health(self) -> list[dict[str, Any]]: ...
    async def catalog(self) -> list[dict[str, Any]]: ...
    async def close(self) -> None: ...


class LiveGateway:
    """Owns one MCPConnectionManager inside a dedicated background task.

    The MCP stdio client opens async contexts that must be closed by the same
    task that opened them, so one task connects, waits until shutdown, and
    closes; request handlers only send calls over the open sessions.
    """

    def __init__(self, manager_factory=MCPConnectionManager) -> None:
        self._factory = manager_factory
        self._manager: MCPConnectionManager | None = None
        self._lock = asyncio.Lock()
        self._owner: asyncio.Task | None = None
        self._stop = asyncio.Event()

    async def _own(self, ready: asyncio.Future) -> None:
        manager = self._factory()
        try:
            await manager.connect_all()
        except BaseException as error:
            ready.set_exception(error)
            return
        ready.set_result(manager)
        try:
            await self._stop.wait()
        finally:
            await manager.close()

    async def _ready(self) -> MCPConnectionManager:
        async with self._lock:
            if self._manager is None:
                ready: asyncio.Future = asyncio.get_running_loop().create_future()
                self._stop = asyncio.Event()
                self._owner = asyncio.create_task(self._own(ready))
                self._manager = await ready
            return self._manager

    async def call(self, tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
        manager = await self._ready()
        return (await manager.call(tool, arguments, GATEWAY_ROLE)).to_dict()

    async def read_resource(self, server: str, uri: str) -> str:
        return await (await self._ready()).read_resource(server, uri)

    async def health(self) -> list[dict[str, Any]]:
        return (await self._ready()).health()

    async def catalog(self) -> list[dict[str, Any]]:
        return (await self._ready()).tool_catalog()

    async def close(self) -> None:
        async with self._lock:
            if self._owner is not None:
                self._stop.set()
                await self._owner
            self._owner = None
            self._manager = None
