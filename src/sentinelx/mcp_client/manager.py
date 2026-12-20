"""MCPConnectionManager: one MCP host connected to many MCP servers.

Vocabulary (the brief asks not to mix these up):
  MCP host    - the application that needs tools. Here: SentinelX.
  MCP client  - one connection from the host to one server. The manager holds
                one ClientSession per server.
  MCP server  - a separate program offering tools, resources and prompts.

What the manager does:
  1. starts each server, runs the MCP initialize handshake, and discovers its
     tools, resources and prompts (following pagination cursors);
  2. keeps going if a non-required server fails (graceful degradation) and
     reports it as unhealthy instead of crashing;
  3. routes each tool call to the server that owns the tool, after checking
     the caller's role against ToolPolicy and the arguments against the
     tool's JSON schema;
  4. applies a timeout to every call, retries once after a reconnect if the
     connection broke, and writes an audit record with the duration.

Phase 10 additions:
  - transports: a server is reached over stdio (child process) or Streamable
    HTTP with an OAuth token (ServerSpec.transport == "http");
  - progress: call(..., on_progress=...) receives the server's
    notifications/progress while a slow tool runs;
  - cancellation: if a call times out or the caller cancels its task, the SDK
    tells the server (notifications/cancelled, or closing the HTTP stream) so
    the server stops working on it; the manager audits it as cancelled;
  - elicitation: a server may ask the person a question mid-call. The manager
    only advertises that it can answer if an elicitation_handler was given;
    otherwise servers fall back to their safe default.
"""

import asyncio
import contextlib
import json
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from mcp import ClientSession, types
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.client.streamable_http import streamable_http_client
from opentelemetry import trace

from sentinelx import telemetry
from sentinelx.mcp_auth.client import oauth_http_client
from sentinelx.mcp_client.audit import write_audit
from sentinelx.mcp_client.policy import ToolPolicy
from sentinelx.mcp_client.registry import ServerSpec, configured_servers

# (progress, total, message) -> None
ProgressHandler = Callable[[float, float | None, str | None], Awaitable[None]]
# (server, message, JSON schema) -> the answer's fields, or None to decline
ElicitationHandler = Callable[[str, str, dict[str, Any]], Awaitable[dict[str, Any] | None]]

CONNECT_TIMEOUT = 30.0
CALL_TIMEOUT = 20.0
RECONNECT_COOLDOWN = 30.0


@dataclass
class ServerState:
    spec: ServerSpec
    session: ClientSession | None = None
    task: asyncio.Task | None = None
    stop: asyncio.Event | None = None
    healthy: bool = False
    error: str | None = None
    protocol_version: str | None = None
    server_version: str | None = None
    tools: dict[str, types.Tool] = field(default_factory=dict)
    resources: list[dict[str, Any]] = field(default_factory=list)
    resource_templates: list[dict[str, Any]] = field(default_factory=list)
    prompts: list[dict[str, Any]] = field(default_factory=list)
    connected_at: float | None = None
    calls: int = 0
    failures: int = 0
    last_reconnect_failure: float | None = None


@dataclass
class ToolCallResult:
    tool: str
    server: str | None
    arguments: dict[str, Any]
    success: bool
    result: Any = None
    error: str | None = None
    denied: bool = False
    duration_ms: float = 0.0
    needs_human_approval: bool = False
    progress_updates: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "server": self.server,
            "arguments": self.arguments,
            "success": self.success,
            "result": self.result,
            "error": self.error,
            "denied": self.denied,
            "duration_ms": self.duration_ms,
            "progress_updates": self.progress_updates,
        }


class SchemaError(ValueError):
    pass


def validate_arguments(arguments: Any, schema: dict[str, Any]) -> None:
    """Check arguments against the tool's advertised JSON schema (the common subset)."""
    if not isinstance(arguments, dict):
        raise SchemaError("Tool arguments must be a JSON object.")
    properties = schema.get("properties", {}) or {}
    required = schema.get("required", []) or []
    unknown = set(arguments) - set(properties)
    if unknown:
        raise SchemaError(f"Unknown argument(s): {', '.join(sorted(unknown))}.")
    missing = set(required) - set(arguments)
    if missing:
        raise SchemaError(f"Missing required argument(s): {', '.join(sorted(missing))}.")
    for key, value in arguments.items():
        if not _matches(value, properties[key]):
            raise SchemaError(f"Argument {key!r} has the wrong type.")
        if isinstance(value, str) and not value.strip():
            raise SchemaError(f"Argument {key!r} must not be empty.")


def _matches(value: Any, prop: dict[str, Any]) -> bool:
    if "anyOf" in prop:
        return any(_matches(value, option) for option in prop["anyOf"])
    expected = prop.get("type")
    if expected is None:
        return True
    if isinstance(expected, list):
        return any(_matches(value, {**prop, "type": t}) for t in expected)
    checks = {
        "string": lambda v: isinstance(v, str),
        "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
        "number": lambda v: isinstance(v, int | float) and not isinstance(v, bool),
        "boolean": lambda v: isinstance(v, bool),
        "object": lambda v: isinstance(v, dict),
        "array": lambda v: isinstance(v, list),
        "null": lambda v: v is None,
    }
    check = checks.get(expected)
    if check is None or not check(value):
        return False
    if expected == "array" and "items" in prop:
        return all(_matches(item, prop["items"]) for item in value)
    return True


def format_result(result: types.CallToolResult) -> Any:
    """Prefer structured output; fall back to parsing JSON text content."""
    if result.structured_content is not None:
        content = result.structured_content
        # FastMCP-style servers wrap non-object returns as {"result": ...}.
        return content
    texts = [item.text for item in result.content if hasattr(item, "text")]
    if len(texts) == 1:
        try:
            return json.loads(texts[0])
        except json.JSONDecodeError:
            return texts[0]
    return [item.model_dump(mode="json") for item in result.content]


class MCPConnectionManager:
    def __init__(
        self,
        servers: tuple[ServerSpec, ...] | None = None,
        policy: ToolPolicy | None = None,
        call_timeout: float = CALL_TIMEOUT,
        connect_timeout: float = CONNECT_TIMEOUT,
        errlog=None,
        elicitation_handler: ElicitationHandler | None = None,
    ):
        servers = servers if servers is not None else configured_servers()
        self.states = {spec.name: ServerState(spec) for spec in servers}
        self.elicitation_handler = elicitation_handler
        self.policy = policy or ToolPolicy()
        self.call_timeout = call_timeout
        self.connect_timeout = connect_timeout
        self.errlog = errlog
        self.trace: list[dict[str, Any]] = []

    # ----- lifecycle --------------------------------------------------------
    async def __aenter__(self) -> "MCPConnectionManager":
        await self.connect_all()
        return self

    async def __aexit__(self, *exc) -> None:
        await self.close()

    async def connect_all(self) -> None:
        with telemetry.tracer.start_as_current_span("mcp.connect_all") as span:
            for state in self.states.values():
                await self._connect(state)
                if state.spec.required and not state.healthy:
                    await self.close()
                    telemetry.mark_error(span, f"Required server {state.spec.name} failed")
                    raise ConnectionError(
                        f"Required server {state.spec.name} failed: {state.error}"
                    )
            healthy = [name for name, s in self.states.items() if s.healthy]
            span.set_attributes(
                {
                    "sentinelx.mcp.servers_healthy": healthy,
                    "sentinelx.mcp.servers_unhealthy": sorted(set(self.states) - set(healthy)),
                }
            )

    async def _connect(self, state: ServerState) -> None:
        """Start the server in its own background task and wait until it is ready.

        Each connection lives in a dedicated task because the stdio transport
        uses structured concurrency (anyio cancel scopes): a connection must be
        closed by the same task that opened it. One task per server lets any
        single server be closed or restarted without disturbing the others.
        """
        ready = asyncio.Event()
        stop = asyncio.Event()
        state.stop = stop
        state.task = asyncio.create_task(self._serve(state, ready, stop), name=state.spec.name)
        try:
            await asyncio.wait_for(ready.wait(), self.connect_timeout + 5)
        except TimeoutError:
            stop.set()
            state.healthy, state.error = False, "Timed out while starting."
        if not state.healthy:
            write_audit(
                {"event": "server_connect_failed", "server": state.spec.name, "error": state.error}
            )

    @contextlib.asynccontextmanager
    async def _transport(self, spec: ServerSpec):
        """Open the byte pipe to one server: a child process or an HTTP endpoint."""
        if spec.transport == "stdio":
            command, args = spec.stdio_command()
            params = StdioServerParameters(command=command, args=args, env=spec.child_env())
            kwargs = {"errlog": self.errlog} if self.errlog is not None else {}
            async with stdio_client(params, **kwargs) as (read, write):
                yield read, write
        elif spec.transport == "http":
            if not spec.url:
                raise ValueError(f"{spec.name} has transport=http but no url.")
            credentials = spec.oauth_credentials() if spec.oauth_issuer else None
            if spec.oauth_issuer and credentials is None:
                raise ValueError("Set SENTINELX_OAUTH_CLIENT_SECRET to reach OAuth servers.")
            if credentials is not None:
                client = oauth_http_client(
                    spec.url,
                    issuer=spec.oauth_issuer,
                    client_id=credentials[0],
                    client_secret=credentials[1],
                    scope=spec.oauth_scope,
                )
            else:
                client = None  # an unauthenticated HTTP server (e.g. a local test)
            async with contextlib.AsyncExitStack() as stack:
                if client is not None:
                    await stack.enter_async_context(client)
                read, write = await stack.enter_async_context(
                    streamable_http_client(spec.url, http_client=client)
                )
                yield read, write
        else:
            raise ValueError(f"Unknown transport {spec.transport!r} for {spec.name}.")

    def _elicitation_callback(self, server: str):
        """Adapt our simple handler to the SDK's elicitation callback, with an audit trail."""
        handler = self.elicitation_handler
        if handler is None:
            return None  # not advertised: servers must not expect answers from us

        async def callback(context, params: types.ElicitRequestParams):
            schema = getattr(params, "requested_schema", None)
            if schema is None:  # URL-mode elicitation (open a web page): not supported here
                write_audit({"event": "elicitation", "server": server, "action": "decline"})
                return types.ElicitResult(action="decline")
            try:
                answer = await handler(server, params.message, schema)
            except Exception:  # noqa: BLE001 - a broken handler must not hang the server
                answer, action = None, "cancel"
            else:
                action = "accept" if answer is not None else "decline"
            record = {"event": "elicitation", "server": server, "action": action}
            write_audit(record)
            self.trace.append({**record, "message": params.message})
            return types.ElicitResult(action=action, content=answer)

        return callback

    async def _serve(self, state: ServerState, ready: asyncio.Event, stop: asyncio.Event) -> None:
        try:
            async with self._transport(state.spec) as (read, write):
                async with ClientSession(
                    read,
                    write,
                    elicitation_callback=self._elicitation_callback(state.spec.name),
                ) as session:
                    init = await asyncio.wait_for(session.initialize(), self.connect_timeout)
                    await self._discover(state, session, init)
                    state.session = session
                    state.healthy, state.error = True, None
                    state.connected_at = time.time()
                    ready.set()
                    await stop.wait()
        except Exception as error:  # noqa: BLE001 - any failure makes the server unhealthy
            state.error = f"{type(error).__name__}: {error}"
        finally:
            state.session = None
            state.healthy = False
            ready.set()

    async def _discover(self, state: ServerState, session: ClientSession, init) -> None:
        state.protocol_version = str(init.protocol_version)
        state.server_version = getattr(init.server_info, "version", None)
        state.tools = {t.name: t for t in await self._list_all(session.list_tools, "tools")}
        caps = init.capabilities
        if caps.resources is not None:
            resources = await self._list_all(session.list_resources, "resources")
            state.resources = [
                {"uri": str(r.uri), "name": r.name, "description": r.description} for r in resources
            ]
            templates = await self._list_all(session.list_resource_templates, "resource_templates")
            state.resource_templates = [
                {"uri_template": t.uri_template, "name": t.name, "description": t.description}
                for t in templates
            ]
        if caps.prompts is not None:
            prompts = await self._list_all(session.list_prompts, "prompts")
            state.prompts = [
                {
                    "name": p.name,
                    "description": p.description,
                    "arguments": [a.name for a in (p.arguments or [])],
                }
                for p in prompts
            ]

    @staticmethod
    async def _list_all(method, attribute: str) -> list:
        """Call a paginated list method until the server stops returning a cursor."""
        items, cursor = [], None
        for _ in range(50):  # hard stop in case a server keeps returning cursors
            params = types.PaginatedRequestParams(cursor=cursor) if cursor else None
            result = await method(params=params)
            items.extend(getattr(result, attribute))
            cursor = result.next_cursor
            if not cursor:
                break
        return items

    async def _stop(self, state: ServerState) -> None:
        if state.stop is not None:
            state.stop.set()
        if state.task is not None:
            try:
                await asyncio.wait_for(state.task, 10)
            except (TimeoutError, asyncio.CancelledError, Exception):  # noqa: BLE001
                state.task.cancel()
        state.task, state.stop, state.session, state.healthy = None, None, None, False

    async def close(self) -> None:
        for state in self.states.values():
            await self._stop(state)

    async def reconnect(self, server: str) -> bool:
        state = self.states[server]
        # Do not hammer a server that just failed to start: fail fast for a while.
        recent = state.last_reconnect_failure
        if recent is not None and time.time() - recent < RECONNECT_COOLDOWN:
            return False
        await self._stop(state)
        await self._connect(state)
        state.last_reconnect_failure = None if state.healthy else time.time()
        write_audit({"event": "server_reconnected", "server": server, "healthy": state.healthy})
        # Shows up as a marker on the tool-call span that triggered the reconnect.
        trace.get_current_span().add_event(
            "mcp.server_reconnected", {"sentinelx.mcp.server": server, "healthy": state.healthy}
        )
        return state.healthy

    # ----- discovery --------------------------------------------------------
    def owner(self, tool: str) -> str | None:
        for name, state in self.states.items():
            if tool in state.tools:
                return name
        return None

    def tool_catalog(self, role: str | None = None) -> list[dict[str, Any]]:
        catalog = []
        for name, state in self.states.items():
            for tool in state.tools.values():
                decision = self.policy.check(role, name, tool.name) if role else None
                if role and not decision.allowed:
                    continue
                catalog.append(
                    {
                        "name": tool.name,
                        "server": name,
                        "description": tool.description or "",
                        "input_schema": tool.input_schema,
                        "class": self.policy.classify(name, tool.name),
                    }
                )
        return catalog

    def health(self) -> list[dict[str, Any]]:
        return [
            {
                "server": name,
                "description": s.spec.description,
                "transport": s.spec.transport,
                "healthy": s.healthy,
                "error": s.error,
                "protocol_version": s.protocol_version,
                "tools": len(s.tools),
                "resources": len(s.resources) + len(s.resource_templates),
                "prompts": len(s.prompts),
                "calls": s.calls,
                "failures": s.failures,
            }
            for name, s in self.states.items()
        ]

    def capabilities(self) -> dict[str, Any]:
        return {
            name: {
                "tools": sorted(s.tools),
                "resources": s.resources,
                "resource_templates": s.resource_templates,
                "prompts": s.prompts,
            }
            for name, s in self.states.items()
        }

    async def read_resource(self, server: str, uri: str) -> str:
        state = self.states[server]
        if not state.healthy or state.session is None:
            raise ConnectionError(f"{server} is not connected.")
        result = await asyncio.wait_for(state.session.read_resource(uri), self.call_timeout)
        return "\n".join(getattr(c, "text", "") for c in result.contents)

    async def get_prompt(self, server: str, name: str, arguments: dict[str, str]) -> str:
        state = self.states[server]
        if not state.healthy or state.session is None:
            raise ConnectionError(f"{server} is not connected.")
        result = await asyncio.wait_for(
            state.session.get_prompt(name, arguments), self.call_timeout
        )
        return "\n".join(getattr(m.content, "text", "") for m in result.messages)

    # ----- calling tools ------------------------------------------------------
    async def call(
        self,
        tool: str,
        arguments: dict[str, Any] | None,
        role: str,
        on_progress: ProgressHandler | None = None,
    ) -> ToolCallResult:
        """Run one tool call, traced as a span and counted in the tool-call metrics.

        The span wraps everything SentinelX adds around the MCP request (policy,
        schema check, reconnect and retry). The MCP SDK opens its own client span
        for the request itself inside it, and passes the trace on to the server.
        Argument *names* are recorded, never their values.
        """
        attributes = {
            "gen_ai.operation.name": "execute_tool",
            "gen_ai.tool.name": tool,
            "sentinelx.role": role,
        }
        if isinstance(arguments, dict):
            attributes["sentinelx.tool.argument_names"] = sorted(arguments)
        with telemetry.tracer.start_as_current_span(
            f"mcp.tool_call {tool}", attributes=attributes
        ) as span:
            result = await self._call(tool, arguments, role, on_progress)
            outcome = "denied" if result.denied else ("ok" if result.success else "error")
            span.set_attributes(
                {
                    "sentinelx.mcp.server": result.server or "none",
                    "sentinelx.tool.outcome": outcome,
                    "sentinelx.tool.duration_ms": result.duration_ms,
                }
            )
            if not result.success:
                telemetry.mark_error(span, (result.error or "")[:200])
        labels = {
            "sentinelx.mcp.server": result.server or "none",
            "gen_ai.tool.name": tool,
            "sentinelx.role": role,
            "sentinelx.tool.outcome": outcome,
        }
        telemetry.tool_calls.add(1, labels)
        telemetry.tool_call_duration.record(result.duration_ms, labels)
        return result

    async def _call(
        self,
        tool: str,
        arguments: dict[str, Any] | None,
        role: str,
        on_progress: ProgressHandler | None = None,
    ) -> ToolCallResult:
        arguments = arguments if arguments is not None else {}
        server = self.owner(tool)
        started = time.perf_counter()
        progress_updates = 0

        async def progress(value: float, total: float | None, message: str | None) -> None:
            nonlocal progress_updates
            progress_updates += 1
            if on_progress is not None:
                await on_progress(value, total, message)

        def finish(result: ToolCallResult, event: str) -> ToolCallResult:
            result.duration_ms = round((time.perf_counter() - started) * 1000, 1)
            result.progress_updates = progress_updates
            record = {
                "event": event,
                "role": role,
                "server": result.server,
                "tool": tool,
                "arguments": arguments if isinstance(arguments, dict) else {},
                "success": result.success,
                "duration_ms": result.duration_ms,
                "error": result.error,
                "progress_updates": progress_updates,
            }
            write_audit(record)
            self.trace.append(record)
            return result

        if server is None:
            return finish(
                ToolCallResult(
                    tool,
                    None,
                    arguments,
                    False,
                    error="No connected server offers this tool.",
                    denied=True,
                ),
                "tool_call_denied",
            )
        decision = self.policy.check(role, server, tool)
        if not decision.allowed:
            return finish(
                ToolCallResult(tool, server, arguments, False, error=decision.reason, denied=True),
                "tool_call_denied",
            )
        state = self.states[server]
        try:
            validate_arguments(arguments, state.tools[tool].input_schema)
        except SchemaError as error:
            return finish(
                ToolCallResult(tool, server, arguments, False, error=str(error), denied=True),
                "tool_call_denied",
            )

        for attempt in (1, 2):
            if not state.healthy or state.session is None:
                if attempt == 2 or not await self.reconnect(server):
                    state.failures += 1
                    return finish(
                        ToolCallResult(
                            tool,
                            server,
                            arguments,
                            False,
                            error=f"{server} is unavailable: {state.error}",
                        ),
                        "tool_call_failed",
                    )
            try:
                state.calls += 1
                # Passing a progress callback makes the SDK put a progressToken in
                # the request, which is the server's permission to send progress.
                raw = await asyncio.wait_for(
                    state.session.call_tool(tool, arguments, progress_callback=progress),
                    self.call_timeout,
                )
            except asyncio.CancelledError:
                # The caller gave up (e.g. a user stopped the investigation). The
                # SDK has already told the server to stop; record it and re-raise.
                finish(
                    ToolCallResult(tool, server, arguments, False, error="Cancelled by caller."),
                    "tool_call_cancelled",
                )
                raise
            except TimeoutError:
                # wait_for cancelled the request, which also cancels it on the server.
                state.failures += 1
                return finish(
                    ToolCallResult(
                        tool,
                        server,
                        arguments,
                        False,
                        error=f"Timed out after {self.call_timeout}s.",
                    ),
                    "tool_call_failed",
                )
            except Exception as error:  # noqa: BLE001 - a broken pipe etc.: reconnect and retry once
                state.healthy, state.error = False, f"{type(error).__name__}: {error}"
                if attempt == 1:
                    continue
                state.failures += 1
                return finish(
                    ToolCallResult(tool, server, arguments, False, error=state.error),
                    "tool_call_failed",
                )
            if raw.is_error:
                state.failures += 1
                message = " ".join(getattr(c, "text", "") for c in raw.content) or "Tool error."
                return finish(
                    ToolCallResult(tool, server, arguments, False, error=message[:1000]),
                    "tool_call_failed",
                )
            return finish(
                ToolCallResult(
                    tool,
                    server,
                    arguments,
                    True,
                    result=format_result(raw),
                    needs_human_approval=decision.needs_human_approval,
                ),
                "tool_call_completed",
            )
        raise AssertionError("unreachable")
