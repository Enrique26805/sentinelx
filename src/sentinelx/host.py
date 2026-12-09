"""A small local MCP host for SentinelX's SIEM server."""

import argparse
import asyncio
import json
import sys
from contextlib import AsyncExitStack
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SERVER_SCRIPTS = {
    "sentinelx-siem": PROJECT_ROOT / "src" / "sentinelx" / "servers" / "siem_server.py",
    "sentinelx-threat-intel": (
        PROJECT_ROOT / "src" / "sentinelx" / "servers" / "threat_intel_server.py"
    ),
    "sentinelx-endpoint": (
        PROJECT_ROOT / "src" / "sentinelx" / "servers" / "endpoint_server.py"
    ),
    "sentinelx-network": PROJECT_ROOT / "src" / "sentinelx" / "servers" / "network_server.py",
}
AUDIT_LOG = PROJECT_ROOT / "data" / "audit" / "mcp_tool_calls.jsonl"
ALLOWED_TOOLS = {
    "sentinelx-siem": frozenset({"count_events", "get_events_by_ip"}),
    "sentinelx-threat-intel": frozenset({"lookup_ip_reputation"}),
    "sentinelx-endpoint": frozenset({"lookup_user_endpoint"}),
    "sentinelx-network": frozenset({"get_network_activity_by_ip"}),
}
IP_TOOLS = frozenset(
    {"get_events_by_ip", "lookup_ip_reputation", "get_network_activity_by_ip"}
)
USER_TOOLS = frozenset({"lookup_user_endpoint"})


def write_audit_record(
    event: str,
    tool_name: str,
    arguments: dict[str, Any],
    *,
    server_name: str | None = None,
    error: str | None = None,
) -> None:
    """Append one structured record to the local JSON Lines audit log."""
    record: dict[str, Any] = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event": event,
        "tool": tool_name,
        "arguments": arguments,
    }
    if server_name is not None:
        record["server"] = server_name
    if error is not None:
        record["error"] = error

    AUDIT_LOG.parent.mkdir(parents=True, exist_ok=True)
    with AUDIT_LOG.open("a", encoding="utf-8") as log_file:
        log_file.write(json.dumps(record) + "\n")


def validate_tool_request(
    tool_name: str,
    ip: str | None = None,
    username: str | None = None,
) -> dict[str, str]:
    """Enforce the host's small allowlist and build tool arguments."""
    if not any(tool_name in allowed for allowed in ALLOWED_TOOLS.values()):
        raise PermissionError(f"Tool {tool_name!r} is not allowed by this host.")
    if tool_name in IP_TOOLS:
        if not ip:
            raise ValueError(f"The {tool_name} tool requires an IP address.")
        if username is not None:
            raise ValueError("--username is only valid with lookup_user_endpoint.")
        return {"ip": ip}
    if tool_name in USER_TOOLS:
        if not username:
            raise ValueError(f"The {tool_name} tool requires a username.")
        if ip is not None:
            raise ValueError("--ip is not valid with lookup_user_endpoint.")
        return {"username": username}
    if ip is not None or username is not None:
        raise ValueError("This tool does not accept --ip or --username.")
    return {}


def format_tool_result(result: Any) -> Any:
    """Return structured data where available, parsing JSON text otherwise."""
    if result.structured_content is not None:
        return result.structured_content

    text_blocks = [item.text for item in result.content if hasattr(item, "text")]
    if len(text_blocks) == 1:
        try:
            return json.loads(text_blocks[0])
        except json.JSONDecodeError:
            return text_blocks[0]
    return [item.model_dump(mode="json") for item in result.content]


def extract_usernames(events_result: Any) -> list[str]:
    """Collect distinct usernames from a SIEM IP-search result."""
    if not isinstance(events_result, dict):
        return []
    events = events_result.get("events")
    if not isinstance(events, list):
        return []
    return sorted(
        {
            event["user"]
            for event in events
            if isinstance(event, dict)
            and isinstance(event.get("user"), str)
            and event["user"]
        }
    )


async def call_tool(
    session: ClientSession,
    server_name: str,
    tool_name: str,
    arguments: dict[str, str],
) -> tuple[Any, bool]:
    """Call one tool and record the result in the audit log."""
    write_audit_record("tool_call_started", tool_name, arguments, server_name=server_name)
    try:
        result = await session.call_tool(tool_name, arguments)
    except Exception as error:
        write_audit_record(
            "tool_call_failed",
            tool_name,
            arguments,
            server_name=server_name,
            error=str(error),
        )
        raise

    event = "tool_call_failed" if result.is_error else "tool_call_completed"
    write_audit_record(event, tool_name, arguments, server_name=server_name)
    return format_tool_result(result), not result.is_error


async def run_host(
    *,
    list_tools: bool,
    tool_name: str | None,
    arguments: dict[str, str],
    investigate_ip: str | None = None,
) -> int:
    """Connect to all configured local MCP servers, discover, and call approved tools."""
    async with AsyncExitStack() as stack:
        tools: dict[str, tuple[str, ClientSession, Any]] = {}

        for server_name, server_script in SERVER_SCRIPTS.items():
            server_params = StdioServerParameters(
                command="uv",
                args=[
                    "run",
                    "--locked",
                    "mcp",
                    "run",
                    str(server_script.relative_to(PROJECT_ROOT)),
                ],
                cwd=PROJECT_ROOT,
            )
            read_stream, write_stream = await stack.enter_async_context(
                stdio_client(server_params, errlog=sys.stderr)
            )
            session = await stack.enter_async_context(ClientSession(read_stream, write_stream))
            await session.initialize()

            for server_tool in (await session.list_tools()).tools:
                if server_tool.name in tools:
                    raise RuntimeError(f"Multiple MCP servers expose {server_tool.name!r}.")
                tools[server_tool.name] = (server_name, session, server_tool)

        if list_tools:
            for tool_name_found, (server_name, _, server_tool) in tools.items():
                access = (
                    "allowed"
                    if tool_name_found in ALLOWED_TOOLS[server_name]
                    else "blocked by host policy"
                )
                print(f"{server_name}: {tool_name_found} ({access})")
                if server_tool.description:
                    print(f"  {server_tool.description}")
            return 0

        requests = (
            [
                ("get_events_by_ip", {"ip": investigate_ip}),
                ("lookup_ip_reputation", {"ip": investigate_ip}),
                ("get_network_activity_by_ip", {"ip": investigate_ip}),
            ]
            if investigate_ip is not None
            else [(tool_name, arguments)]
        )
        output: dict[str, Any] = {}
        all_calls_succeeded = True

        for requested_tool, requested_arguments in requests:
            if requested_tool is None:
                raise ValueError("Specify --list-tools, --tool, or --investigate-ip.")
            server_name = next(
                (
                    name
                    for name, allowed in ALLOWED_TOOLS.items()
                    if requested_tool in allowed
                ),
                None,
            )
            if server_name is None or requested_tool not in tools:
                write_audit_record(
                    "tool_call_denied",
                    requested_tool,
                    requested_arguments,
                    server_name=server_name,
                    error="Tool is not provided by an approved server.",
                )
                print(f"Tool {requested_tool!r} is not available.", file=sys.stderr)
                return 2

            result, succeeded = await call_tool(
                tools[requested_tool][1],
                server_name,
                requested_tool,
                requested_arguments,
            )
            output[requested_tool] = {"server": server_name, "result": result}
            all_calls_succeeded = all_calls_succeeded and succeeded

            if requested_tool == "get_events_by_ip" and investigate_ip is not None:
                endpoint_tool = tools.get("lookup_user_endpoint")
                if endpoint_tool is None:
                    raise RuntimeError("The approved endpoint lookup tool was not discovered.")
                endpoint_results = []
                for username in extract_usernames(result):
                    endpoint_result, endpoint_succeeded = await call_tool(
                        endpoint_tool[1],
                        "sentinelx-endpoint",
                        "lookup_user_endpoint",
                        {"username": username},
                    )
                    endpoint_results.append(endpoint_result)
                    all_calls_succeeded = all_calls_succeeded and endpoint_succeeded
                output["lookup_user_endpoint"] = {
                    "server": "sentinelx-endpoint",
                    "result": endpoint_results,
                }

        print(json.dumps(output, indent=2))
        print(f"\nAudit log: {AUDIT_LOG}")
        return 0 if all_calls_succeeded else 1


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Connect to SentinelX's local mock security-data servers."
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--list-tools", action="store_true", help="discover tools from all servers")
    mode.add_argument("--tool", help="call an approved tool")
    mode.add_argument(
        "--investigate-ip",
        metavar="IP",
        help="query all mock data sources for one IP and look up matched users",
    )
    parser.add_argument("--ip", help="IP address for a lookup tool")
    parser.add_argument("--username", help="username for lookup_user_endpoint")
    args = parser.parse_args()

    if args.list_tools:
        if args.ip is not None or args.username is not None:
            parser.error("--ip and --username can only be used with --tool.")
        return asyncio.run(
            run_host(list_tools=True, tool_name=None, arguments={})
        )

    if args.investigate_ip is not None:
        if args.ip is not None or args.username is not None:
            parser.error("--ip and --username cannot be combined with --investigate-ip.")
        return asyncio.run(
            run_host(
                list_tools=False,
                tool_name=None,
                arguments={},
                investigate_ip=args.investigate_ip,
            )
        )

    try:
        arguments = validate_tool_request(args.tool, args.ip, args.username)
    except PermissionError as error:
        write_audit_record(
            "tool_call_denied",
            args.tool,
            {"ip": args.ip, "username": args.username},
        )
        parser.error(str(error))
    except ValueError as error:
        parser.error(str(error))

    return asyncio.run(run_host(list_tools=False, tool_name=args.tool, arguments=arguments))
