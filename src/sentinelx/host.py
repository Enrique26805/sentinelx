"""A small local MCP host for SentinelX's SIEM server."""

import argparse
import asyncio
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SERVER_SCRIPT = PROJECT_ROOT / "src" / "sentinelx" / "servers" / "siem_server.py"
AUDIT_LOG = PROJECT_ROOT / "data" / "audit" / "mcp_tool_calls.jsonl"
ALLOWED_TOOLS = frozenset({"count_events", "get_events_by_ip"})


def write_audit_record(
    event: str,
    tool_name: str,
    arguments: dict[str, Any],
    *,
    error: str | None = None,
) -> None:
    """Append one structured record to the local JSON Lines audit log."""
    record: dict[str, Any] = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event": event,
        "tool": tool_name,
        "arguments": arguments,
    }
    if error is not None:
        record["error"] = error

    AUDIT_LOG.parent.mkdir(parents=True, exist_ok=True)
    with AUDIT_LOG.open("a", encoding="utf-8") as log_file:
        log_file.write(json.dumps(record) + "\n")


def validate_tool_request(tool_name: str, ip: str | None) -> dict[str, str]:
    """Enforce the host's small allowlist and build tool arguments."""
    if tool_name not in ALLOWED_TOOLS:
        raise PermissionError(f"Tool {tool_name!r} is not allowed by this host.")
    if tool_name == "get_events_by_ip":
        if not ip:
            raise ValueError("The get_events_by_ip tool requires --ip.")
        return {"ip": ip}
    if ip is not None:
        raise ValueError("--ip is only valid with get_events_by_ip.")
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


async def run_host(*, list_tools: bool, tool_name: str | None, arguments: dict[str, str]) -> int:
    """Connect to the SIEM server, discover its tools, and optionally call one."""
    if not list_tools:
        if tool_name is None:
            raise ValueError("Specify --list-tools or --tool.")
        try:
            permitted_arguments = validate_tool_request(tool_name, arguments.get("ip"))
        except (PermissionError, ValueError) as error:
            write_audit_record("tool_call_denied", tool_name, arguments, error=str(error))
            print(str(error), file=sys.stderr)
            return 2
        if arguments != permitted_arguments:
            message = "The host rejected unexpected tool arguments."
            write_audit_record("tool_call_denied", tool_name, arguments, error=message)
            print(message, file=sys.stderr)
            return 2

    server_params = StdioServerParameters(
        command="uv",
        args=[
            "run",
            "--locked",
            "mcp",
            "run",
            str(SERVER_SCRIPT.relative_to(PROJECT_ROOT)),
        ],
        cwd=PROJECT_ROOT,
    )

    async with stdio_client(server_params, errlog=sys.stderr) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await session.initialize()
            discovered_tools = {tool.name: tool for tool in (await session.list_tools()).tools}

            if list_tools:
                for tool in discovered_tools.values():
                    access = "allowed" if tool.name in ALLOWED_TOOLS else "blocked by host policy"
                    print(f"{tool.name} ({access})")
                    if tool.description:
                        print(f"  {tool.description}")
                return 0

            if tool_name is None:
                raise ValueError("Specify --list-tools or --tool.")
            if tool_name not in discovered_tools:
                write_audit_record("tool_call_denied", tool_name, arguments)
                print(f"Server does not provide tool {tool_name!r}.", file=sys.stderr)
                return 2

            write_audit_record("tool_call_started", tool_name, arguments)
            try:
                result = await session.call_tool(tool_name, arguments)
            except Exception as error:
                write_audit_record(
                    "tool_call_failed",
                    tool_name,
                    arguments,
                    error=str(error),
                )
                raise

            event = "tool_call_failed" if result.is_error else "tool_call_completed"
            write_audit_record(event, tool_name, arguments)

            output = format_tool_result(result)
            print(json.dumps(output, indent=2))
            print(f"\nAudit log: {AUDIT_LOG}")
            return 1 if result.is_error else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Connect to SentinelX's local SIEM MCP server.")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--list-tools", action="store_true", help="discover available SIEM tools")
    mode.add_argument("--tool", help="call an approved tool")
    parser.add_argument("--ip", help="source IP for get_events_by_ip")
    args = parser.parse_args()

    if args.list_tools:
        if args.ip is not None:
            parser.error("--ip can only be used with --tool get_events_by_ip.")
        return asyncio.run(run_host(list_tools=True, tool_name=None, arguments={}))

    try:
        arguments = validate_tool_request(args.tool, args.ip)
    except PermissionError as error:
        write_audit_record("tool_call_denied", args.tool, {"ip": args.ip} if args.ip else {})
        parser.error(str(error))
    except ValueError as error:
        parser.error(str(error))

    return asyncio.run(run_host(list_tools=False, tool_name=args.tool, arguments=arguments))
