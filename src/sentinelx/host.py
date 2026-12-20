"""A small local MCP host for SentinelX's SIEM server."""

import argparse
import asyncio
import ipaddress
import json
import os
import sys
from contextlib import AsyncExitStack
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from sentinelx.agent import run_investigation
from sentinelx.telemetry import configure_telemetry

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SERVER_SCRIPTS = {
    "sentinelx-siem": PROJECT_ROOT / "src" / "sentinelx" / "servers" / "siem_server.py",
    "sentinelx-threat-intel": (
        PROJECT_ROOT / "src" / "sentinelx" / "servers" / "threat_intel_server.py"
    ),
    "sentinelx-endpoint": (PROJECT_ROOT / "src" / "sentinelx" / "servers" / "endpoint_server.py"),
    "sentinelx-network": PROJECT_ROOT / "src" / "sentinelx" / "servers" / "network_server.py",
    "sentinelx-incident-response": (
        PROJECT_ROOT / "src" / "sentinelx" / "servers" / "incident_response_server.py"
    ),
}
AUDIT_LOG = PROJECT_ROOT / "data" / "audit" / "mcp_tool_calls.jsonl"
# Read-only tools the host lets anyone call. The incident-response server's
# write tools (create_incident, add_evidence, request_response_approval...) are
# discovered but blocked here; only the investigation workflow may use them.
ALLOWED_TOOLS = {
    "sentinelx-siem": frozenset(
        {
            "count_events",
            "get_events_by_ip",
            "get_events_by_user",
            "get_failed_logins",
            "get_successful_logins",
            "search_logs",
            "get_event_details",
            "correlate_ip_activity",
            "get_detection_alerts",
        }
    ),
    "sentinelx-threat-intel": frozenset(
        {
            "lookup_ip_reputation",
            "check_domain_reputation",
            "lookup_file_hash",
            "check_known_exploited_vulnerability",
        }
    ),
    "sentinelx-endpoint": frozenset(
        {
            "lookup_user_endpoint",
            "get_endpoint_alerts",
            "get_process_history",
            "get_user_activity",
            "get_file_events",
            "get_account_changes",
            "get_endpoint_status",
        }
    ),
    "sentinelx-network": frozenset(
        {
            "get_network_activity_by_ip",
            "get_connection_history",
            "identify_unusual_ports",
            "summarise_network_flows",
            "get_dns_queries",
            "detect_beaconing",
            "detect_port_scan",
        }
    ),
    "sentinelx-incident-response": frozenset(
        {
            "get_incident",
            "list_incidents",
            "generate_incident_report",
            "list_approved_changes",
            "get_approval_status",
        }
    ),
}
IP_TOOLS = frozenset(
    {
        "get_events_by_ip",
        "lookup_ip_reputation",
        "get_network_activity_by_ip",
        "correlate_ip_activity",
        "get_connection_history",
    }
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
        "timestamp": datetime.now(UTC).isoformat(),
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
    raw_args: str | None = None,
) -> dict[str, Any]:
    """Enforce the host's small allowlist and build tool arguments."""
    if not any(tool_name in allowed for allowed in ALLOWED_TOOLS.values()):
        raise PermissionError(f"Tool {tool_name!r} is not allowed by this host.")
    if raw_args is not None:
        if ip is not None or username is not None:
            raise ValueError("Use either --args or --ip/--username, not both.")
        try:
            parsed = json.loads(raw_args)
        except json.JSONDecodeError as error:
            raise ValueError(f"--args must be a JSON object: {error}") from error
        if not isinstance(parsed, dict):
            raise ValueError("--args must be a JSON object.")
        return parsed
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
            if isinstance(event, dict) and isinstance(event.get("user"), str) and event["user"]
        }
    )


async def call_tool(
    session: ClientSession,
    server_name: str,
    tool_name: str,
    arguments: dict[str, Any],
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


def validate_agent_tool_arguments(
    server_name: str,
    tool_name: str,
    arguments: dict[str, Any],
    input_schema: dict[str, Any],
) -> None:
    """Validate model-generated tool requests against host policy and MCP schema."""
    if tool_name not in ALLOWED_TOOLS.get(server_name, frozenset()):
        raise PermissionError(f"Tool {tool_name!r} is not allowed for {server_name}.")
    if not isinstance(arguments, dict):
        raise ValueError("Tool arguments must be a JSON object.")

    properties = input_schema.get("properties", {})
    required = input_schema.get("required", [])
    if not isinstance(properties, dict) or not isinstance(required, list):
        raise ValueError("The server advertised an invalid input schema.")
    if set(arguments) - set(properties):
        raise ValueError("Tool arguments include fields not declared by the server.")
    if set(required) - set(arguments):
        raise ValueError("Tool arguments are missing required fields.")

    expected_types = {
        "string": str,
        "integer": int,
        "number": (int, float),
        "boolean": bool,
        "object": dict,
        "array": list,
    }
    for key, value in arguments.items():
        property_schema = properties[key]
        expected_type = expected_types.get(property_schema.get("type"))
        if expected_type is not None and (
            not isinstance(value, expected_type)
            or isinstance(value, bool)
            and expected_type in (int, (int, float))
        ):
            raise ValueError(f"Argument {key!r} has the wrong type.")
        if property_schema.get("type") == "string" and not value.strip():
            raise ValueError(f"Argument {key!r} must not be empty.")

    if tool_name in IP_TOOLS:
        ip = arguments.get("ip")
        if not isinstance(ip, str):
            raise ValueError("IP lookup tools require a string 'ip' argument.")
        if not isinstance(ipaddress.ip_address(ip), ipaddress.IPv4Address):
            raise ValueError("These mock tools accept IPv4 addresses only.")


async def run_host(
    *,
    list_tools: bool,
    tool_name: str | None,
    arguments: dict[str, Any],
    investigate_ip: str | None = None,
    agent_request: str | None = None,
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

        if agent_request is not None:
            model_name = os.environ.get("SENTINELX_OLLAMA_MODEL", "qwen2.5:3b")
            available_tools = [
                {
                    "name": tool.name,
                    "server": server_name,
                    "description": tool.description or "",
                    "input_schema": tool.input_schema,
                }
                for tool_name_found, (server_name, _, tool) in tools.items()
                if tool_name_found in ALLOWED_TOOLS.get(server_name, frozenset())
            ]

            async def execute_agent_tool(
                selected_tool: str,
                selected_arguments: dict[str, Any],
            ) -> dict[str, Any]:
                tool_entry = tools.get(selected_tool)
                if tool_entry is None:
                    write_audit_record(
                        "tool_call_denied",
                        selected_tool,
                        selected_arguments if isinstance(selected_arguments, dict) else {},
                        error="Tool is not available from a connected server.",
                    )
                    return {
                        "tool": selected_tool,
                        "success": False,
                        "error": "Tool is not available from a connected server.",
                    }

                server_name, session, server_tool = tool_entry
                try:
                    validate_agent_tool_arguments(
                        server_name,
                        selected_tool,
                        selected_arguments,
                        server_tool.input_schema,
                    )
                except (PermissionError, ValueError, TypeError) as error:
                    write_audit_record(
                        "tool_call_denied",
                        selected_tool,
                        selected_arguments if isinstance(selected_arguments, dict) else {},
                        server_name=server_name,
                        error=str(error),
                    )
                    return {
                        "tool": selected_tool,
                        "server": server_name,
                        "success": False,
                        "error": str(error),
                    }

                result, succeeded = await call_tool(
                    session,
                    server_name,
                    selected_tool,
                    selected_arguments,
                )
                return {
                    "tool": selected_tool,
                    "server": server_name,
                    "arguments": selected_arguments,
                    "success": succeeded,
                    "result": result,
                }

            investigation = await run_investigation(
                agent_request,
                available_tools,
                execute_agent_tool,
                model_name=model_name,
            )
            print(
                json.dumps(
                    {
                        "report": investigation["report"],
                        "steps": investigation["steps"],
                        "evidence": investigation["evidence"],
                        "pending_actions": investigation["pending_actions"],
                    },
                    indent=2,
                )
            )
            print(f"\nAudit log: {AUDIT_LOG}")
            return (
                0
                if not investigation["pending_actions"]
                and all(item.get("success", False) for item in investigation["evidence"])
                else 1
            )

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
                (name for name, allowed in ALLOWED_TOOLS.items() if requested_tool in allowed),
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


async def run_investigate(text: str, create_case: bool, output: str) -> int:
    """Extract indicators from free text and investigate them across all servers."""
    from sentinelx.investigation import extract, investigate_live
    from sentinelx.investigation.report import render_markdown

    seeds = extract(text)
    if not seeds:
        print("No IP, user, host, domain, hash or CVE found in the request.", file=sys.stderr)
        return 2

    async def progress(kind: str, payload: dict[str, Any]) -> None:
        if kind == "evidence":
            mark = "ok " if payload["success"] else "ERR"
            print(
                f"  [{mark}] {payload['server']}.{payload['tool']}: {payload['summary']}",
                file=sys.stderr,
            )
        elif kind == "phase":
            print(f"- {payload['name']}", file=sys.stderr)

    print(f"Investigating {', '.join(f'{s.type} {s.value}' for s in seeds)}", file=sys.stderr)
    result = await investigate_live(seeds, create_case=create_case, progress=progress)
    print(render_markdown(result) if output == "markdown" else result.model_dump_json(indent=2))
    return 0


async def show_servers() -> int:
    from sentinelx.mcp_client import MCPConnectionManager

    async with MCPConnectionManager() as manager:
        print(
            json.dumps(
                {"health": manager.health(), "capabilities": manager.capabilities()}, indent=2
            )
        )
        return 0 if all(s["healthy"] for s in manager.health()) else 1


def ollama_model() -> str:
    return os.environ.get("SENTINELX_OLLAMA_MODEL", "qwen2.5:3b")


async def run_agent_cli(request: str, planner_name: str, approve: bool, output: str) -> int:
    from sentinelx.agentic import HeuristicPlanner, LLMPlanner
    from sentinelx.agentic.runner import run_agent_live
    from sentinelx.investigation.report import render_markdown

    planner = LLMPlanner.ollama(ollama_model()) if planner_name == "ollama" else HeuristicPlanner()

    async def progress(kind: str, payload: dict[str, Any]) -> None:
        if kind == "decision":
            target = payload["tool"] or "finish"
            print(f"  step {payload['step']}: {target} ({payload['outcome']})", file=sys.stderr)

    async def ask(payload: dict[str, Any]) -> dict[str, str]:
        print(payload["question"], file=sys.stderr)
        answers = {}
        for action in payload["actions"]:
            reply = input(f"  {action['action']} {action['target']}? [y/N] ").strip().lower()
            answers[action["key"]] = "approved" if reply in ("y", "yes") else "rejected"
        return answers

    run = await run_agent_live(
        request,
        planner=planner,
        approval_mode="interrupt" if approve else "defer",
        approver=ask if approve else None,
        progress=progress,
    )
    if run.status == "no_indicators":
        print("No IP, user, host, domain, hash or CVE found in the request.", file=sys.stderr)
        return 2
    if output == "json":
        print(json.dumps(run.to_dict(), indent=2, default=str))
        return 0
    print(render_markdown(run.assessment))
    print("## Agent narrative\n")
    print(run.narrative)
    print(
        f"\n(source: {run.narrative_source}; planner: {run.planner}; "
        f"{len(run.trace)} planning steps; stopped because: {run.finish_reason})"
    )
    if run.decisions:
        print("\n## Approval decisions (recorded only, nothing executed)\n")
        for key, value in run.decisions.items():
            print(f"- {key}: {value}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Connect to SentinelX's local mock security-data servers."
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--list-tools", action="store_true", help="discover tools from all servers")
    mode.add_argument("--tool", help="call an approved tool")
    mode.add_argument(
        "--detect",
        action="store_true",
        help="run brute force and password spray detection rules and score them",
    )
    mode.add_argument(
        "--investigate-ip",
        metavar="IP",
        help="query all mock data sources for one IP and look up matched users",
    )
    mode.add_argument(
        "--investigate",
        metavar="TEXT",
        help="run the deterministic investigation on the indicators found in TEXT",
    )
    mode.add_argument(
        "--servers",
        action="store_true",
        help="connect to every MCP server and show its health and capabilities",
    )
    mode.add_argument(
        "--agent",
        metavar="REQUEST",
        help="run the LangGraph investigation agent on a natural-language request",
    )
    mode.add_argument(
        "--evaluate",
        action="store_true",
        help="score the engine and the agent against the lab's answer key",
    )
    parser.add_argument(
        "--planner",
        choices=("heuristic", "ollama"),
        default="heuristic",
        help="with --agent/--evaluate: who chooses tools (ollama needs a running Ollama)",
    )
    parser.add_argument(
        "--approve",
        action="store_true",
        help="with --agent: pause and ask you to approve or reject each proposed action",
    )
    parser.add_argument(
        "--legacy-agent",
        action="store_true",
        help="with --agent: use the original Phase 4 agent instead",
    )
    parser.add_argument(
        "--create-case",
        action="store_true",
        help="with --investigate: open an incident case for a suspicious or malicious verdict",
    )
    parser.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="with --investigate: report format (default markdown)",
    )
    parser.add_argument("--ip", help="IP address for a lookup tool")
    parser.add_argument("--username", help="username for lookup_user_endpoint")
    parser.add_argument(
        "--args",
        metavar="JSON",
        help='tool arguments as a JSON object, e.g. \'{"hostname": "WS-001"}\'',
    )
    args = parser.parse_args()
    # Tracing for CLI runs, when SENTINELX_OTEL_ENABLED is set (a no-op otherwise).
    configure_telemetry("sentinelx-cli")

    if args.create_case and args.investigate is None:
        parser.error("--create-case only works with --investigate.")
    if args.format != "markdown" and args.investigate is None and args.agent is None:
        parser.error("--format only works with --investigate or --agent.")

    if args.list_tools:
        if args.ip is not None or args.username is not None:
            parser.error("--ip and --username can only be used with --tool.")
        return asyncio.run(run_host(list_tools=True, tool_name=None, arguments={}))

    if args.investigate is not None:
        return asyncio.run(run_investigate(args.investigate, args.create_case, args.format))

    if args.servers:
        return asyncio.run(show_servers())

    if args.detect:
        if args.ip is not None or args.username is not None:
            parser.error("--ip and --username cannot be combined with --detect.")
        from sentinelx.detections.__main__ import main as run_detections

        return run_detections()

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

    if args.evaluate:
        from sentinelx.agentic.evaluation import main as run_evaluation

        return run_evaluation(include_llm=args.planner == "ollama", model_name=ollama_model())

    if args.agent is not None and not args.legacy_agent:
        if args.ip is not None or args.username is not None:
            parser.error("--ip and --username cannot be combined with --agent.")
        return asyncio.run(run_agent_cli(args.agent, args.planner, args.approve, args.format))

    if args.agent is not None:
        if args.ip is not None or args.username is not None:
            parser.error("--ip and --username cannot be combined with --agent.")
        return asyncio.run(
            run_host(
                list_tools=False,
                tool_name=None,
                arguments={},
                agent_request=args.agent,
            )
        )

    try:
        arguments = validate_tool_request(args.tool, args.ip, args.username, args.args)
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
