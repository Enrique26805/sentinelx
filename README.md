# SentinelX

SentinelX is a learning project for building an AI-assisted Security Operations
Center (SOC). It currently uses fictional authentication events and a local
SIEM MCP server; it does not connect to a real organization's systems.

## Run the MCP Inspector

From the project folder:

```powershell
uv run --locked mcp dev src\sentinelx\servers\siem_server.py
```

The Inspector can show the server's tools, resource, and prompt. The SIEM server
communicates with local clients over standard input/output (stdio).

## Run the SentinelX host

The host starts the SIEM server as a child process, connects to it over stdio,
and discovers its tools:

```powershell
uv run --locked sentinelx --list-tools
```

Only the two read-only SIEM tools are allowed by the host:

```powershell
uv run --locked sentinelx --tool count_events
uv run --locked sentinelx --tool get_events_by_ip --ip 203.0.113.45
```

Each tool invocation is recorded in the local, Git-ignored file
`data\audit\mcp_tool_calls.jsonl`. The host's allowlist is a simple permission
boundary for this learning phase, not a complete production authorization
system.

## MCP building blocks

- **Tools** perform an operation, such as counting events or filtering by IP.
- **Resources** expose read-only context, such as the event-count summary.
- **Prompts** provide a reusable investigation instruction; they do not call an
  AI model by themselves.
- **The host/client** connects to a server, discovers its tools, applies its
  local allowlist, and records tool calls.
