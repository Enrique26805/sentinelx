# SentinelX

SentinelX is a learning project for building an AI-assisted Security Operations
Center (SOC). It currently uses fictional authentication events and local MCP
servers; it does not connect to a real organization's systems or threat feeds.

## Run the MCP Inspector

From the project folder:

```powershell
uv run --locked mcp dev src\sentinelx\servers\siem_server.py
```

The Inspector can show the server's tools, resource, and prompt. The SIEM server
communicates with local clients over standard input/output (stdio).

## Run the SentinelX host

The host starts the SIEM, mock threat-intelligence, mock endpoint-inventory,
and mock network servers as child processes, connects to them over stdio, and
discovers their tools:

```powershell
uv run --locked sentinelx --list-tools
```

Only these read-only tools are allowed by the host:

```powershell
uv run --locked sentinelx --tool count_events
uv run --locked sentinelx --tool get_events_by_ip --ip 203.0.113.45
uv run --locked sentinelx --tool lookup_ip_reputation --ip 203.0.113.45
uv run --locked sentinelx --tool lookup_user_endpoint --username jsmith
uv run --locked sentinelx --tool get_network_activity_by_ip --ip 203.0.113.45
```

You can ask the SIEM, threat-intelligence, and network servers about one IP in
one command. The host also looks up any usernames found in the SIEM events in
the mock endpoint inventory:

```powershell
uv run --locked sentinelx --investigate-ip 203.0.113.45
```

The threat-intelligence result is **fictional mock data**, not a real reputation
check. An `unknown` result means the IP is absent from the sample data; it does
not mean the IP is safe.
The endpoint result is also fictional inventory data, not a live check of a
computer or its running processes.
The network result is fictional data too; it does not query a real network.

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
- **The mock threat-intelligence server** demonstrates how a separate MCP
  service can provide IP reputation context without using an external API.
- **The mock endpoint server** maps a fictional username to the workstation
  assigned to that employee.
- **The mock network server** returns simulated network observations for the
  attack scenarios.
