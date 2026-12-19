# Backend 5: the agent, anomalies, threat intel and knowledge through the API

Brief phases covered: **Phase 9** (agent execution trace, approval interface,
MCP server health) joining up **Phase 6** (anomaly detection), **Phase 7**
(the LangGraph agent) and **Phase 8** (RAG) through the API.

## What we built

1. **Agent mode runs the rebuilt LangGraph agent** (`sentinelx.agentic`).
   Its *planner* picks each tool: `heuristic` (rule-based, the default, needs
   nothing installed) or `ollama` (a local language model). The agent only
   reads (MCP role `agent`); the engine's scoring then assesses what it found.
2. **Human approval through the API.** The agent runs with
   `approval_mode="defer"`: proposed response actions come back as *pending*
   decisions. With `"open_case": true` the API files a case and one approval
   request per action (MCP role `workflow`), which then appear in
   `GET /approvals` with the investigation's ID, waiting for an admin.
3. **Knowledge citations** on every investigation report: for each matched
   ATT&CK technique the API asks the knowledge server (RAG) for reference
   passages and stores them in `report.knowledge`, apart from the evidence.
4. **Read-only lookup endpoints**: `GET /anomalies`, `GET /anomalies/ip/{ip}`,
   `GET /threat-intel?type=&value=`, `GET /knowledge/search?q=`,
   `GET /knowledge/documents/{doc_id}`.
5. **MCP observability**: `GET /mcp/servers` (health, transport, tool count,
   calls and failures for all seven servers) and `GET /mcp/tools` (every tool
   with its permission class).
6. **A long-lived MCP gateway** so those lookups take milliseconds.

## Concepts to understand

### Why a long-lived connection (a gateway)
Starting seven MCP servers takes several seconds. An investigation can afford
that once; a dashboard asking for one IP's reputation cannot. `gateway.py`
keeps one `MCPConnectionManager` open for the API's whole life: the first
lookup pays the start-up cost (about 8 seconds here), later ones take about
15 milliseconds. This is the same idea as a database connection pool.

### One task owns the connection
The MCP stdio client opens *async context managers* (the subprocess, the
session). Python's async libraries require a context to be closed by the same
task that opened it. So the gateway starts one background task that connects,
waits until the API shuts down, and then closes; request handlers only send
calls over the open sessions. Without this, shutdown fails with "attempted to
exit cancel scope in a different task".

### Least privilege per caller
The same MCP servers are used with different roles: dashboard lookups use
`viewer` (read only), the agent uses `agent` (read only), and only the
deterministic workflow may write case files (`workflow`). The policy lives in
one place, `sentinelx/mcp_client/policy.py`, and every call is audited there.

### Retrieved knowledge is not evidence
A runbook saying "brute force often precedes account takeover" does not
prove that it happened here. Reports therefore keep `evidence` (what the
tools observed in the logs) and `knowledge` (cited reference material, each
passage tagged `retrieved_knowledge` and linked to the technique it explains)
separate, and the dashboard can show them differently.

### Translating tool errors into HTTP
`intel.py` maps MCP outcomes to status codes: the tool rejected the input
(an invalid hash) is `422`, a server that is down or timed out is `503`, a
policy denial is `403`. Clients can then react correctly, for example retry a
`503` but not a `422`.

### One shape for many sources
The threat-intel server answers CVE lookups in a different shape from IP or
hash lookups. `GET /threat-intel` normalises all of them into one response
(`type, value, found, label, confidence, reason, tags, simulated, source`)
and keeps the original answer in `details`, so nothing is lost.

## Files

| File | Responsibility |
| --- | --- |
| `src/sentinelx/backend/gateway.py` | the long-lived MCP connection for lookups |
| `src/sentinelx/backend/api/intel.py` | anomalies, threat intel, knowledge, MCP health routes |
| `src/sentinelx/backend/investigations.py` | agent runner on `sentinelx.agentic`, knowledge enrichment, swappable MCP connections |
| `src/sentinelx/backend/migrations/versions/0005_...py` | `investigations.planner` |
| `tests/backend/local_mcp.py` | in-process stand-ins for the MCP connections (with the real policy) |
| `tests/backend/test_backend_intel.py` | lookup endpoint tests |

## Commands (from the project folder)

```shell
uv run --locked python -m sentinelx.backend migrate
uv run --locked python -m sentinelx.backend serve
```

Then (in PowerShell use `curl.exe`):

```shell
curl "http://127.0.0.1:8000/api/v1/anomalies?limit=3"
curl "http://127.0.0.1:8000/api/v1/threat-intel?type=ip&value=203.0.113.45"
curl "http://127.0.0.1:8000/api/v1/knowledge/search?q=password%20spraying"
curl http://127.0.0.1:8000/api/v1/mcp/servers
curl -X POST http://127.0.0.1:8000/api/v1/investigations -H "content-type: application/json" -d "{\"mode\": \"agent\", \"request\": \"Investigate 203.0.113.45\", \"open_case\": true}"
curl "http://127.0.0.1:8000/api/v1/approvals?status=pending"
```

The first lookup waits a few seconds while the servers start.

## Tests and expected results

```shell
uv run --locked pytest tests/backend
```

The tests swap the live MCP connections for in-process functions that still
apply the real permission policy, so they are fast; one test still runs the
engine over the real servers. CI runs the backend tests on PostgreSQL too.

## Common errors

- **The first `/anomalies` call is slow**: the gateway is starting the MCP
  servers; later calls are fast.
- **`503` from a lookup**: that MCP server is down; `GET /mcp/servers` shows
  which and why.
- **Agent investigation fails with "names no IP..."**: the agent starts from
  indicators in the request text; include an IP, user, host, domain, hash or CVE.
- **`"planner": "ollama"` fails**: Ollama is not running or the model is not
  pulled. Use the default heuristic planner.

## Knowledge check

1. Why does the API keep one MCP connection open instead of connecting per request?
2. Why must the same task open and close the MCP connection?
3. Which MCP role does each caller use, and why may only `workflow` write?
4. Why are knowledge passages stored apart from evidence?
5. When does a lookup return `422` and when `503`?

## Interview talking points

- "The API talks to the security tools only through MCP, with a pooled,
  long-lived connection for interactive lookups and per-run connections for
  investigations, under a role-based tool policy."
- "The agent proposes response actions but cannot write; filing approval
  requests is a separate, deterministic step, and deciding them needs an admin."
- "RAG output is labelled and cited reference material, never mixed with
  observed evidence."
- "Tool failures map to meaningful HTTP codes, and server health is exposed
  for the dashboard."

## Definition of done

- Agent mode with the heuristic planner completes, files approval requests
  with `open_case`, and stores its trace, narrative and decisions.
- Anomaly, threat-intel and knowledge lookups work through the API, and
  `/mcp/servers` lists seven healthy servers.
