# Backend 2: investigations, evidence and live progress

Brief phases covered: more of **Phase 9** (investigation management, evidence
viewer data, agent execution trace, live progress updates). It connects the
API to the MCP servers and to the LangGraph agent from Phase 7.

## What we built

1. **`POST /api/v1/investigations`** starts an investigation and answers at
   once with `202 Accepted`. The work runs in the background.
2. **Two runners.** `playbook` mode runs a fixed list of read-only MCP tools
   (events for the IP, its reputation, its network activity, then the
   computer of every user it touched). It needs no AI model and always does
   the same thing. `agent` mode hands the choice of tools to the local
   LangGraph agent and needs Ollama.
3. **Steps and evidence tables.** Every tool call is saved as a numbered step
   (the *execution trace*), and every useful result is saved as evidence with
   provenance and a confidence class.
4. **Live progress over Server-Sent Events** at
   `GET /api/v1/investigations/{id}/events`.
5. **A richer incident timeline**: evidence appears at the time it happened in
   the logs, and finished investigations appear when they finished.

## Concepts to understand

### Why `202 Accepted` and background work
An investigation starts five MCP servers and calls several tools; it can take
seconds (minutes with a slow model). An HTTP request that waits that long
times out and blocks the client. So the API records the investigation as
`queued`, replies `202 Accepted` ("received, not done") with its ID, and runs
it afterwards using FastAPI's `BackgroundTasks`. The client then follows its
progress. The states are `queued -> running -> completed | failed`.

### Server-Sent Events (SSE)
SSE is a one-way stream over plain HTTP. The server keeps the response open
and writes small text blocks:

```text
event: step
data: {"seq": 3, "tool": "get_events_by_ip", ...}

```

The browser's built-in `EventSource` reads them as they arrive. We chose SSE
over WebSockets because progress only flows one way (server to browser), SSE
reconnects by itself, and it works through ordinary HTTP proxies. The stream
ends with an `end` event when the investigation finishes.

### How progress becomes visible: commit early
The runner writes each step and each piece of evidence in its *own* short
transaction (`DatabaseRecorder`). Data inside an uncommitted transaction is
invisible to other connections, so committing straight away is what lets the
SSE endpoint, which polls the database every half second with its own
session, see progress while the run is still going. Because the stream reads
the database rather than the runner's memory, it would also work with several
API processes.

### Evidence with provenance and confidence
Each evidence row answers "where did this come from and how far can I trust
it?":

| Field | Example |
| --- | --- |
| `source_server`, `tool` | `sentinelx-siem`, `get_events_by_ip` |
| `entity` | `203.0.113.45` |
| `observed_at` / `collected_at` | when it happened / when we fetched it |
| `references` | the SIEM event IDs, so anyone can re-check them |
| `confidence` | `observed`, `derived`, `external` or `hypothesis` |
| `data` / `raw` | a normalised summary / the tool result, unmodified |
| `limitations` | "Simulated data.", "unknown is not safe" |

Reputation lookups are `external` (someone else's opinion), network counts are
`derived` (computed), log records are `observed`. The report keeps facts,
hypotheses and recommended actions in separate lists, and its facts are
computed from the tool results, never written by the model.

### One permission boundary
The API does not read security data directly. `mcp_bridge.py` starts the same
MCP servers as the command-line host and sends every call through the host's
allowlist, schema validation and audit log. The servers also receive only
safe environment variables plus `SENTINELX_*` settings, not the database
password: least privilege for processes.

### Graceful degradation
If one tool fails, the investigation still completes: the failure is a step
with `success: false` and a line in the report's `limitations`. If the runner
itself fails (for example Ollama is not running), the investigation is marked
`failed` with a plain message and a reference. The full error, which may name
files or library internals, goes to the server log under the same reference. If
the API stops mid-run, the next start marks the stuck investigation as failed.

### Testing without subprocesses
Runners receive a `toolbox_factory`, so tests can swap the real MCP
connection for `LocalToolBox`, which calls the server functions directly.
That is *dependency injection*: pass in what a function needs instead of
having it build it. One test still starts the real servers over stdio to
prove the full path works.

## Files

| File | Responsibility |
| --- | --- |
| `src/sentinelx/backend/investigations.py` | runners, evidence conversion, report, recorder, services |
| `src/sentinelx/backend/mcp_bridge.py` | starts MCP servers and applies host policy to every call |
| `src/sentinelx/backend/api/investigations.py` | start, list, detail, evidence and SSE routes |
| `src/sentinelx/backend/models.py` | new tables: investigations, investigation_steps, evidence |
| `src/sentinelx/backend/migrations/versions/0002_...py` | migration for those tables |
| `tests/backend/test_backend_investigations.py` | runner, stream, failure and timeline tests |

## Commands (from the project folder)

```shell
uv run --locked python -m sentinelx.backend migrate
uv run --locked python -m sentinelx.backend serve
```

In a second terminal (macOS or Linux; in PowerShell use `curl.exe`):

```shell
curl -X POST http://127.0.0.1:8000/api/v1/investigations -H "content-type: application/json" -d "{\"target_ip\": \"203.0.113.45\"}"
curl -N http://127.0.0.1:8000/api/v1/investigations/1/events
```

The second command prints steps and evidence as they happen, then `end`. For
agent mode, start Ollama, run `ollama pull qwen2.5:3b`, and send
`{"mode": "agent", "request": "Investigate logins from 203.0.113.45"}`.

## Tests and expected results

```shell
uv run --locked pytest tests/backend
```

All backend tests pass on SQLite and, in CI, on PostgreSQL. The real-MCP test
takes a few seconds because it starts five server processes.

## Common errors

- **Investigation `failed` with "Could not reach Ollama"**: agent mode needs
  Ollama running. Use `"mode": "playbook"` or start Ollama.
- **The stream shows nothing for a few seconds**: the servers are starting;
  "Connecting to the MCP servers" is the first step.
- **`422` "playbook mode needs target_ip or target_user"**: give a target.
- **`no such table: investigations`**: run `python -m sentinelx.backend migrate`
  again; it applies the new migration.

## Knowledge check

1. Why does the start endpoint return `202` instead of `201` or `200`?
2. What would the stream show if the recorder committed only at the end?
3. Why is a reputation result `external` and not `observed`?
4. What is the difference between `observed_at` and `collected_at`, and which
   one does the timeline use?
5. Why is the database password removed from the MCP servers' environment?

## Interview talking points

- "Long-running investigations are asynchronous: the API accepts with 202,
  runs the job in the background, and streams progress over SSE."
- "Progress is durable: each step commits immediately, so the stream reads
  the database, and a crashed run is detected and marked failed on restart."
- "Every evidence record carries provenance and a confidence class, and the
  report's facts are computed from tool results, not generated by the LLM."
- "The API reuses the host's allowlist and audit log, so there is a single
  permission boundary between any client and the security tools."

## Definition of done

- `POST /investigations` with a target IP completes in playbook mode and stores
  steps, evidence and a report.
- The SSE stream shows progress and ends with `end`.
- Investigations linked to an incident appear on its timeline.
