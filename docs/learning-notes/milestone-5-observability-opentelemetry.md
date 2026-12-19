# Milestone 5: tracing and metrics with OpenTelemetry

Brief phase covered: **Phase 11** (OpenTelemetry traces and metrics).

## What we built

- **One trace per investigation, across every process.** When tracing is on,
  an investigation becomes a single trace that runs through the API, the agent's
  LangGraph nodes, the MCP client, and into each MCP server's own process. In a
  real run of the agent against the attacker IP, one trace held spans from
  eight services: `sentinelx-api` (or `sentinelx-cli`) plus the seven servers.
- **Spans where the decisions happen:**

  | Span | Where | Useful attributes |
  | --- | --- | --- |
  | `POST /api/v1/...` | FastAPI (automatic) | route, status code |
  | `investigation agent` / `investigation engine` | `backend/investigations.py` | id, mode, planner, status, verdict |
  | `agent.run`, then `agent.intake`, `agent.plan`, `agent.act`, `agent.assess`, `agent.approve`, `agent.report` | `agentic/graph.py` | proposed tool, accepted or rejected, verdict, score, narrative source |
  | `chat <model>` | `agentic/planners.py` (LLM planner only) | model, token counts |
  | `engine.investigate` | `investigation/runner.py` | verdict, tool calls |
  | `mcp.connect_all` | `mcp_client/manager.py` | healthy and unhealthy servers |
  | `mcp.tool_call <tool>` | `mcp_client/manager.py` | server, role, outcome (ok, error, denied), duration |
  | `MCP send tools/call <tool>` | MCP Python SDK (automatic) | JSON-RPC request id |
  | `tools/call <tool>` | inside each MCP server (automatic) | tool name, error type |
  | `SELECT`, `INSERT`, ... | SQLAlchemy (automatic, API only) | the SQL statement |

- **Metrics:** `sentinelx.mcp.tool_calls` (a counter) and
  `sentinelx.mcp.tool_call.duration` (a histogram) by server, tool, role and
  outcome; `sentinelx.investigations` and `sentinelx.investigation.duration`
  by mode and status; plus FastAPI's standard HTTP request metrics.
- **Off by default.** Nothing is installed or sent unless
  `SENTINELX_OTEL_ENABLED=true`.
- **A viewer in Docker Compose:** the optional `observability` profile adds
  `grafana/otel-lgtm`, one container with an OpenTelemetry Collector, Tempo
  (traces), Prometheus (metrics), Loki (logs) and Grafana.

## Key ideas

### Traces, spans, attributes, events and links

A **span** is one timed piece of work with a name, a start and an end. Spans
nest: `agent.act` is a child of `agent.run`, and `mcp.tool_call` is a child of
`agent.act`. All the spans that share one root form a **trace**, which a viewer
draws as a waterfall, so you can see at a glance, for example, how much of an
investigation went on starting servers, or that one tool call took far longer
than the rest.

Spans carry **attributes** (key-value facts such as
`sentinelx.tool.outcome=denied`), **events** (a timestamped note inside a span,
such as `mcp.server_reconnected`) and a **status** (error spans show in red).
A **link** connects a span to another span that is related but not its parent;
see "Why an investigation is its own trace" below.

Where a standard name exists we use it, from the OpenTelemetry *semantic
conventions*: `gen_ai.tool.name`, `gen_ai.operation.name`,
`gen_ai.request.model`, `gen_ai.usage.input_tokens`. Tools that understand the
conventions then recognise tool calls and LLM calls without extra setup. Our
own facts use the `sentinelx.` prefix.

### API versus SDK: why "off" costs almost nothing

OpenTelemetry for Python comes in two parts:

- the **API** (`opentelemetry-api`), which code calls to create spans and
  record metrics, and
- the **SDK** (`opentelemetry-sdk`), which keeps those spans, batches them and
  exports them.

Until an SDK provider is installed, the API's tracer is a *no-op*: every span
is a dummy that records nothing. That is why `sentinelx/telemetry.py` can
create `tracer` and the metric instruments at import time and the rest of the
code can use them everywhere without checks. `configure_telemetry()` installs
the SDK only when `SENTINELX_OTEL_ENABLED` is true. A test starts a fresh
Python process without the variable and checks the provider is still the
no-op `ProxyTracerProvider`.

Each process installs its own provider: the API (`sentinelx-api`), the CLI
(`sentinelx-cli`), and each MCP server (named after the server).

### Context propagation: how one trace crosses process boundaries

*Inside* a process, the current span is kept in a Python `contextvar`. New
spans pick it up as their parent automatically, and `asyncio` copies context
into new tasks, so the LangGraph nodes become children of `agent.run` without
being told.

*Between* processes, the trace has to travel inside the message. The W3C Trace
Context standard does this with a `traceparent` value:
`00-<trace id>-<parent span id>-01`. The MCP Python SDK this project uses
(2.3) already does both halves:

1. the client opens a span (`MCP send tools/call ...`) and writes `traceparent`
   into the JSON-RPC request's `_meta` field;
2. the server reads `_meta`, and its `tools/call ...` span continues the same
   trace as a child of the client's span.

So SentinelX did not have to write any propagation code. It only had to:

- give each server process a provider (`servers/common.py: run_server`), and
- pass the host's `OTEL_*` and `SENTINELX_OTEL_*` variables to the server
  processes (`mcp_client/registry.py`). `OTEL_SERVICE_NAME` is left out, so
  each server names itself.

The test `test_one_trace_continues_inside_the_mcp_server_process` starts the
real SIEM server, makes one call, and checks that the span recorded in the
server process has the host's trace id and the SDK's client span as its parent.

### Why an investigation is its own trace

`POST /investigations` answers `202 Accepted` at once and runs the
investigation as a background task. If the investigation's spans hung off the
POST span, one HTTP request would appear to last minutes and every
investigation would be buried inside a request trace.

So `execute_investigation` starts a **new root span** (it passes an empty
context as the parent) and adds a **link** back to the request. In a viewer you
search for `investigation agent` to see the work, and follow the link to see
who started it.

### Pausing for approval is not an error

LangGraph pauses for human approval by *raising* an internal exception
(`GraphInterrupt`). A plain span wrapper would mark `agent.approve` as failed.
The wrapper in `graph.py` catches LangGraph's pause signal, adds an
`agent.paused_for_approval` event, and lets it continue upward; only real
exceptions mark a span as an error.

### What is not recorded, on purpose

Spans leave the process and are kept by another system, so they follow the
same rule as the audit log: no secrets and no evidence. Tool spans record the
*names* of the arguments (`ip`), never the values; LLM spans record the model
and token counts, never prompts or answers. A test checks that an IP passed to a
tool does not appear in its span.

### Metrics versus traces

A trace explains one investigation. A metric answers "how is it going
overall?": how many tool calls failed in the last hour, or the 95th percentile
duration of `get_events_by_ip`. Counters only go up; histograms put values into
buckets so percentiles can be computed later. Attributes on metrics must have
few possible values (server, tool, role, outcome), because every distinct
combination is stored as its own series. That is why the investigation id is a
span attribute but never a metric attribute.

### Two bugs a real run found

The unit tests passed first time, but running the CLI and the API against a
real collector found two problems that the tests then learned to catch:

1. **Instrumenting SQLAlchemy needed `greenlet`.** The instrumentation also
   wraps SQLAlchemy's asyncio engine, which imports `greenlet`. The CLI
   crashed on start. Fixes: the dependency is now `sqlalchemy[asyncio]`, only
   the API turns on library instrumentation, and a failure to instrument a
   library prints a warning instead of stopping SentinelX.
2. **No query spans, only `connect` spans.** Instrumentation works by
   replacing `sqlalchemy.create_engine`. `db.py` had done
   `from sqlalchemy import create_engine` at import time, which kept a
   reference to the *original* function, so the replacement never ran. It now
   looks the function up when it creates the engine.
   `test_api_database_queries_become_spans` guards this.

One more trap, avoided in advance: the console exporter writes to stderr, not
stdout, because an MCP server's stdout *is* the protocol channel and one stray
line there breaks the connection.

## Try it

With Docker:

```shell
SENTINELX_OTEL_ENABLED=true docker compose --profile observability up -d --build
# start an investigation in the dashboard at http://localhost:3000, then:
open http://localhost:3001     # Grafana > Explore > Tempo > Search
```

Without Docker for the API (only the viewer in Docker):

```shell
docker compose --profile observability up -d otel-lgtm
export SENTINELX_OTEL_ENABLED=true OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4318
uv run --locked sentinelx --agent "Investigate logins from 203.0.113.45"
```

Or print spans to the terminal with no viewer at all:

```shell
SENTINELX_OTEL_ENABLED=true SENTINELX_OTEL_EXPORTER=console \
  uv run --locked sentinelx --agent "Investigate logins from 203.0.113.45" 2> spans.log
```

In Grafana, pick the Tempo data source and search by service `sentinelx-cli`
or span name `investigation agent`. Open a trace: the waterfall shows each
`agent.plan` and `agent.act`, and under each tool call, the span from the MCP
server that ran it. Metrics are under the Prometheus data source, for example
`sentinelx_mcp_tool_calls_total`.

## Files

| File | What it does |
| --- | --- |
| `src/sentinelx/telemetry.py` | Settings, providers, exporters, the metric instruments |
| `src/sentinelx/mcp_client/manager.py` | `mcp.tool_call` and `mcp.connect_all` spans, tool-call metrics |
| `src/sentinelx/mcp_client/registry.py` | Passes telemetry settings to server processes |
| `src/sentinelx/servers/common.py` | `run_server`: each server installs a provider and flushes on exit |
| `src/sentinelx/agentic/graph.py` | `agent.run` and one span per graph node |
| `src/sentinelx/agentic/planners.py` | `chat <model>` spans for the LLM planner |
| `src/sentinelx/backend/app.py` | Turns tracing on for the API and instruments FastAPI |
| `src/sentinelx/backend/investigations.py` | The linked `investigation ...` root span and investigation metrics |
| `docker-compose.yml` | `otel-lgtm` service (profile `observability`) and backend settings |
| `tests/test_telemetry.py`, `tests/backend/test_backend_telemetry.py` | The tests below |

## Tests

- Off by default: a fresh process keeps the no-op provider.
- Tool-call spans: outcome, role, argument names but not values, error status,
  and the tool-call counter.
- The agent run is one tree: every node span is a child of `agent.run` in the
  same trace, with one `agent.act` per tool call.
- Pausing for approval is an event, not an error.
- One trace crosses into a real MCP server process (checked from the server's
  own exported span).
- API requests get server spans; health checks do not.
- An investigation is its own trace, linked to the request that started it.
- Database queries become spans (regression test for the bug above).

## Knowledge check

1. Why can SentinelX call `tracer.start_as_current_span` everywhere without
   checking whether tracing is on?
2. What travels in an MCP request's `_meta` field, and what does the server do
   with it?
3. Why is the investigation a new trace with a link rather than a child of the
   POST request?
4. Why may a metric have `tool` as an attribute but not `investigation_id`?
5. What would go wrong if an MCP server printed its spans to stdout?
6. Why did `from sqlalchemy import create_engine` hide the database spans?

## Definition of done

With `SENTINELX_OTEL_ENABLED` unset, SentinelX behaves exactly as before and
CI stays green. With it set, one investigation shows up in Grafana as one trace
with spans from the API, the agent, the MCP client and every MCP server it
used, and the tool-call metrics appear in Prometheus.
