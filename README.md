# SentinelX: Agentic AI Security Operations Center

SentinelX investigates suspicious security activity the way a careful SOC
analyst would, but through the **Model Context Protocol (MCP)**. Ask it to
"investigate 203.0.113.45" and it gathers evidence from seven independent
security services. It follows the leads it finds (the account behind a login,
the computer that account reached, the file that computer ran), maps the
behaviour to MITRE ATT&CK, scores the severity with reasons, and proposes
response actions for a person to approve. Every claim in its report cites the
evidence behind it.

It is a learning and portfolio project. All data is **synthetic**: a
fictional company's week with six attacks and two harmless look-alikes.
Nothing connects to real systems, feeds or networks.

**[Try the live dashboard demo](https://sentinelx-eta.vercel.app)**. No
sign-in needed. It runs only the dashboard, on built-in sample data: starting
an investigation replays a recorded one. Your changes stay in your own browser.

## Quick start

```shell
git clone https://github.com/Enrique26805/sentinelx.git
cd sentinelx
docker compose up -d --build          # PostgreSQL, Qdrant, API + 7 MCP servers, dashboard
python scripts/smoke_test.py          # optional end-to-end check
```

Open http://localhost:3000. To work on the Python side without Docker, see
[Setup](#setup) below.

## What it does

| Capability | How |
| --- | --- |
| Investigate across 7 MCP servers (42 tools) | SIEM, threat intel, network, endpoint, incident response, anomaly detection, knowledge |
| Evidence-first verdicts without AI | Deterministic engine: bounded pivoting, scored findings, timeline, ATT&CK map |
| Agentic investigation | LangGraph agent; the playbook or a local LLM (Ollama) picks tools, code validates every pick |
| Human in the loop | Response actions are only *requested*; an admin approves or rejects them, and nothing executes |
| Hallucination control | Each narrative sentence must cite evidence that contains what it claims |
| Prompt-injection defence | Names and commands from logs reach the model only as labels; order phrases are reported; a model that stops early cannot end a case |
| Anomaly detection | Isolation Forest over activity windows, used as low-weight, labelled predictions |
| RAG | 34 cited documents with hybrid search in Qdrant, kept apart from evidence |
| Live dashboard | Next.js: alert queue, live investigations (SSE), incidents, approvals, audit, MCP registry |
| Measured | Scorecard against the answer key, plus variant labs with unseen attacker infrastructure |

```mermaid
flowchart LR
    ui["Dashboard (Next.js)"] --> api["API (FastAPI + PostgreSQL)"]
    api --> eng["Engine / LangGraph agent"]
    eng --> mcp["MCP client: policy, schema, audit"]
    mcp --> s1["SIEM"] & s2["Threat intel"] & s3["Network"] & s4["Endpoint"] & s5["Incident response"] & s6["Anomaly (ML)"] & s7["Knowledge (RAG)"]
    s7 --> q[("Qdrant")]
```

## Results on the synthetic lab

| Metric | Engine | Agent (playbook planner) | Agent (qwen2.5:3b via Ollama) |
| --- | ---: | ---: | ---: |
| Verdict accuracy (8 scenarios) | 100% | 100% | 88% |
| ATT&CK technique recall | 80% | 80% | 57% |
| Evidence completeness | 100% | 100% | 50% |
| Unsupported narrative claims | 0 | 0 | 0 (3 as first scored; see evaluation) |

A small local model (3 billion parameters) as the agent's planner stopped
investigating too early in four scenarios and missed one attack. Because the
model only chooses tools and the rules decide the verdict, it never called an
attack it had evidence for benign; it simply collected less evidence.

Verdicts stay correct on five variant labs whose attacker IPs, hashes and
domains are unknown to threat intelligence. The numbers measure consistency
with scenarios written for this project, not performance on a real network.
Details and known gaps: [docs/evaluation.md](docs/evaluation.md).

## Documentation

| Read | For |
| --- | --- |
| [Architecture](docs/architecture.md) | Components, MCP flow, agent graph, data model (diagrams) |
| [Portfolio diagrams](docs/diagrams.md) | Architecture, investigation flow and approval flow at a glance |
| [Learning path](docs/learning-notes/README.md) | 20 lessons in build order, each with a knowledge check |
| [Threat model](docs/security/threat-model.md) | Trust boundaries, threats, mitigations and the tests that cover them |
| [Evaluation](docs/evaluation.md) and [test report](docs/test-report.md) | How well it works, and how that is measured |
| [Deployment](docs/deployment.md) | Docker Compose, the optional local LLM, tracing, troubleshooting |
| [Synthetic lab](docs/synthetic-lab.md) | The fictional company and its eight scenarios |
| [Glossary](docs/glossary.md) | SOC, MCP and AI terms in plain words |
| [Portfolio notes](docs/portfolio.md) | Resume bullets, demo script, interview questions |
| [Demo video script](docs/demo/video-script.md) and [Windows guide](docs/demo/windows-guide.md) | Record the demo; score a real local model with Ollama |

---

## Setup

The commands in this README work the same in PowerShell (Windows), Terminal
(macOS), and a Linux shell unless a section shows separate versions. Forward
slashes in paths work on Windows too.

### 1. Install uv

[uv](https://docs.astral.sh/uv/) installs Python and every dependency for you.
You do not need to install Python 3.12 yourself; uv reads `.python-version` and
downloads it if needed.

macOS or Linux:

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh
```

Windows (PowerShell):

```powershell
powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"
```

Open a new terminal afterwards so the `uv` command is found. Other install
options are in the [uv installation guide](https://docs.astral.sh/uv/getting-started/installation/).

### 2. Get the code and install dependencies

```shell
git clone https://github.com/Enrique26805/sentinelx.git
cd sentinelx
uv sync --locked
```

`--locked` installs the exact versions recorded in `uv.lock` and stops with an
error if `uv.lock` no longer matches `pyproject.toml`.

### 3. Generate the synthetic SOC lab

The lab data is not stored in Git (the `data/` folder is Git-ignored), so a new
clone has none. Create it before using the servers, the host, or the agent:

```shell
uv run --locked python -m sentinelx.synthetic.generate
```

This writes one fictional week at "Arclight Logistics":

| File | Contents |
| --- | --- |
| `data/siem/auth_events.jsonl` | 92 login events |
| `data/endpoint/endpoint_events.jsonl` | 143 endpoint (EDR) events: programs, files, accounts, alerts |
| `data/network/flows.jsonl` | 733 network flows, including DNS lookups |
| `data/siem/ground_truth.json` | the answer key: which records belong to which scenario |

The week contains six attack scenarios (brute force, data theft after the brute
force, password spraying, phishing malware, a stolen admin account, and a
prompt-injection probe) and two harmless look-alikes (an approved vulnerability
scan and an employee travelling). See [docs/synthetic-lab.md](docs/synthetic-lab.md).
The generator uses a fixed random seed, so every run produces identical files.
Set `SENTINELX_DATA_DIR` to keep the data somewhere other than `data/`.

### 4. Check that it works

```shell
uv run --locked sentinelx --tool count_events
uv run --locked pytest
```

The first command should report 92 events: 36 successful and 56 failed. The
tests generate their own copy of the lab in a temporary folder.

### Optional tools

- [Node.js](https://nodejs.org/) is needed only for the MCP Inspector, which
  `mcp dev` starts with `npx`.
- [Ollama](https://ollama.com/download) is needed only for the local
  investigation agent.

## Run the whole system with Docker Compose

With [Docker](https://docs.docker.com/get-docker/) installed, one command
starts PostgreSQL, Qdrant, the API (with all seven MCP servers) and the
dashboard:

```shell
docker compose up -d --build
python scripts/smoke_test.py      # optional: checks the running stack end to end
```

Open http://localhost:3000. Everything binds to 127.0.0.1 and uses synthetic
data only. See [docs/deployment.md](docs/deployment.md) for what runs where,
the optional local LLM, everyday commands and troubleshooting.

## Development checks

Run the same checks that CI runs on every push and pull request:

```shell
uv run --locked ruff check .
uv run --locked ruff format --check .
uv run --locked pytest
```

`ruff format .` rewrites files to the project style, and `ruff check . --fix`
fixes the lint problems that can be fixed automatically. The workflow lives in
`.github/workflows/ci.yml`.

## Run the MCP Inspector

From the project folder:

```shell
uv run --locked mcp dev src/sentinelx/servers/siem_server.py
```

The Inspector can show the server's tools, resource, and prompt. The SIEM server
communicates with local clients over standard input/output (stdio).

The threat-intel server can also run as a network service over Streamable HTTP,
protected by OAuth 2.1 (client credentials), with progress notifications,
cancellation and elicitation. See the
[learning note](docs/learning-notes/milestone-5-mcp-http-oauth-and-long-calls.md).

## Run the SentinelX host

The host starts all five MCP servers (SIEM, threat intelligence, endpoint,
network, incident response) as child processes, connects to them over stdio,
and discovers their tools:

```shell
uv run --locked sentinelx --list-tools
```

The host allows read-only tools. The incident-response server's write tools
are discovered but blocked by host policy. Some examples:

```shell
uv run --locked sentinelx --tool get_endpoint_alerts --args '{"min_severity": "high"}'
uv run --locked sentinelx --tool detect_beaconing
uv run --locked sentinelx --tool list_approved_changes --args '{"source_ip": "10.10.1.5"}'
```

In PowerShell, quote the JSON as `--args '{\"min_severity\": \"high\"}'`.
The original single-tool commands still work:

```shell
uv run --locked sentinelx --tool count_events
uv run --locked sentinelx --tool get_events_by_ip --ip 203.0.113.45
uv run --locked sentinelx --tool lookup_ip_reputation --ip 203.0.113.45
uv run --locked sentinelx --tool lookup_user_endpoint --username jsmith
uv run --locked sentinelx --tool get_network_activity_by_ip --ip 203.0.113.45
```

You can ask the SIEM, threat-intelligence, and network servers about one IP in
one command. The host also looks up any usernames found in the SIEM events in
the mock endpoint inventory:

```shell
uv run --locked sentinelx --investigate-ip 203.0.113.45
```

The threat-intelligence result is **fictional mock data**, not a real reputation
check. An `unknown` result means the IP is absent from the sample data; it does
not mean the IP is safe.
The endpoint result is also fictional inventory data, not a live check of a
computer or its running processes.
The network result is fictional data too; it does not query a real network.

Each tool invocation is recorded in the local, Git-ignored file
`data/audit/mcp_tool_calls.jsonl`. The host's allowlist is a simple permission
boundary for this learning phase, not a complete production authorization
system.

## Investigate across every server (no AI needed)

The investigation engine starts from any indicator in your request, gathers
evidence from every server, follows the leads it finds (the user behind a
login, the computer that user reached, the file that computer ran), and writes
a report with a verdict, a severity score, a timeline, ATT&CK techniques and
recommended actions:

```shell
uv run --locked sentinelx --investigate "Investigate 203.0.113.45"
uv run --locked sentinelx --investigate "user kchen" --create-case
uv run --locked sentinelx --investigate "What happened on WS-004?" --format json
uv run --locked sentinelx --servers
```

`--create-case` opens an incident on the Incident Response server for a
suspicious or malicious verdict and files each recommended action as a pending
approval request. Nothing is executed. `--servers` shows every server's health
and its tools, resources and prompts. See
[docs/learning-notes/milestone-2-investigation-engine.md](docs/learning-notes/milestone-2-investigation-engine.md).

## Run the investigation agent

The agent (`src/sentinelx/agentic/`) is a LangGraph workflow: it reads your
request, picks one read-only tool at a time, checks every pick against the
allowlist and the tool's schema, assesses the evidence with SentinelX's
deterministic rules, pauses for your approval of any response action, and
writes a narrative that must cite evidence for every sentence.

It works without any model, using SentinelX's playbook as its planner:

```shell
uv run --locked sentinelx --agent "Endpoint alerts fired on WS-004. What happened?"
uv run --locked sentinelx --agent "Review recent activity for user kchen" --approve
```

`--approve` pauses before the report and asks you to approve or reject each
proposed action. Decisions are recorded, never executed.

To let a local language model choose the tools, install
[Ollama](https://ollama.com/download), download a model and add
`--planner ollama`:

```shell
ollama pull qwen2.5:3b
uv run --locked sentinelx --agent "Investigate 203.0.113.45" --planner ollama
```

Set `SENTINELX_OLLAMA_MODEL` to use another Ollama model (PowerShell:
`$env:SENTINELX_OLLAMA_MODEL = "qwen2.5:7b"`; macOS or Linux:
`export SENTINELX_OLLAMA_MODEL="qwen2.5:7b"`). The model only proposes tool
calls; the verdict, severity and actions always come from the evidence rules.
The original Phase 4 agent is still available with `--agent "..." --legacy-agent`.

### Scorecard

Measure the engine and the agent against the lab's answer key (add
`--planner ollama` to include the LLM planner):

```shell
uv run --locked sentinelx --evaluate
```

See [docs/evaluation.md](docs/evaluation.md) for the metrics and the latest
results. All security data in this project is synthetic. The agent must not be
treated as an autonomous response system.

## Run the detection rules

Phase 5 adds rule-based detections for brute force (ATT&CK T1110.001) and
password spraying (T1110.003). They read the synthetic logs, write alerts to the
Git-ignored file `data\detections\alerts.jsonl`, and score them against
`data\siem\ground_truth.json`:

```powershell
uv run --locked python -m sentinelx.synthetic.generate
uv run --locked sentinelx --detect
```

See [docs/detections.md](docs/detections.md) for how the thresholds and time
windows were chosen and which false positives to expect on real data.

## Run the backend API

The FastAPI backend stores alerts and incidents in PostgreSQL (or a local
SQLite file when `SENTINELX_DATABASE_URL` is not set) and serves the
dashboard. Start PostgreSQL in Docker, then create the tables and run the API:

```shell
docker compose up -d postgres
```

macOS or Linux:

```bash
export SENTINELX_DATABASE_URL="postgresql+psycopg://sentinelx:sentinelx@localhost:5432/sentinelx"
```

PowerShell:

```powershell
$env:SENTINELX_DATABASE_URL = "postgresql+psycopg://sentinelx:sentinelx@localhost:5432/sentinelx"
```

```shell
uv run --locked python -m sentinelx.backend migrate
uv run --locked python -m sentinelx.backend serve
```

Admin actions (approval decisions, API keys, the audit log) need an API key;
create one with `uv run --locked python -m sentinelx.backend create-key --name
yourname --role admin` and send it as the `X-API-Key` header. Set
`SENTINELX_AUTH_REQUIRED=true` to require a key for every request. With Docker
Compose, put it in `.env`: see
[docs/deployment.md](docs/deployment.md#require-an-api-key).

Interactive docs are at `http://127.0.0.1:8000/docs`. Start an investigation
with `POST /api/v1/investigations` (for example `{"target_ip": "203.0.113.45"}`)
and follow it live at `GET /api/v1/investigations/{id}/events`. It runs the
deterministic investigation engine by default (`"mode": "engine"`); add
`"open_case": true` to file a case when the verdict is suspicious or malicious.
`"mode": "agent"` runs the LangGraph agent instead (rule-based planner by
default, `"planner": "ollama"` for a local model). The API also serves
`/anomalies`, `/threat-intel`, `/knowledge/search` and `/mcp/servers`. The API contract is
committed at [docs/api/openapi.json](docs/api/openapi.json); see
[docs/learning-notes/backend-1-api-and-database.md](docs/learning-notes/backend-1-api-and-database.md)
[backend-2](docs/learning-notes/backend-2-investigations-and-live-progress.md)
[backend-3](docs/learning-notes/backend-3-investigation-engine-in-the-api.md)
[backend-4](docs/learning-notes/backend-4-api-keys-roles-and-approvals.md)
and [backend-5](docs/learning-notes/backend-5-agent-anomalies-intel-and-knowledge.md)
for how the backend works.

## Trace an investigation (OpenTelemetry)

Tracing is off by default. Turn it on to see each investigation as one trace
across the API, the agent, the MCP client and every MCP server process, plus
tool-call and investigation metrics:

```shell
docker compose --profile observability up -d otel-lgtm   # Grafana at http://localhost:3001
export SENTINELX_OTEL_ENABLED=true OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4318
uv run --locked sentinelx --agent "Investigate logins from 203.0.113.45"
```

Then open Grafana > Explore > Tempo and search for service `sentinelx-cli`.
`SENTINELX_OTEL_EXPORTER=console` prints spans to stderr instead. How and why
it works: [docs/learning-notes/milestone-6-observability-opentelemetry.md](docs/learning-notes/milestone-6-observability-opentelemetry.md).

## Run the anomaly detection model

An Isolation Forest learns what eight normal weeks look like, then scores every
(source IP, hour) window in the lab week and says which features made a window
unusual. An anomaly is something to investigate, not proof of an attack.

```shell
uv run --locked python -m sentinelx.ml train
uv run --locked python -m sentinelx.ml evaluate --report docs/ml-evaluation.md
uv run --locked python -m sentinelx.ml score --limit 10
```

The `sentinelx-anomaly` MCP server exposes the model as tools
(`get_anomalies`, `score_ip_activity`). The model is saved to
`data/models/anomaly_iforest.joblib`. Results and a
comparison with the rule-based detections are in `docs/ml-evaluation.md`; the
lesson is `docs/learning-notes/milestone-ml-anomaly-detection.md`.

## Run the analyst dashboard

The Next.js dashboard lives in `frontend/` and needs Node.js 22 or newer:

```shell
cd frontend
npm ci
npm run dev
```

Then open http://localhost:3000. It uses built-in synthetic data until you
point it at the backend API (started as in "Run the backend API" above):

```bash
SENTINELX_API_URL=http://127.0.0.1:8000 npm run dev
```

See `frontend/README.md` for details.

## Search the security knowledge base

ATT&CK technique summaries, runbooks and past incidents in `knowledge/` (plus
`docs/playbooks/`) are chunked, embedded and stored in Qdrant, which runs
in-process by default. Every result cites its source.

```shell
uv run --locked python -m sentinelx.rag search "one password tried against many accounts"
uv run --locked python -m sentinelx.rag evaluate --report docs/rag-evaluation.md
```

The `sentinelx-knowledge` MCP server exposes it as tools (`search_knowledge`,
`get_knowledge_document`). Set `SENTINELX_QDRANT_URL` to use a Qdrant server
instead. The lesson is
`docs/learning-notes/milestone-rag-knowledge-base.md`.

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
- **The LangGraph agent** chooses among approved read-only tools for a bounded
  number of steps and creates an evidence-based report.
