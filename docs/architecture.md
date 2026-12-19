# SentinelX architecture

SentinelX is an AI-assisted Security Operations Center (SOC) investigation
platform. An analyst asks a question ("investigate 203.0.113.45"); SentinelX
gathers evidence from independent security services over the **Model Context
Protocol (MCP)**, correlates it, scores it, maps it to MITRE ATT&CK, proposes
response actions for a person to approve, and writes a report in which every
claim is traceable to its evidence. All data is synthetic.

## System overview

```mermaid
flowchart LR
    analyst([Analyst]) --> ui["Dashboard<br/>Next.js :3000"]
    ui -- "server-side REST + SSE" --> api["API<br/>FastAPI :8000"]
    api --> pg[("PostgreSQL<br/>alerts, incidents,<br/>investigations, evidence,<br/>API keys, audit")]
    api --> orchestration
    subgraph orchestration ["Investigation layer (Python)"]
        engine["Deterministic engine<br/>sentinelx.investigation"]
        agent["LangGraph agent<br/>sentinelx.agentic"]
        client["MCP client manager<br/>policy, schema checks,<br/>audit, reconnect"]
        engine --> client
        agent --> client
    end
    client -- "JSON-RPC over stdio<br/>(one child process each)" --> servers
    subgraph servers ["7 MCP servers, 41 tools"]
        siem["SIEM<br/>logins, detections"]
        ti["Threat intel<br/>(mock)"]
        net["Network<br/>flows, DNS, beaconing"]
        edr["Endpoint<br/>processes, files, accounts"]
        ir["Incident response<br/>cases, approvals"]
        anom["Anomaly<br/>Isolation Forest"]
        kb["Knowledge<br/>RAG retrieval"]
    end
    siem & net & edr --> lab[("Synthetic SOC lab<br/>/data")]
    ir --> cases[("Case store<br/>SQLite")]
    kb --> qdrant[("Qdrant<br/>vectors")]
    agent -. "optional" .-> ollama["Ollama<br/>local LLM"]
```

| Layer | Code | Responsibility |
| --- | --- | --- |
| Dashboard | `frontend/` | Alert queue, incidents, live investigations, approvals, audit, MCP registry |
| API | `src/sentinelx/backend/` | REST + Server-Sent Events, PostgreSQL persistence, API keys and roles, approval decisions |
| Engine | `src/sentinelx/investigation/` | Evidence-first investigation without AI: pivoting, findings, scoring, timeline, ATT&CK, actions |
| Agent | `src/sentinelx/agentic/` | LangGraph workflow: an LLM (or the playbook) chooses tools; rules decide verdicts; humans approve |
| MCP client | `src/sentinelx/mcp_client/` | Connects to every server, discovers capabilities, enforces the tool policy, audits each call |
| MCP servers | `src/sentinelx/servers/` | Independent read-only data services plus the incident-response case store |
| ML | `src/sentinelx/ml/` | Isolation Forest over (IP, hour) feature windows, evaluated against the answer key |
| RAG | `src/sentinelx/rag/`, `knowledge/` | 34 cited documents (ATT&CK summaries, runbooks, past incidents), hybrid search in Qdrant |
| Lab | `src/sentinelx/synthetic/` | A fictional company's week: 3 data sources, 8 scenarios, answer key, variant labs |

## MCP: host, clients, servers

The **host** is SentinelX (the API process or the CLI). It holds one MCP
**client** session per **server**, and each server is a separate program.

```mermaid
sequenceDiagram
    participant H as Host (MCPConnectionManager)
    participant S as MCP server (child process)
    H->>S: start process (minimal environment)
    H->>S: initialize (protocol version, capabilities)
    S-->>H: server info + capabilities
    H->>S: tools/list, resources/list, prompts/list (follow cursors)
    S-->>H: tool schemas, resources, prompts
    Note over H: role check (ToolPolicy)<br/>JSON-schema check<br/>audit "started"
    H->>S: tools/call get_events_by_ip {ip}
    S-->>H: structured result
    Note over H: audit "completed" + duration
    H-xS: process dies
    H->>S: reconnect once, then retry the call
```

Design choices:

- **Each server is its own process with its own task.** A crash affects only
  that server. The client marks it unhealthy, reconnects once, backs off for
  30 seconds if it cannot, and the investigation continues with a stated
  limitation (graceful degradation).
- **Allowlist policy by role.** Tools are classed *read*, *case* or *response*.
  The `agent` role may only read, and response actions can only be *requested*.
- **Least privilege for child processes.** Servers receive `PATH`, `HOME`, the
  data folder and two non-secret settings, never the database URL or API keys.

## Investigation flow (engine)

```mermaid
flowchart TD
    seed["Seed indicators<br/>(IOC extraction)"] --> sweep["Sweep: login rules,<br/>beaconing, port scans"]
    sweep --> expand{"Queue empty or<br/>budget spent?"}
    expand -- no --> pivot["Expand one indicator:<br/>call the tools that know it,<br/>queue new indicators<br/>(depth ≤ 3, ≤ 45 calls)"]
    pivot --> expand
    expand -- yes --> analyse["Analyse: findings with<br/>points + confidence class<br/>+ ATT&CK + evidence IDs"]
    analyse --> conclude["Conclude: score → severity,<br/>verdict, timeline, technique map,<br/>recommended actions"]
    conclude --> refs["Retrieve cited references<br/>(never evidence)"]
    refs --> case["Optional: file a case,<br/>request approvals"]
```

## Agent workflow (LangGraph)

```mermaid
stateDiagram-v2
    [*] --> intake
    intake --> plan: indicators found
    intake --> [*]: none
    plan --> act: proposal valid
    plan --> plan: proposal rejected (< 3 in a row)
    act --> plan
    plan --> assess: finish / budget / 3 bad proposals
    assess --> approve
    approve --> report: decisions (interrupt + resume)
    report --> [*]
```

The planner (playbook or LLM) only *proposes* the next read-only tool call.
Code validates every proposal, the deterministic rules produce the verdict,
LangGraph's `interrupt` pauses for a person's approval, and the narrative is
accepted from the LLM only if every sentence passes the grounding check.

## Data model (PostgreSQL)

```mermaid
erDiagram
    INCIDENTS ||--o{ ALERTS : groups
    INCIDENTS ||--o{ INCIDENT_NOTES : has
    INCIDENTS ||--o{ INVESTIGATIONS : "may own"
    INVESTIGATIONS ||--o{ INVESTIGATION_STEPS : records
    INVESTIGATIONS ||--o{ EVIDENCE : collects
    INCIDENTS { int id string title string severity string status string case_ref }
    ALERTS { int id string rule string severity string src_ip json event_ids json techniques }
    INVESTIGATIONS { int id string mode string status string verdict string severity int score json report }
    EVIDENCE { int id string source_server string tool string confidence datetime observed_at datetime collected_at json data json raw }
    INVESTIGATION_STEPS { int id int seq string kind string tool json arguments bool success }
    API_KEYS { int id string role string prefix string key_hash }
    AUDIT_EVENTS { int id string actor string role string action string target }
```

`api_keys` stores only a SHA-256 hash of each key, and `audit_events` records
who did what (they are deliberately not linked by a foreign key, so audit rows
survive a key's deletion). The incident-response MCP server keeps its own case
file store (SQLite under
`/data/incidents`): incidents, notes, evidence with provenance, and approval
requests. The API reads cases through it and records approval decisions,
which only a person with the `admin` role can make.

## Evidence and confidence

Every finding states how sure it is:

| Class | Meaning | Example |
| --- | --- | --- |
| observed | read straight from a record | an EDR alert, an account change |
| derived | computed from records | "40 failed logins in about 80 seconds", "840 MB uploaded" |
| external | from (mock) threat intelligence | "203.0.113.150 is a C2 server" |
| hypothesis | an interpretation, including ML predictions | "the account is probably misused" |

Retrieved knowledge is a fifth kind of content kept in its own *References*
section. It explains what a technique usually looks like, never what happened.

## Deployment

`docker compose up -d --build` runs postgres, qdrant, backend (API plus the
seven MCP servers as child processes) and frontend, all bound to 127.0.0.1.
See [deployment.md](deployment.md). CI runs lint, unit and integration tests,
backend tests on PostgreSQL, frontend checks, and a full Compose smoke test on
every pull request.
