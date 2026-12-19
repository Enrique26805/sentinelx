# SentinelX in three diagrams

These are the diagrams to show in a portfolio, a README preview or an
interview: what the parts are, what happens during one investigation, and how
a response action gets approved. They are written in
[Mermaid](https://mermaid.js.org/), so GitHub draws them straight from this
file. For the detailed versions (MCP handshake, agent graph, data model) see
[architecture.md](architecture.md).

To put one on a slide or in a PDF, paste its code into
[mermaid.live](https://mermaid.live) and export it as PNG or SVG.

## 1. Architecture

Who talks to whom. The browser only talks to the dashboard's server; the
dashboard's server talks to the API; the API's investigation layer talks to
seven separate MCP servers, each its own process.

```mermaid
flowchart LR
    analyst([Analyst]) --> ui

    subgraph web ["Web tier"]
        ui["Dashboard<br/>Next.js :3000"]
        api["API<br/>FastAPI :8000"]
        pg[("PostgreSQL<br/>alerts, incidents,<br/>investigations, evidence,<br/>API keys, audit")]
        ui -- "REST + live events (SSE),<br/>server side only" --> api
        api --> pg
    end

    subgraph brain ["Investigation layer"]
        engine["Deterministic engine<br/>(no AI)"]
        agent["LangGraph agent<br/>(planner picks tools)"]
        client["MCP client<br/>role policy · schema check ·<br/>audit · reconnect"]
        engine --> client
        agent --> client
    end
    api --> engine
    api --> agent
    agent -. "optional" .-> llm["Ollama<br/>local LLM"]

    subgraph mcp ["7 MCP servers · 41 tools · one process each"]
        siem["SIEM"]
        ti["Threat intel"]
        net["Network"]
        edr["Endpoint"]
        ir["Incident response<br/>cases + approvals"]
        anom["Anomaly<br/>Isolation Forest"]
        kb["Knowledge<br/>RAG"]
    end
    client -- "JSON-RPC over stdio" --> mcp

    siem & net & edr --> lab[("Synthetic lab<br/>logs, flows, EDR")]
    ir --> cases[("Case store")]
    kb --> qdrant[("Qdrant<br/>vectors")]
```

**What to say about it:** each security data source is an independent MCP
server, the same way a real SOC has separate SIEM, EDR and threat-intel
products. The investigation layer never reaches into their data directly; it
can only call the tools the policy allows for its role. The optional LLM only
proposes which tool to call next.

## 2. Investigation flow

What happens after an analyst clicks **Start investigation** for
203.0.113.45. The API answers at once and does the work in the background;
every step is saved as it happens, so the dashboard can show it live.

```mermaid
sequenceDiagram
    autonumber
    actor A as Analyst
    participant UI as Dashboard
    participant API as API
    participant DB as PostgreSQL
    participant E as Engine or agent
    participant M as MCP servers

    A->>UI: Target IP 203.0.113.45, Start
    UI->>API: POST /api/v1/investigations
    API->>DB: save investigation (queued)
    API-->>UI: 202 Accepted + id
    UI->>API: GET /investigations/{id}/events (SSE)
    API->>E: run in background

    loop Pivot: until no new leads, depth 3 or 45 calls
        E->>M: tool call (e.g. get_events_by_ip)
        M-->>E: records
        E->>DB: save step + evidence with provenance
        API-->>UI: event: step / evidence
        Note over E: new indicators found?<br/>IP → user → host → file<br/>queue them
    end

    E->>E: findings → score → verdict,<br/>timeline, ATT&CK map, actions
    E->>M: search_knowledge (references, never evidence)
    opt open_case
        E->>M: create_incident, request_response_approval
    end
    E->>DB: save report (completed)
    API-->>UI: event: end
    UI-->>A: verdict, severity, timeline,<br/>evidence table, proposed actions
```

**What to say about it:** the investigation follows leads the way an analyst
does (the IP led to jsmith's account, the account led to WS-001, WS-001 ran an
exfiltration tool) but inside a fixed budget, so it always finishes. The
verdict comes from scored rules over the evidence, not from a language model,
and every finding names the evidence records behind it.

## 3. Approval flow (human in the loop)

SentinelX never acts on its own findings. It can only *request* a response
action; a person with the admin role decides, and even an approval is a
recorded decision, not an execution.

```mermaid
sequenceDiagram
    autonumber
    participant E as Engine or agent
    participant IR as Incident response<br/>MCP server
    actor Ad as Admin
    participant UI as Dashboard
    participant API as API
    participant DB as PostgreSQL

    E->>IR: request_response_approval<br/>(block_ip 203.0.113.45, justification)
    IR-->>E: approval APR-… pending,<br/>executed: false
    Note over E,IR: the agent role cannot call any<br/>response tool directly (policy)

    Ad->>UI: Approvals page: Approve + note<br/>(Reject needs a reason)
    UI->>API: POST /approvals/{id}/decision<br/>X-API-Key (sent server side)
    alt no key, or not an admin key
        API-->>UI: 401 / 403, nothing changes
    else admin key
        API->>IR: decide_approval(approved, by, note)
        alt already decided
            API-->>UI: 409 Conflict
        else pending
            IR-->>API: approved
            API->>DB: incident note "… No action was executed"
            API->>DB: audit event approval.decide (who, what, target)
            API-->>UI: updated approval
        end
    end
```

```mermaid
stateDiagram-v2
    [*] --> pending: requested by an investigation
    pending --> approved: admin approves (note optional)
    pending --> rejected: admin rejects (reason required)
    approved --> [*]: recorded and audited, not executed
    rejected --> [*]: recorded and audited
```

**What to say about it:** a security tool that can block IPs or disable
accounts on its own is dangerous if it is wrong or tricked by text an attacker
planted in a log. SentinelX puts a person between every finding and every
action, makes the decision a one-time transition (a second decision gets
`409`), and records who decided what in the audit log.
