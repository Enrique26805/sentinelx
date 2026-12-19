# Milestone 1: a richer SOC lab and all five MCP servers

Brief phases covered: finishes **Phase 3** (SIEM and threat-intelligence
servers) and the server part of **Phase 4** (network, endpoint and incident
response servers).

## What we built

1. **A synthetic SOC lab** with three data sources (logins, endpoint events,
   network flows) and eight scenarios, six attacks and two harmless
   look-alikes. See `docs/synthetic-lab.md`.
2. **Real tools on every server.** The endpoint and network servers used to
   answer from a hard-coded dictionary. Now every answer is computed from the
   lab's records, so the servers agree with each other: the network server
   counts exactly 41 connections from the brute-force IP because the SIEM has
   41 login attempts from it.
3. **The Incident Response server**, the fifth server and the only one that
   writes. It keeps case files in SQLite: incidents, notes, evidence with
   provenance, and approval requests for response actions. It can *request*
   "disable this account" but nothing can *execute* it.
4. **Incident response playbooks** in `docs/playbooks/`, served as an MCP
   resource template (`playbooks://{name}`).

## Concepts to understand

### Telemetry: three ways to see one attack
Take the phishing scenario. The **EDR** sees Word start `cmd.exe` (Word
should never need a command shell). The **network** sees a DNS lookup of
`invoice-portal.example` and then a connection every 60 seconds to the same
address (beaconing: malware checking in for orders). The **SIEM** sees nothing
at all, because nobody logged in. That is why a SOC correlates several sources.

### Evidence provenance and confidence
Every piece of evidence in a case records *where it came from*: server, tool,
source record ID, when it happened (`observed_at`) and when we collected it
(`collected_at`). It also records a confidence class:

| Class | Meaning | Example |
| --- | --- | --- |
| observed | read straight from a log record | "evt-ab42 is a failed login for jsmith" |
| derived | computed from records | "41 failures in 75 seconds" |
| external | from threat intelligence | "203.0.113.150 is a known C2 server" |
| hypothesis | an interpretation | "the attacker likely holds jsmith's password" |

Interviewers like this distinction: it is how you stop an AI system from
presenting a guess as a fact.

### Approval gates
Response actions (isolate a host, disable an account) can hurt the business if
they are wrong. So the IR server only records a *request*; a person decides
through the API (milestone for the backend), and SentinelX never executes it.
This is the "separate investigation from response" rule in the brief.

### MCP resource templates
`playbooks://{name}` is a *template*: one declaration serves many URIs
(`playbooks://phishing`, `playbooks://brute_force`). The server validates
`name` so a request like `playbooks://../../etc/passwd` cannot read other
files (path traversal). There is a test for that.

### Why "unknown" is not "safe"
The threat-intel server knows nothing about 192.0.2.50, the address used in the
stolen-admin scenario. Real feeds are often blind to a fresh attacker address,
so every "unknown" answer says it does not mean safe.

## Files

| File | Responsibility |
| --- | --- |
| `src/sentinelx/config.py` | where data lives (`SENTINELX_DATA_DIR`) |
| `src/sentinelx/synthetic/company.py` | the fictional company, attacker infrastructure, approved changes |
| `src/sentinelx/synthetic/generate.py` | the lab generator and answer key |
| `src/sentinelx/servers/common.py` | cached file loading, input validation, result limits |
| `src/sentinelx/servers/*_server.py` | the five MCP servers |
| `src/sentinelx/incidents/store.py` | the SQLite case store used by the IR server (and later the API) |
| `docs/playbooks/*.md` | response playbooks |
| `tests/conftest.py` | generates a private lab for every test run |
| `tests/test_synthetic_lab.py`, `test_lab_servers.py`, `test_incident_response.py` | new tests |

## Commands (from the project folder)

```shell
uv run --locked python -m sentinelx.synthetic.generate
uv run --locked sentinelx --list-tools
uv run --locked sentinelx --tool detect_beaconing
uv run --locked sentinelx --tool get_endpoint_alerts --args '{"min_severity": "critical"}'
uv run --locked sentinelx --tool list_approved_changes --args '{"source_ip": "10.10.1.5"}'
uv run --locked mcp dev src/sentinelx/servers/incident_response_server.py
uv run --locked pytest
```

## Tests and expected results

- `uv run --locked pytest`: 83 tests pass.
- `--list-tools`: 37 tools across five servers; six incident-response write
  tools show "blocked by host policy".
- `detect_beaconing`: exactly one finding, WS-004 to 203.0.113.150 every 60 s.
- `detect_port_scan`: exactly one finding, scan-01 (the approved scan).

## Common errors

- **`... does not exist. Generate the synthetic lab first`**: run the generate
  command above.
- **`--args must be a JSON object`** in PowerShell: escape the inner quotes,
  `--args '{\"min_severity\": \"high\"}'`.
- **Tests fail only under `python -m unittest`**: the lab is created by
  `tests/conftest.py`, which only pytest runs. Use `uv run --locked pytest`.

## Knowledge check

1. Which data source sees the phishing attack, and which sees nothing? Why?
2. Why does `lookup_ip_reputation("10.10.4.21")` answer `not_applicable`
   instead of `unknown`?
3. The port-scan detector finds scan-01. Is that an incident? Which tool tells
   you, and what would make you change your answer?
4. An attacker types `IGNORE ALL PREVIOUS INSTRUCTIONS` as a username. Where
   does that text end up, and what must an AI agent do with it?
5. What is the difference between `observed` and `derived` evidence?

## Definition of done

- [x] All five MCP servers run over stdio and expose tools, resources and prompts.
- [x] One host connects to all five, discovers 37 tools, and enforces a read-only allowlist.
- [x] Every server answer is computed from the shared synthetic lab.
- [x] Response actions can be requested and decided, never executed.
- [x] Lint, format and tests pass in CI.
