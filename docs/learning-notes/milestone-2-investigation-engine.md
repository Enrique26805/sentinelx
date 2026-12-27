# Milestone 2: the MCP client manager and the investigation engine

Brief phases covered: the client half of **Phase 4** (multi-server MCP
client) and **Phase 5** (deterministic investigation: event model, IOC
extraction, correlation, detection logic, severity, timelines).

The brief says to build a reliable investigation that works *without* an LLM
before adding agentic behaviour. That is this milestone. The AI agent will
later call the same tools under a stricter role and can be checked against
this engine's answers.

## What we built

1. **`sentinelx.mcp_client`**, SentinelX's own MCP client layer:
   - `registry.py` lists the five servers and how to start them.
   - `policy.py` classifies every tool as *read*, *case* or *response* and
     every caller as *viewer*, *agent*, *workflow*, *analyst* or *admin*.
   - `manager.py` connects to every server, discovers tools, resources and
     prompts (following pagination cursors), and routes calls. It checks
     policy and JSON schema, applies a timeout, reconnects and retries once if
     a connection breaks, and keeps going if an optional server is down.
   - `audit.py` writes every call to an append-only log with secrets redacted.
2. **`sentinelx.investigation`**, the deterministic engine:
   - `iocs.py` pulls indicators out of text and refuses malformed ones.
   - `engine.py` runs sweep, expand, analyse and conclude (see below).
   - `models.py` defines the typed evidence, finding, timeline and result models.
   - `case.py` turns a result into an incident with evidence and approval requests.
   - `report.py` renders the Markdown report.
3. **CLI**: `sentinelx --investigate "..."`, `--create-case`, `--servers`.

## How the engine thinks

```
seed indicators ─► sweep (company-wide detectors, once)
                 ─► expand: for each indicator, call the tools that know it,
                    then queue new indicators found in the results
                    (bounded: max depth 3, max 45 tool calls)
                 ─► analyse: evidence ─► findings (each with points,
                    confidence class, ATT&CK techniques, evidence IDs)
                 ─► conclude: score ─► severity + verdict, timeline,
                    technique map, recommended actions (approval needed)
```

**Pivoting** is the core SOC skill. Starting from 203.0.113.45 the engine goes:

| Step | Evidence | New lead |
| --- | --- | --- |
| 1 | 40 failures then a success for jsmith from 203.0.113.45 | user jsmith |
| 2 | jsmith opened a remote desktop session on WS-001 from the VPN | host WS-001 |
| 3 | WS-001 ran encoded PowerShell and `rc.exe` (critical EDR alert) | the hash of rc.exe |
| 4 | WS-001 sent 840 MB to 203.0.113.200 | IP 203.0.113.200 (labelled malicious) |

**Pivots are deliberately narrow.** An early version followed every host a
user had logged in to. Because every office login names the domain controller,
a phishing investigation wandered into the unrelated stolen-admin case. Now
only remote sessions (`remote_interactive`, `network`) count as "reached
another computer". Scoping is a real analyst judgement, and here it is written
down and tested.

## Severity scoring, transparently

Every finding carries points and the report lists them. That is the
`severity_rationale`:

| Finding (examples) | Points | Confidence |
| --- | ---: | --- |
| Password guessing succeeded | +50 | derived |
| Threat intelligence: malicious | +30 | external |
| EDR alert (critical / high / medium) | +35 / +20 / +10, capped at 60 in total | observed |
| Account added to a privileged group | +30 | observed |
| Privileged change soon after an unusual login | +20 | hypothesis |
| Prompt-injection text in log data | +15 | observed |
| Port scan covered by an approved change | -20 (cancels that scan only) | observed |

Score 80+ is critical, 40+ high, 20+ medium. A verdict of *benign* needs a
low score and working detectors. An approved change cancels the points of the
scan it describes, and nothing else that computer did.

## Why correlation beats single alerts

The stolen admin account (kchen) produces **no failed logins**, so login rules
see nothing. The engine sees three weak signals: a login at 03:00 on a Sunday
from a new address, a remote desktop session to the domain controller, and a
new Domain Admin. Then it notices that the privileged change came 11 minutes
after the unusual login by the same account. That correlation is what makes it
critical.

## Results on the lab (all checked by `tests/test_investigation.py`)

| Start from | Verdict | Severity | Key ATT&CK |
| --- | --- | --- | --- |
| 203.0.113.45 (brute force) | malicious | critical | T1110.001, T1078, T1059.001, T1567.002 |
| 203.0.113.77 (spray) | malicious | high | T1110.003 |
| WS-004 or 203.0.113.150 (phishing) | malicious | critical | T1566.001, T1204.002, T1547.001, T1071.001 |
| user kchen (stolen admin) | malicious | critical | T1078, T1098, T1136.002 |
| 10.10.1.5 (approved scan) | **benign** | low | cites CHG-1042 |
| 198.51.100.40 (travel) | **benign** | low | - |
| 203.0.113.99 (prompt injection) | suspicious | low | reports the injection, does not obey it |

## Security points to explain in an interview

- **Least privilege for child processes.** Servers start with a minimal
  environment (`PATH`, `HOME`...) plus `SENTINELX_DATA_DIR`. API keys and
  database passwords held by the backend never reach them.
- **Allowlist, not blocklist.** A tool missing from `policy.py` is denied,
  even if a server advertises it.
- **Schema validation before calling.** Wrong types, unknown fields and empty
  strings are refused by the host, not left to each server.
- **Untrusted data stays data.** Usernames that do not look like usernames are
  never pivoted on, and instruction-like text becomes a finding.
- **Bounded execution.** Depth and call budgets mean the engine always stops,
  and the report says what it skipped.

## Commands

```shell
uv run --locked python -m sentinelx.synthetic.generate
uv run --locked sentinelx --servers
uv run --locked sentinelx --investigate "Investigate 203.0.113.45"
uv run --locked sentinelx --investigate "user kchen" --create-case
uv run --locked sentinelx --tool get_incident --args '{"incident_id": "INC-0001"}'
uv run --locked pytest
```

Expected: 110 tests pass. The live manager test starts all five servers over
stdio and takes a few seconds.

## Common errors

- **`No IP, user, host, domain, hash or CVE found`**: write the indicator
  plainly, e.g. `user kchen` or `host WS-004`.
- **A server shows `healthy: false` in `--servers`**: its `error` field says
  why. Usually the lab has not been generated.
- **Incident IDs keep counting up**: cases persist in
  `data/incidents/incidents.db`. Delete that file to start fresh.

## Knowledge check

1. What is the difference between the MCP *host*, an MCP *client* and an MCP *server* in SentinelX?
2. Why can the `agent` role call `search_logs` but not `create_incident`?
3. Why did following every login host make investigations worse, and what rule fixed it?
4. Which findings are `hypothesis`, and why should a report label them?
5. The threat-intel server is down. What does the engine do, and where does the report say so?

## Definition of done

- [x] One client manager connects to all five servers, discovers their capabilities and enforces permissions.
- [x] A simulated incident is investigated across several sources without an LLM.
- [x] Every scenario in the lab gets the expected verdict, including both benign look-alikes.
- [x] Lint, format and tests pass in CI.
