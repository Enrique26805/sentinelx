# Backend 3: the API runs the investigation engine

Brief phases covered: **Phase 9** (investigation history, evidence viewer,
severity display, ATT&CK mapping) built on **Phase 5**'s deterministic
investigation engine.

## What we built

1. **`engine` mode** for `POST /api/v1/investigations`, now the default. The
   API calls `sentinelx.investigation.investigate_live`, the same engine the
   command line uses, instead of its own fixed playbook. The engine pivots
   across all five MCP servers, scores severity with reasons, maps ATT&CK
   techniques and rebuilds the attack timeline. (`playbook` is still accepted
   as an old name for `engine`.)
2. **The full engine result is stored**: verdict, severity, score and its
   rationale, findings, techniques, entities, attack timeline and proposed
   actions. Verdict, severity, score and case reference are also columns, so
   lists can show and filter them.
3. **Live evidence, then full provenance.** Progress events from the engine
   become steps and evidence rows as they happen; when the engine finishes, the
   rows are completed with source record IDs, observed time range and the raw
   tool result.
4. **Optional case filing** (`"open_case": true`): when the verdict is
   suspicious or malicious, the engine files a case in the Incident Response
   server's store and the backend incident stores its ID in `case_ref`.
5. **The incident timeline shows the attack itself** (kind `event`): logins,
   process launches and connections reconstructed by the engine, next to the
   alerts, notes and evidence.
6. **One permission system.** The agent runner now calls tools through
   `sentinelx.mcp_client.MCPConnectionManager` with the `agent` role, the
   engine with the `workflow` role. The backend's own tool-calling code was
   deleted.

## Concepts to understand

### Don't duplicate domain logic
Before this milestone the backend had its own small playbook and report
builder. Two pieces of code answering "how bad is this?" will eventually give
two different answers. Now there is one engine, used by the CLI, the API and
(soon) the agent, and the backend's job is only to run it and store the
result. In interviews this is "single source of truth".

### Reusing the engine's models as the API contract
The API's `Finding`, `TechniqueMapping`, `AttackTimelineEntry` and
`ProposedAction` schemas subclass the engine's own Pydantic models. If the
engine adds a field, the API contract changes with it, and the committed
`openapi.json` diff shows it in review.

### Reference, don't copy: `case_ref`
The Incident Response server keeps case files in its own SQLite store; the
dashboard reads PostgreSQL. Copying cases between them would mean two copies
that drift apart. Instead the PostgreSQL incident stores only the case's ID
(`INC-0001`) in a column with a **unique constraint**, so one backend incident
maps to at most one case file and either side can look the other up.

### A machine's opinion is a note, not a decision
The engine may assess an incident as critical. The backend records that as a
note ("concluded malicious, assessed severity critical, score 240") and leaves
the incident's own severity alone: a person decides. This keeps a human in
charge of anything that changes the case.

### Migrating data, not just schema
Migration `0003` adds columns and also rewrites old rows
(`mode = 'playbook'` becomes `'engine'`) so existing data stays valid under
the new rules. It uses Alembic's *batch* mode so the same migration works on
SQLite, which cannot alter most columns in place.

## Files

| File | Change |
| --- | --- |
| `src/sentinelx/backend/investigations.py` | engine runner, engine evidence conversion, agent runner on the MCP client |
| `src/sentinelx/backend/schemas.py` | richer report, engine models reused, `open_case`, verdict fields |
| `src/sentinelx/backend/models.py` | `investigations.verdict/severity/score/case_ref/open_case`, `incidents.case_ref` |
| `src/sentinelx/backend/migrations/versions/0003_...py` | the migration for those columns |
| `src/sentinelx/backend/services.py` | attack events on the incident timeline |
| `src/sentinelx/backend/mcp_bridge.py` | deleted; `sentinelx.mcp_client` replaces it |

## Commands (from the project folder)

```shell
uv run --locked python -m sentinelx.backend migrate
uv run --locked python -m sentinelx.backend serve
```

Then (in PowerShell use `curl.exe`):

```shell
curl -X POST http://127.0.0.1:8000/api/v1/investigations -H "content-type: application/json" -d "{\"target_ip\": \"203.0.113.45\", \"open_case\": true}"
curl -N http://127.0.0.1:8000/api/v1/investigations/1/events
curl http://127.0.0.1:8000/api/v1/investigations/1
```

The last command shows the verdict (malicious), severity (critical), score,
ATT&CK techniques (T1110 brute force) and the case ID.

## Tests and expected results

```shell
uv run --locked pytest tests/backend
```

Most tests run the engine in-process (fast); one starts the real MCP servers
over stdio. CI also runs the backend tests on PostgreSQL.

## Common errors

- **`422` "engine mode needs target_ip, target_user, or a request naming an
  indicator"**: the request text had no IP, user, host, domain, hash or CVE.
- **`case_ref` stays empty with `open_case`**: the verdict was benign or
  inconclusive, so no case was opened; the report's summary says why.
- **Old investigations show `engine` though you ran `playbook`**: migration
  `0003` renamed the mode on purpose.

## Knowledge check

1. Why did we delete the backend's own playbook instead of keeping both?
2. What stops two backend incidents pointing at the same case file?
3. Why is the engine's severity recorded as a note instead of applied?
4. Why does the migration update existing rows as well as adding columns?
5. Which tool permissions does the agent get, and where are they defined?

## Interview talking points

- "The API orchestrates; the domain logic lives in one deterministic engine
  shared by the CLI, the API and the agent."
- "The API schema reuses the engine's Pydantic models, so the contract can't
  drift from the implementation."
- "Two stores are linked by reference with a unique constraint rather than by
  copying, which avoids divergence."
- "Automated severity assessments are advisory; humans change case state."

## Definition of done

- An engine investigation of `203.0.113.45` completes with a verdict, scored
  severity, ATT&CK techniques and an attack timeline, all stored in PostgreSQL.
- With `open_case`, the linked incident gets the case ID and a verdict note.
