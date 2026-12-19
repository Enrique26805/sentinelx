# Backend 1: a FastAPI service with a PostgreSQL database

Brief phase covered: the first part of **Phase 9** (FastAPI application and
PostgreSQL persistence). Later backend milestones add investigations, live
progress, authentication and approvals.

## What we built

1. **A REST API** in `src/sentinelx/backend/` built with FastAPI. It serves
   alerts, incidents, incident notes and an incident timeline under `/api/v1`.
2. **A relational database model** (alerts, incidents, incident notes) written
   with SQLAlchemy, which runs on PostgreSQL in Docker or on a SQLite file for
   quick local runs and tests.
3. **Database migrations** with Alembic, so a database can be created or
   upgraded with one command and every schema change is versioned in Git.
4. **An alert import** that runs the existing detection rules over the
   synthetic logs and stores each alert once, however often you import.
5. **A published API contract**, `docs/api/openapi.json`, generated from the
   code. The dashboard is built against this file, and a test fails if the code
   and the file disagree.
6. **CI on real PostgreSQL**: a new CI job starts a throwaway PostgreSQL
   container and runs the backend tests against it.

## Concepts to understand

### REST, resources and status codes
REST organises an API around *resources* (nouns) addressed by URLs, and uses
HTTP methods as the verbs: `GET /incidents` lists, `POST /incidents` creates,
`PATCH /incidents/3` changes part of incident 3. Status codes tell the client
what happened without reading the body: `201 Created`, `404 Not Found`,
`409 Conflict` (the request is valid but breaks a rule, such as a duplicate
alert or an alert that already belongs to another incident) and
`422 Unprocessable Entity` (the input itself is invalid, such as a severity of
"bogus" or a timestamp without a timezone).

### Layers: routes, services, models, schemas
- `api/*.py` (routes) only translate HTTP into function calls and back.
- `services.py` holds the rules ("an alert can belong to one incident",
  "an incident's default severity is its worst alert's").
- `models.py` describes how rows are *stored*.
- `schemas.py` describes what goes *over the wire* (Pydantic models).

Keeping storage shape and wire shape separate means a table can change
without breaking the dashboard, and the rules can be tested without HTTP.

### Pydantic validation
FastAPI reads the type hints on `schemas.AlertCreate` and rejects bad input
before our code runs. `src_ip: IPvAnyAddress` refuses "not-an-ip"; a custom
validator refuses timestamps without a timezone, because "10:00" is ambiguous
across time zones and security timelines must be exact.

### Tables, keys and indexes
Each table has a **primary key** (`id`) that uniquely names a row. A
**foreign key** (`alerts.incident_id -> incidents.id`) links rows and lets the
database refuse links to incidents that do not exist. `ON DELETE CASCADE` on
notes means deleting an incident deletes its notes; `ON DELETE SET NULL` on
alerts means deleting an incident keeps its alerts but unlinks them. An
**index** (on `severity`, `status`, `src_ip`, `first_seen`) is a sorted lookup
structure, like a book's index, that makes filters fast on large tables.

### Transactions and sessions
A database **transaction** groups changes so they all happen or none do.
Opening an incident creates the incident, a "created" note, an "alert linked"
note and updates the alert. If any part fails, the session rolls back and the
database is left as it was. We open one session per HTTP request
(`api/deps.py`) and always close it.

### Idempotent import and the fingerprint
Importing twice must not double the alerts. Each alert gets a
`fingerprint`, a SHA-256 hash of rule, source IP and start time, stored in a
column with a **unique constraint**. A re-import sees the fingerprint already
exists and skips it. "Idempotent" means doing it twice has the same effect as
doing it once.

### Preserving original evidence
`alerts.raw` keeps the alert exactly as the detection produced it. The other
columns are normalised copies for filtering. This follows the brief's rule:
never silently alter or discard source data.

### Migrations
`models.py` is what the code *expects*; the database is what *exists*. A
migration (`migrations/versions/0001_...py`) is a script that moves a
database from one version to the next. Alembic records the version in an
`alembic_version` table. `test_migrations_match_models` compares the migrated
database with the models and fails if someone changes a model without writing
a migration.

### PostgreSQL versus SQLite
PostgreSQL is a database *server*: many clients, concurrent writes, `JSONB`
columns that can be indexed. SQLite is a file inside your program, perfect for
tests. SQLAlchemy hides most differences; we handle the two that matter here:
SQLite drops timezones (the `UTCDateTime` type puts them back) and ignores
foreign keys unless asked (we turn them on). CI runs the tests on both.

### The API contract (OpenAPI)
FastAPI generates an OpenAPI document: every path, parameter and response
shape as JSON. Committing it to `docs/api/openapi.json` gives the frontend a
stable contract and makes every API change visible in a pull request diff.
Interactive docs are at `http://127.0.0.1:8000/docs` while the server runs.

## How this relates to the Incident Response MCP server

The Incident Response MCP server keeps its own SQLite case store, used by the
agent over MCP. The backend's PostgreSQL database is what the dashboard reads.
To keep them from drifting apart, a later backend milestone imports agent-made
cases into PostgreSQL by their case ID (`INC-0001`) instead of letting each
side invent its own copy, and approvals are decided only through the API.

## Files

| File | Responsibility |
| --- | --- |
| `src/sentinelx/backend/app.py` | builds the FastAPI app, maps errors to status codes, CORS |
| `src/sentinelx/backend/config.py` | settings from environment variables |
| `src/sentinelx/backend/db.py` | engine, sessions, UTC timestamps, JSON column type |
| `src/sentinelx/backend/models.py` | tables: alerts, incidents, incident_notes |
| `src/sentinelx/backend/schemas.py` | request and response models |
| `src/sentinelx/backend/services.py` | rules, alert import, timeline |
| `src/sentinelx/backend/api/` | one router per area: health, alerts, incidents |
| `src/sentinelx/backend/migrate.py`, `migrations/` | Alembic migrations |
| `src/sentinelx/backend/__main__.py` | `migrate`, `serve` and `openapi` commands |
| `docs/api/openapi.json` | the generated API contract |
| `docker-compose.yml` | a local PostgreSQL container |
| `tests/backend/` | API, migration and contract tests |

## Commands (from the project folder)

```shell
uv run --locked python -m sentinelx.synthetic.generate   # synthetic lab data
docker compose up -d postgres                             # optional: PostgreSQL
```

PowerShell:

```powershell
$env:SENTINELX_DATABASE_URL = "postgresql+psycopg://sentinelx:sentinelx@localhost:5432/sentinelx"
```

macOS or Linux:

```bash
export SENTINELX_DATABASE_URL="postgresql+psycopg://sentinelx:sentinelx@localhost:5432/sentinelx"
```

Skip the variable to use a SQLite file at `data/backend/sentinelx.db`. Then:

```shell
uv run --locked python -m sentinelx.backend migrate
uv run --locked python -m sentinelx.backend serve
```

Open `http://127.0.0.1:8000/docs`, run `POST /api/v1/alerts/import`, then
`GET /api/v1/alerts`, and open an incident with `POST /api/v1/incidents`.

## Tests and expected results

```shell
uv run --locked pytest tests/backend
```

All backend tests pass on SQLite. With `SENTINELX_TEST_DATABASE_URL` set to a
PostgreSQL URL they run against PostgreSQL instead, which is what the
"Backend tests on PostgreSQL" CI job does.

## Common errors

- **`409 Synthetic logs not found`** on import: generate the lab first.
- **`connection refused` on port 5432**: PostgreSQL is not running. Run
  `docker compose up -d postgres` and wait for `docker compose ps` to say
  healthy.
- **`no such table: alerts`**: run `python -m sentinelx.backend migrate`.
- **`test_committed_openapi_contract_is_current` fails**: you changed the API.
  Run `uv run --locked python -m sentinelx.backend openapi` and commit the file.
- **`test_migrations_match_models` fails**: you changed a model. Add a new file
  in `migrations/versions/` describing the change.

## Knowledge check

1. Why is a duplicate alert a `409` but a bad IP address a `422`?
2. What would go wrong if the import used a random ID instead of a fingerprint?
3. Why do alerts use `ON DELETE SET NULL` but notes use `ON DELETE CASCADE`?
4. What does a migration give you that `Base.metadata.create_all()` does not?
5. Why does the dashboard build against `openapi.json` rather than the code?

## Interview talking points

- "The API is layered: thin routes, a service layer with the domain rules,
  and separate storage and wire models, so each can change independently."
- "Alert ingestion is idempotent through a content fingerprint with a unique
  constraint, and the original detection output is preserved unmodified."
- "Schema changes go through versioned Alembic migrations, and a test proves
  the migrations and models agree. CI runs the suite on PostgreSQL."
- "The OpenAPI contract is generated and committed, so API changes show up in
  code review and the frontend can build in parallel."

## Definition of done

- `uv run --locked pytest` passes, including `tests/backend`.
- The API starts, imports alerts from the synthetic lab, and an incident can be
  opened, updated, annotated and shown as a timeline.
- `docs/api/openapi.json` matches the code.
