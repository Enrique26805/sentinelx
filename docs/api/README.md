# SentinelX API contract

`openapi.json` is the OpenAPI 3 description of the SentinelX REST API,
generated from the FastAPI code. The dashboard builds against it.

- Base path: `/api/v1`
- Timestamps are ISO 8601 with a UTC offset, for example `2026-10-06T10:00:00Z`.
- Lists return `{items, total, limit, offset}`; page with `limit` and `offset`.
- Errors return `{"detail": ...}`: `404` not found, `409` conflict with a
  rule (duplicate alert, alert already in another incident), `422` invalid input.
- IDs and offsets go up to 2147483647, and timestamps must be between 1970 and
  2099. Text must be valid Unicode without NUL characters, and numbers cannot be
  `NaN` or `Infinity`. An alert's `details` can be 64 KB; the other size limits
  are in `openapi.json`.
- The API answers only to the host names in `SENTINELX_ALLOWED_HOSTS` (`400`
  otherwise). Changes sent by a web page on another site get a `403`.

Investigations default to `"mode": "engine"` (deterministic, no AI model);
their report carries `verdict`, `severity`, `score`, `severity_rationale`,
`findings`, `techniques`, `timeline` and `proposed_actions`. Incidents may
carry `case_ref`, the ID of a case in the Incident Response server's store.
Investigations run in the background: `POST /investigations` returns `202`
with status `queued`. Follow `GET /investigations/{id}/events`, a
Server-Sent Events stream with `step`, `evidence`, `status` and a final `end`
event (use the browser's `EventSource`), or poll `GET /investigations/{id}`.
The stream closes without `end` if its API key is revoked. A failed
investigation's `error` is a short message, usually with a reference that leads to
the full error in the server log.

Lookups through the MCP servers: `GET /anomalies`, `/anomalies/ip/{ip}`,
`/threat-intel?type=ip|domain|sha256|cve&value=`, `/knowledge/search?q=`,
`/knowledge/documents/{doc_id}`, `/mcp/servers`, `/mcp/tools`. The first call
starts the servers (a few seconds); later calls are fast. `503` means a
server is down, `422` that it rejected the input. Investigation reports carry
`knowledge` (cited reference passages, not evidence) and, in agent mode,
`agent` (planner, narrative, grounding, pending decisions, trace).

Authentication: send an API key in the `X-API-Key` header (the live stream
also accepts `?api_key=`). Roles are `viewer` < `analyst` < `admin`. Without
`SENTINELX_AUTH_REQUIRED`, requests without a key act as an analyst; approval
decisions, `/api-keys` and `/audit` always need an admin key. `GET /me` says
who you are. `401` means no or bad key, `403` a role too low, `429` too many
investigations running.

Regenerate after changing the API, and commit the result:

```shell
uv run --locked python -m sentinelx.backend openapi
```

A test fails if this file and the code disagree. While the server runs, the
same contract is served at `http://127.0.0.1:8000/openapi.json` with
interactive docs at `http://127.0.0.1:8000/docs`.
