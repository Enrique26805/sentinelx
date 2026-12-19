# SentinelX API contract

`openapi.json` is the OpenAPI 3 description of the SentinelX REST API,
generated from the FastAPI code. The dashboard builds against it.

- Base path: `/api/v1`
- Timestamps are ISO 8601 with a UTC offset, for example `2026-10-06T10:00:00Z`.
- Lists return `{items, total, limit, offset}`; page with `limit` and `offset`.
- Errors return `{"detail": ...}`: `404` not found, `409` conflict with a
  rule (duplicate alert, alert already in another incident), `422` invalid input.

Regenerate after changing the API, and commit the result:

```shell
uv run --locked python -m sentinelx.backend openapi
```

A test fails if this file and the code disagree. While the server runs, the
same contract is served at `http://127.0.0.1:8000/openapi.json` with
interactive docs at `http://127.0.0.1:8000/docs`.
