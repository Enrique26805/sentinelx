# Backend 4: API keys, roles, the audit log and approval decisions

Brief phases covered: the API side of **Phase 10** (authentication,
role-based access control, audit logging, rate limiting, safe approval
workflows) and the approval interface data from **Phase 9**.

## What we built

1. **API keys** sent in the `X-API-Key` header. Create the first one on the
   command line; admins can create and revoke more through the API.
2. **Three roles**: `viewer` (read), `analyst` (also create, change and
   investigate), `admin` (also approval decisions, key management, audit log).
3. **An audit log** (`audit_events` table, `GET /api/v1/audit`) recording who
   created, changed, imported, investigated, approved or revoked what.
4. **Case files and approvals** from the Incident Response MCP server,
   readable through the API (`/cases`, `/approvals`), and **the only place an
   approval can be decided**: `POST /approvals/{id}/decision` with `{"decision": "approved" | "rejected", "note": ...}`, admin only.
5. **A cap on concurrent investigations** (`429 Too Many Requests`).
6. **`GET /api/v1/me`** so the dashboard can tell who is signed in and hide
   buttons a role cannot use.

## Concepts to understand

### Authentication versus authorisation
Authentication is *who are you?* (the key identifies "enrique").
Authorisation is *may you do this?* (enrique's role is admin, so yes). A
`401 Unauthorized` means "I don't know who you are" (no key or a bad key); a
`403 Forbidden` means "I know who you are, and you may not".

### Role-based access control (RBAC)
Permissions are attached to roles, and roles to keys, instead of listing
permissions per person. Our roles are ordered, so each route only states its
minimum (`Viewer`, `Analyst`, `Admin` dependencies in `auth.py`). FastAPI runs
the check before the route. A route can still forget to declare one:
`PATCH /incidents/{id}` did, so anyone could close an incident without a key
and without an audit record. `test_every_route_except_health_needs_a_key` now
calls every route in the API contract without a key and fails if one answers.

### Storing keys safely
A key is 32 random bytes (`secrets.token_urlsafe`). We store only its SHA-256
hash plus a short prefix for display. If someone copies the database, they
still cannot use the keys. Slow hashes such as bcrypt exist for human
passwords, which are short and guessable; a 256-bit random key cannot be
guessed, so a fast hash is enough. We compare hashes with
`hmac.compare_digest`, which takes the same time whether or not they match,
so response timing reveals nothing.

### Open by default locally, closed when it matters
With `SENTINELX_AUTH_REQUIRED` unset, requests without a key act as an
analyst, so local development and the dashboard work without setup. Two
things always need a real key: **approval decisions** and **key management**.
Set `SENTINELX_AUTH_REQUIRED=true` and every route except `/health` needs a
key. This is "secure the dangerous operations first", and a documented,
deliberate trade-off.

### Separating investigation from response
The AI agent and the engine may *request* a response action (disable an
account) through MCP, which only records a pending request. Deciding it needs
an admin key on this API. Even an approved request is only a record for a
human responder: SentinelX executes nothing. The decision is written to the
case store, noted on the linked incident and recorded in the audit log.

### Reading through instead of copying
`/cases` and `/approvals` read the Incident Response server's case store
directly, so there is one copy of each case. Backend incidents link to cases
with `case_ref` (Backend 3).

### Rate limiting by capacity
Each investigation starts five server processes. Instead of counting requests
per minute, we cap how many investigations can be queued or running
(`SENTINELX_MAX_ACTIVE_INVESTIGATIONS`, default 3) and answer `429` with a
`Retry-After` header when the cap is reached.

### The EventSource exception
Browsers' `EventSource` cannot send custom headers, so the live stream also
accepts `?api_key=`. Query strings can end up in server logs, which is why
only that one route accepts it.

## Files

| File | Responsibility |
| --- | --- |
| `src/sentinelx/backend/auth.py` | keys, principals, role checks, audit helper |
| `src/sentinelx/backend/api/access.py` | `/me`, `/api-keys`, `/audit` |
| `src/sentinelx/backend/api/cases.py` | `/cases`, `/approvals`, approval decisions |
| `src/sentinelx/backend/models.py` | `api_keys`, `audit_events` tables |
| `src/sentinelx/backend/migrations/versions/0004_...py` | their migration |
| `tests/backend/test_backend_access.py` | roles, keys, audit, approvals, limits |

## Commands (from the project folder)

```shell
uv run --locked python -m sentinelx.backend migrate
uv run --locked python -m sentinelx.backend create-key --name enrique --role admin
```

The second command prints the key once. Use it as a header (in PowerShell
use `curl.exe`):

```shell
curl -H "X-API-Key: sx_..." http://127.0.0.1:8000/api/v1/me
curl -H "X-API-Key: sx_..." http://127.0.0.1:8000/api/v1/approvals?status=pending
```

In the interactive docs (`/docs`), press **Authorize** and paste the key.

## Tests and expected results

```shell
uv run --locked pytest tests/backend
```

All pass on SQLite and, in CI, on PostgreSQL.

## Common errors

- **`401` "This action needs an admin API key"**: approval decisions and key
  management never work anonymously. Create an admin key.
- **`403`**: your key's role is too low for that action.
- **`409` on a decision**: the request was already approved or rejected.
- **`429`**: too many investigations are running; wait and retry.

## Knowledge check

1. When does the API answer `401`, and when `403`?
2. Why is it safe to use SHA-256, not bcrypt, for API keys?
3. Why can the agent request an approval but never decide one?
4. What does an approved `disable_account` request actually do in SentinelX?
5. Why does only the live-stream route accept `?api_key=`?

## Interview talking points

- "RBAC with three ordered roles enforced as FastAPI dependencies, keys stored
  as hashes and compared in constant time."
- "Human-in-the-loop by construction: agents can only request response
  actions; decisions require an admin key, are audited, and nothing executes."
- "Every write goes to an append-only audit log with actor, role and target."
- "Expensive work is protected by a capacity limit returning 429 with
  Retry-After."

## Definition of done

- An admin key can create and revoke keys; a viewer key cannot write.
- A pending approval can be approved only with an admin key, once, and the
  decision appears in the case store, on the linked incident and in the audit log.
