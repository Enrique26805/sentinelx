# Frontend milestone 2: the real API contract and incident pages

## What we built

1. **Types generated from the backend's contract.** The dashboard's data
   types now come straight from `docs/api/openapi.json`.
2. **A real HTTP client** for the FastAPI backend, behind the same
   `SentinelApi` interface as the mock. One environment variable,
   `SENTINELX_API_URL`, switches between them.
3. **Incident pages**: a filterable incident list, and an incident page with
   the timeline, ATT&CK techniques grouped by tactic, involved users, IPs and
   hosts, linked alerts, status and severity controls, and analyst notes.
4. **Alert actions**: mark an alert triaged, close it or reopen it.

## Key ideas

### Contract-first, and what happens when the guess is wrong

In milestone 1 the frontend guessed the API's shape (string ids, a `title`,
an `assignee`). When the backend published its real contract, most guesses
were wrong: ids are numbers, there is a `summary` and a free-form `details`
object, no assignee, and severities stop at `low`.

This is normal. What matters is how cheap the fix is. Because every screen
read data through one typed layer, the fix was: regenerate types, then fix
each place TypeScript flagged. The compiler produced the to-do list.

### Generating types from OpenAPI

OpenAPI is a JSON description of an HTTP API: every path, parameter and
response shape. FastAPI writes it automatically from the Pydantic models.
`openapi-typescript` turns it into TypeScript:

```shell
npm run api:types    # docs/api/openapi.json -> src/lib/api/generated/schema.ts
```

`src/lib/api/types.ts` then gives the generated types friendly names:
`type Alert = components["schemas"]["AlertRead"]`. Nobody edits the generated
file by hand.

CI regenerates the types before type checking. If a backend change breaks a
screen (a renamed field, say), CI fails on that pull request instead of the
dashboard breaking at runtime.

This happened for real while this milestone's pull request was open: the
backend added a required `case_ref` field to incidents and new timeline entry
kinds (`investigation`, `evidence`, `event`). Regenerating the types made the
mock data stop compiling until it had `case_ref`, and the timeline now gives
each new kind its own icon instead of treating them as notes.

`allOf<T>()` in `types.ts` is a small trick: it makes TypeScript check that a
list such as `INCIDENT_STATUSES` contains every value of the union type. If the
backend adds a status, the list stops compiling until someone adds it.

### Where the API call happens

The HTTP client runs only on the dashboard's **server** (Server Components
and Server Actions). The browser never calls the backend:

- the backend address stays private and can live on an internal Docker network;
- no CORS setup is needed (CORS is the browser rule that blocks a page from
  calling a different origin unless that origin allows it);
- `SENTINELX_API_URL` has no `NEXT_PUBLIC_` prefix, so Next.js never puts it
  in browser JavaScript.

`import "server-only"` at the top of `lib/api/index.ts` makes the build fail if
a Client Component ever imports it.

### Filtering: backend versus dashboard

The backend filters by one severity and one status and pages results (at most
200 per request). The queue needs more: several severities at once, free-text
search and a sort order. So the client reads every page (`readAll`) and the
dashboard's server filters with the pure functions in `filters.ts`.

That is fine for a lab with dozens of alerts. With millions, you would add
search and multi-value filters to the backend instead. Knowing where a
shortcut stops working is part of the design.

### Free-form `details`

`details` is `{ [key: string]: unknown }`: each rule puts different keys in it
(the brute-force rule adds `failure_count`, `threshold`, and so on).
`alert-details.ts` reads it defensively, checking each value's type before use,
and the alert panel lists any keys it doesn't know as "other details". A rule
can add new data without breaking the screen.

### Server Actions for changes

A Server Action is an async function marked `"use server"`. A form can call it
directly: `<form action={setAlertStatus.bind(null, alert.id, "closed")}>`.
Next.js sends a POST behind the scenes, runs the function on the server, and
`refresh()` re-renders the page with fresh data.

Two lessons from `app/actions.ts`:

- **Validate as if it were a public API.** Anyone can send that POST request,
  so each action checks that the id is a positive integer and the status is one
  of the allowed values.
- **Forms without JavaScript.** These are real HTML forms, so they work before
  the page's JavaScript has loaded. `SubmitButton` uses `useFormStatus` to show
  a spinner while the form is sending, and `NoteForm` uses `useActionState` to
  show the action's error message.

### The incident timeline

The backend merges an incident's alerts (what the attacker did) and notes (what
the team did) into one time-ordered list. The mock store copies the same rule,
so the page looks the same on either source. The timeline groups entries by
UTC day and gives each note kind its own icon (opened, alert linked, status or
severity change, comment). Every status or severity change writes a note, so
the incident is its own audit trail.

### Mock data that behaves like the backend

`mock/store.ts` is a small in-memory database that copies the backend's
service rules: a status change writes a `status_change` note with
`{from, to}`, a comment updates the incident's `updated_at`, and so on. Tests
create a fresh store with a fixed clock, so results never depend on the time
they run.

## Files

| File | Responsibility |
| --- | --- |
| `frontend/src/lib/api/generated/schema.ts` | Generated from OpenAPI. Don't edit. |
| `frontend/src/lib/api/types.ts` | Friendly names and enum lists for the generated types |
| `frontend/src/lib/api/http.ts` | HTTP client: paging, errors, 404 as null |
| `frontend/src/lib/api/index.ts` | `getApi()`: chooses mock or HTTP from `SENTINELX_API_URL` |
| `frontend/src/lib/api/mock/store.ts` | In-memory store copying the backend's rules |
| `frontend/src/lib/api/alert-details.ts` | Safe readers for `details` |
| `frontend/src/lib/api/incident-insights.ts` | Techniques by tactic, involved entities |
| `frontend/src/app/actions.ts` | Server Actions: alert status, incident status and severity, notes |
| `frontend/src/app/incidents/` | Incident list and detail pages |
| `frontend/src/components/incidents/` | Timeline, controls, note form, table, filters |
| `frontend/src/app/error.tsx` | Friendly page when the backend can't be reached |

## Commands

```shell
# Terminal 1, repository root: start the backend and load alerts
docker compose up -d postgres
export SENTINELX_DATABASE_URL="postgresql+psycopg://sentinelx:sentinelx@localhost:5432/sentinelx"
uv run --locked python -m sentinelx.synthetic.generate
uv run --locked python -m sentinelx.backend migrate
uv run --locked python -m sentinelx.backend serve
# in another terminal: curl -X POST http://127.0.0.1:8000/api/v1/alerts/import

# Terminal 2: the dashboard on the live backend
cd frontend
SENTINELX_API_URL=http://127.0.0.1:8000 npm run dev
```

Leave `SENTINELX_API_URL` unset to use the synthetic data.

## Tests

44 unit and component tests, plus 4 integration tests that run only when
`SENTINELX_IT_API_URL` points at a running backend. I ran those against a
local backend (SQLite) with imported alerts and they passed: health, alert
listing, a status change and its undo, and a 404 for a missing incident. I
also loaded `/alerts`, `/incidents` and `/incidents/1` from that backend.

## Common errors

- **"Backend unreachable" in the sidebar**: the API is not running, or
  `SENTINELX_API_URL` has the wrong port.
- **`usePathname()` outside `<Suspense>` during build**: a Client Component
  reads the URL during prerendering. The sidebar wraps its links in
  `<Suspense>` with a fallback that highlights nothing.
- **Type errors after pulling main**: the backend contract changed. Run
  `npm run api:types` and fix what TypeScript reports.

## Knowledge check

1. Why does the browser never call the FastAPI backend directly?
2. What does CI gain by regenerating the API types before type checking?
3. Why must a Server Action validate its arguments even though only our own
   forms call it?
4. When would filtering on the dashboard's server stop being acceptable?

## Definition of done

The dashboard works on both the mock and a live backend with the same screens;
incidents show their timeline, techniques, entities and alerts; status,
severity and note changes are saved and appear in the timeline; all CI checks
pass.
