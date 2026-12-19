# Frontend milestone 3: investigations with live progress

## What we built

- **Investigation list** (`/investigations`) with status, verdict, severity
  and how long each run took.
- **New investigation form** (`/investigations/new`): request text, target IP
  and user, optional incident, engine or AI agent mode, and whether to file a
  case. Incident pages link to it pre-filled with the incident's entities.
- **Investigation page** (`/investigations/:id`) that updates **live** while
  the investigation runs: every status message and MCP tool call appears as
  it happens, and evidence arrives as it is collected. When the run ends, the
  report appears: verdict, severity and risk score with the points behind it,
  findings, the reconstructed attack timeline, ATT&CK techniques by tactic,
  facts kept apart from hypotheses, proposed response actions (each marked as
  needing approval), next steps and limitations.
- Incident pages now list their investigations, and the incident timeline
  links investigation entries.

## Key ideas

### Server-Sent Events (SSE)

An investigation takes seconds to minutes. The page could ask "anything
new?" every second (polling), but that wastes requests and still lags. With
**Server-Sent Events** the server keeps one HTTP response open and writes a
small message whenever something happens:

```text
event: step
data: {"seq": 3, "kind": "tool_call", "tool": "get_events_by_ip", ...}

event: status
data: {"status": "completed"}
```

The browser's built-in `EventSource` reads these and reconnects by itself if
the connection drops. SSE is one-way (server to browser), which is all a
progress view needs. WebSockets are two-way and more complex; we don't need
that here.

### Who talks to whom

```text
Browser --EventSource--> Next.js route /api/investigations/:id/events
                              |
             real backend:    +--fetch--> FastAPI /api/v1/investigations/:id/events (SSE)
             mock mode:       +--watchInvestigation() over the mock store
```

The browser still only talks to the dashboard. The Route Handler
(`app/api/investigations/[id]/events/route.ts`) passes the backend's stream
straight through, so the backend stays private and no CORS is needed. It
passes `request.signal` to the backend request, so when the analyst closes
the tab, the dashboard stops reading from the backend too.

In mock mode, `watchInvestigation` in `lib/api/sse.ts` produces the same
events by checking the mock store every 400 ms, using the same rules as the
backend's stream (each step and evidence item once, every status change, then
`end`). The page can't tell which one it is talking to.

### Server render first, then go live

The page is a Server Component: it renders everything known so far,
including the finished report for completed runs, so it is fast and works
without JavaScript. Only `LiveProgress` is a Client Component, and it opens an
`EventSource` only if the investigation is still queued or running.

When the stream sends `end`, `LiveProgress` calls `router.refresh()`. Next.js
re-renders the page on the server with the finished investigation, so the
report shows up. `key={investigation.status}` on `LiveProgress` makes React
start the component afresh with the new data instead of keeping old state.

`mergeById` ignores an item that arrives twice, which can happen after
`EventSource` reconnects.

### Facts, hypotheses and evidence provenance

The project brief asks SentinelX to keep verified facts apart from guesses.
The screen does this in three ways:

- each evidence item and finding carries a **confidence** tag: `observed`
  (seen in the data), `derived` (worked out from it), `external` (an outside
  source such as threat intel) or `hypothesis`;
- the report shows **Facts** and **Hypotheses** in separate panels;
- every evidence item shows the MCP server and tool that produced it, when it
  was observed and collected, its limitations, and the untouched source data
  behind a "Source data" toggle.

### Proposed actions are only proposals

Investigations may propose actions such as resetting a password or isolating
a host. SentinelX never performs them: each is shown as **Needs approval**.
Approving or rejecting them is the next milestone, once the backend's
approval API is ready.

### Mock data recorded from the real backend

`lib/api/mock/fixtures/investigations.json` is the actual output of the
backend's investigation engine on the synthetic lab: two malicious cases, the
approved port scan (correctly only "suspicious") and an agent run that failed
because no local model was running. Timestamps were moved into the lab week
and long id lists shortened. Starting a new investigation in mock mode
replays one of these step by step, so the live view works without a backend.

### Validating the form on the server

`startInvestigation` in `app/actions.ts` checks the IP with Node's `isIP`,
limits usernames to safe characters and the request to 2000 characters, and
only then calls the API. It returns a readable error for the form to show.
`redirect()` works by throwing, so it sits outside the `try` block.

## Files

| File | Responsibility |
| --- | --- |
| `frontend/src/app/investigations/` | List, new and detail pages |
| `frontend/src/app/api/investigations/[id]/events/route.ts` | SSE proxy (backend) or generator (mock) |
| `frontend/src/lib/api/sse.ts` | `watchInvestigation`, SSE message format |
| `frontend/src/lib/api/mock/investigations.ts` | Recorded runs and step-by-step replay |
| `frontend/src/components/investigations/LiveProgress.tsx` | `EventSource` client |
| `frontend/src/components/investigations/ReportView.tsx` | Verdict, findings, timeline, facts/hypotheses, actions |
| `frontend/src/components/investigations/StepList.tsx`, `EvidenceList.tsx` | Trace and evidence |
| `frontend/src/app/actions.ts` | `startInvestigation` |

## Commands

```shell
cd frontend
npm run dev    # mock mode: open /investigations/new and start one
SENTINELX_API_URL=http://127.0.0.1:8000 npm run dev   # live backend
npm test       # 57 tests
```

## Tests

- `investigations.test.ts`: the replay goes queued, running, completed with a
  report; listing and incident filters; the incident timeline gains
  investigation, evidence and event entries; `watchInvestigation` sends every
  step and evidence item exactly once, the status changes, then `end`.
- `components.test.tsx`: step list, evidence grouping, facts and hypotheses
  kept apart, one "Needs approval" per proposed action.
- `actions.test.ts`: the Server Action rejects bad input before calling the
  API and redirects to the new investigation.
- Against a local backend I streamed a real run through the dashboard's proxy
  (queued, running, 40 steps, 27 evidence items, end) and ran the integration
  test that starts an engine investigation and waits for its report.

## Common errors

- **The page never goes live**: a proxy or browser extension may buffer
  streaming responses. The route sends `Cache-Control: no-transform` and
  `X-Accel-Buffering: no` to ask proxies not to.
- **Agent mode fails with a connection error**: Ollama is not running on the
  backend machine. Use engine mode, which needs no AI model.

## Knowledge check

1. Why SSE and not polling or WebSockets for this screen?
2. What does passing `request.signal` to the upstream `fetch` prevent?
3. Why does `LiveProgress` call `router.refresh()` at the end instead of
   building the report itself from events?
4. What is the difference between an `observed` and a `derived` evidence item?

## Definition of done

Starting an investigation opens its page, which shows steps and evidence as
they arrive and the full report when it ends, on both the mock and the live
backend; all CI checks pass.
