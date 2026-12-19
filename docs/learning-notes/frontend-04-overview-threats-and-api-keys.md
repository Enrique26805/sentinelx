# Frontend milestone 4: overview, anomalies, threat intel and API keys

## What we built

- **Overview** (`/`, now the home page): six headline numbers (open alerts,
  critical open alerts, alerts not yet triaged, open incidents, running
  investigations, malicious verdicts), alerts per day for the lab week, the
  most alerted users and IPs, ATT&CK tactics in open alerts, and the latest
  incidents and investigations. Each number links to the filtered screen
  behind it.
- **Anomalies & threat intel** (`/threats`):
  - the Isolation Forest's most unusual hourly windows, each with its score
    against the threshold, the features that made it unusual ("failed login
    attempts: 40, normal 0") and an **Investigate** button pre-filling the
    investigation form;
  - a threat-intelligence lookup for IPs, domains, file hashes and CVEs.
- **API keys**: the backend now has roles and keys. The dashboard can send a
  key (`SENTINELX_API_KEY`), shows who it is acting as, and says clearly when
  the backend refuses it.

## Key ideas

### Choosing the form of each number

A chart is not always the answer. "How many critical alerts are open?" is one
number, so it is a **stat tile**. "How did alerts move across the week?" is
change over time, so it is a **bar chart** with one bar per day. "Which users
and IPs appear most?" is a ranking, so it is a **bar list** sorted by value.
Each form answers one question quickly.

The daily chart uses a single colour because it shows one series (alert
count). The severity breakdown appears in a tooltip on hover or keyboard
focus instead of a rainbow of stacked colours. Only the busiest day gets a
number on the chart; labelling every bar adds noise. A visually hidden table
gives screen-reader users the same data.

### Overview numbers are pure functions

`lib/api/overview.ts` works the numbers out from the alerts, incidents and
investigations the API already returns. No new backend endpoint was needed,
and because the functions are pure (same input, same output), they are easy
to test with the mock data.

### Graceful degradation: when an endpoint doesn't exist yet

Anomaly scores and threat intel live in MCP servers. The backend doesn't
expose them over REST yet (we asked for `GET /api/v1/anomalies` and
`GET /api/v1/threat-intel`). The dashboard is built for both cases:

- in mock mode it shows data **recorded from the real MCP servers**;
- with the live backend, the HTTP client treats a `404` from those paths as
  "not offered" and returns `null`, and the panel explains that the backend
  doesn't provide this over its API yet. Nothing crashes.

The types for these responses (`lib/api/threats.ts`) are hand-written from
the MCP tools' output for now. When the endpoints appear in
`docs/api/openapi.json`, they get replaced by generated types.

### Normalising different answers into one shape

The threat-intel server answers CVE lookups differently from IP, domain and
hash lookups (`in_sample` and `entry` instead of `found` and `label`).
`normalizeIntel` turns all of them into one `IntelResult`, so the screen has
one card design. Extra fields a source sends (like `resolves_to`) are kept and
shown instead of being dropped.

An unknown indicator is labelled **unknown**, never "safe": absence from a
small dataset is not evidence of innocence. The card says so.

### Validating input before looking it up

`validateIndicator` checks an IPv4 address, a domain, a 64-character SHA-256
hash or a `CVE-YYYY-NNNN` id before anything is sent, matching the MCP
server's own checks. The lookup form is a plain `GET` form: the indicator goes
into the URL, so results are shareable and need no browser JavaScript.

### API keys and roles

The backend's new rules: `viewer` can read, `analyst` can also change things
and start investigations, `admin` can also decide approvals and manage keys.
Keys go in the `X-API-Key` header.

The dashboard reads `SENTINELX_API_KEY` on its server and adds the header to
every backend request, including the live-progress stream. That is a real
advantage of proxying the stream: a browser's `EventSource` cannot send custom
headers, so without the proxy the key would have to go in the URL, where it
can end up in logs.

Trade-off to be able to explain: the dashboard acts as **one** backend
identity, configured by whoever runs it. That suits a single-analyst local
lab. A team deployment would add sign-in to the dashboard and pass each
analyst's own identity to the backend.

The sidebar calls `GET /api/v1/me` and shows "Acting as dashboard (analyst)".
If the backend answers `401` or `403`, it shows "API key needed" instead of a
confusing empty page.

## Files

| File | Responsibility |
| --- | --- |
| `frontend/src/app/page.tsx` | Overview page |
| `frontend/src/lib/api/overview.ts` | Headline numbers, alerts per day, top entities, tactics |
| `frontend/src/components/overview/DailyAlertsChart.tsx` | Bar chart with tooltips and a hidden table |
| `frontend/src/components/ui/StatTile.tsx`, `BarList.tsx` | Reusable number tile and ranked list |
| `frontend/src/app/threats/page.tsx` | Anomalies and lookup page |
| `frontend/src/lib/api/threats.ts` | Anomaly and intel types, `normalizeIntel`, `validateIndicator` |
| `frontend/src/lib/api/mock/threats.ts` | Recorded anomaly and intel answers |
| `frontend/src/components/threats/` | Anomaly table, lookup form and result card |
| `frontend/src/lib/api/http.ts`, `index.ts` | `X-API-Key`, `whoAmI`, 404 as "not offered" |

## Commands

```shell
cd frontend
npm run dev                       # mock mode
# with a backend that requires keys:
SENTINELX_API_URL=http://127.0.0.1:8000 SENTINELX_API_KEY=sx_... npm run dev
npm test                          # 72 tests
```

Try `/threats?type=ip&value=203.0.113.150` and
`/threats?type=cve&value=CVE-2021-44228`.

## Tests

- `overview-threats.test.ts`: alerts per day, top entities, tactic order,
  headline numbers, indicator validation, CVE normalisation, unknown
  indicators never called safe, and `404` treated as "not offered".
- `threats.test.tsx`, `DailyAlertsChart.test.tsx`: the anomaly table links
  to investigations, the intel card says the data is simulated, the chart has
  an accessible table.
- `http.test.ts`: the API key is sent as `X-API-Key`.
- Against a local backend with `SENTINELX_AUTH_REQUIRED=true` and an analyst
  key: every page loaded, the sidebar showed the identity, and a live
  investigation streamed through the proxy with the key. Without the key the
  pages show the error screen and the sidebar says a key is needed.

## Knowledge check

1. Why is "critical open alerts" a stat tile and not a chart?
2. Why does the daily chart use one colour and a tooltip for severities?
3. What does the dashboard do when the backend has no `/anomalies` endpoint?
4. Why is proxying the live stream safer than giving the browser the API key?
5. What would a team deployment need that this single-key design lacks?

## Definition of done

The overview, anomalies and threat-intel screens work in mock mode and
degrade cleanly on a backend without those endpoints; the dashboard works
against a backend that requires API keys; all CI checks pass.
