# Frontend milestone 1: the app shell and the alert queue

## What we built

The first screen of the SentinelX dashboard: an **alert queue**, the page a SOC
analyst lives in. It shows every alert from detection rules, the anomaly model
and threat intelligence, worst first, with:

- five summary cards (open alerts per severity) that double as quick filters;
- search by alert id, user, IP, host or ATT&CK technique;
- filters for severity, status and source, and a sort order;
- a detail panel beside the table for the selected alert.

Behind it sits a **typed data layer** with a mock API, so the screens can be
built now and connected to the FastAPI backend later without being rewritten.

## Key ideas

### Next.js and the App Router

Next.js is a React framework. In the **App Router**, every folder under
`src/app/` is a URL: `src/app/alerts/page.tsx` renders `/alerts`, and
`src/app/layout.tsx` wraps every page (that is where the sidebar lives).

### Server Components and Client Components

By default a component runs **on the server**: it can `await` data, and only
its HTML reaches the browser. The alert table, the cards and the detail panel
are Server Components, so the browser downloads no code for them.

A file that starts with `"use client"` runs **in the browser** too. Only two
pieces need that: the sidebar links (to highlight the current page) and the
filter bar (it reacts to clicks and typing). Keeping client code small makes
the page fast and keeps data fetching in one place.

### Filters live in the URL

When you click "critical", the filter bar does not store anything in React
state. It rewrites the URL to `/alerts?severity=critical`, the server reads the
query string, filters the data and sends back the new table. Two benefits:

- an analyst can bookmark or paste a link to exactly this view;
- there is one source of truth, so the table and the filters can't disagree.

`parseAlertQuery` in `src/lib/api/filters.ts` turns the query string into a
typed object and drops unknown values, so a hand-edited URL can't break the
page. Never trust input just because it came from your own UI.

### Streaming with Suspense

This version of Next.js turns on **Cache Components**: data is fetched per
request unless you choose to cache it, and the static parts of a page (header,
layout) are prerendered. Anything that depends on the request, like the query
string or live alert data, must sit inside `<Suspense>`. The page shell appears
at once with a skeleton, and the queue streams in when it's ready.
`getApi()` calls `await connection()` to mark alert data as per-request, so it
is never frozen into the build.

### A typed contract and a swappable API

`src/lib/api/types.ts` describes every shape the screens use (`Alert`,
`AlertQuery`, `AlertListResponse`). `src/lib/api/client.ts` defines the
`SentinelApi` interface. The mock (`src/lib/api/mock/`) implements it with
synthetic data that follows the lab in `docs/synthetic-lab.md`: the same
company, users, IPs and scenarios as the Python side. When the backend's
OpenAPI contract lands, an HTTP client will implement the same interface and
`getApi()` will choose between them. No screen changes.

The mock returns copies (`structuredClone`) so a screen can never accidentally
change the "database", which is the kind of bug that only shows up later.

### Times in UTC, ages from the data

Times show in UTC with a "UTC" label: SOC teams span time zones, and the
server and browser must print the same text or React complains about a
hydration mismatch. Ages ("4h ago") are measured from the API's `asOf` time,
the moment the data was read, so the synthetic week doesn't look months old.

## Files

| File | Responsibility |
| --- | --- |
| `frontend/src/app/layout.tsx` | Root layout: sidebar plus page area |
| `frontend/src/app/alerts/page.tsx` | The alert queue page and its loading skeleton |
| `frontend/src/components/alerts/*` | Summary cards, filter bar, table, detail panel |
| `frontend/src/components/ui/*` | Reusable badges, cards, confidence bar |
| `frontend/src/lib/api/*` | Types, API interface, filters, mock data |
| `frontend/src/lib/format.ts` | Time, age and label formatting |
| `.github/workflows/ci.yml` | New `frontend` job: lint, type check, tests, build |

## Commands

From the repository root:

```shell
cd frontend
npm ci
npm run dev        # http://localhost:3000, redirects to /alerts
npm test           # 23 tests
npm run build
```

Try `http://localhost:3000/alerts?severity=critical` and
`http://localhost:3000/alerts?q=WS-004`.

## Tests

- `filters.test.ts`: filtering, sorting, URL parsing and round-tripping.
- `mockApi.test.ts`: summary counts, defensive copies, only documentation or
  private IP ranges.
- `format.test.ts`: ages and UTC formatting.
- `AlertTable.test.tsx`, `AlertFilters.test.tsx`: rendering and that clicks
  and typing write the right URL (the search waits 300 ms after typing stops).

## Common errors

- **"Uncached data was accessed outside of `<Suspense>`"**: a component read
  request data (query string, `connection()`) without a Suspense boundary
  above it. Wrap it, as `AlertsPage` does.
- **Hydration mismatch**: something renders differently on server and browser,
  often dates in the local time zone. Format in a fixed zone.
- **`npm ci` fails**: `package-lock.json` is out of date. Run `npm install`
  and commit the lock file.

## Knowledge check

1. Why is the filter bar a Client Component while the table is not?
2. What two things do you gain by keeping filters in the URL?
3. What would break if `getApi()` did not call `connection()`?
4. Why do the mock API and the future HTTP client share one interface?

## Definition of done

`npm run lint`, `npm run typecheck`, `npm test` and `npm run build` pass in CI;
`/alerts` shows the synthetic alerts, filters and search change the URL and the
table, and selecting an alert opens its detail panel.
