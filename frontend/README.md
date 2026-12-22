# SentinelX analyst dashboard

The web interface for SentinelX: an overview, the alert queue, incidents,
live investigations by the engine or the AI agent, approvals for proposed
response actions, anomaly and threat-intelligence panels, and the audit log.

Built with [Next.js](https://nextjs.org/) (App Router, React Server
Components), TypeScript and Tailwind CSS. All data is synthetic.

## Run it

You need [Node.js](https://nodejs.org/) 22 or newer. From the repository root:

```shell
cd frontend
npm ci          # install the exact versions in package-lock.json
npm run dev     # start the dev server on http://localhost:3000
```

By default the dashboard reads from a built-in mock API with synthetic data
for the Arclight Logistics lab. To use the real FastAPI backend, start it (see
the root README) and tell the dashboard where it is:

```bash
# macOS or Linux
SENTINELX_API_URL=http://127.0.0.1:8000 npm run dev
```

```powershell
# PowerShell
$env:SENTINELX_API_URL = "http://127.0.0.1:8000"; npm run dev
```

If the backend requires API keys (`SENTINELX_AUTH_REQUIRED=true`), create one
for the dashboard and pass it too:

```bash
# from the repository root
uv run --locked python -m sentinelx.backend create-key --name dashboard --role analyst
# use --role admin instead to decide approvals and read the audit log
# then, in frontend/
SENTINELX_API_URL=http://127.0.0.1:8000 SENTINELX_API_KEY=sx_... npm run dev
```

The sidebar shows which source is in use ("Demo data" or "Live backend") and
who the dashboard acts as.
Both variables are read only on the dashboard's server; the browser never
talks to the backend directly and never sees the key.

In demo mode the server keeps no state. Your changes (notes, decisions,
started investigations) are stored in a cookie in your own browser for a day,
so every visitor has a separate demo. Clear the cookie `sentinelx_demo` to
start over. The cookie is small: after many changes the oldest are forgotten.

## Deploy the demo to Vercel

Import the repository at [vercel.com/new](https://vercel.com/new), set **Root
Directory** to `frontend`, and add no environment variables. The dashboard then
runs on its built-in synthetic data.

## The API contract

The backend publishes its API as OpenAPI in `docs/api/openapi.json`. After it
changes, regenerate the TypeScript types and let the compiler show what to
update:

```shell
npm run api:types   # writes src/lib/api/generated/schema.ts
npm run typecheck
```

To run the HTTP client's integration tests against a running backend with
imported alerts:

```bash
SENTINELX_IT_API_URL=http://127.0.0.1:8000 npm test
```

## Checks (the same ones CI runs)

```shell
npm run lint       # ESLint
npm run typecheck  # TypeScript, without building
npm test           # Vitest unit and component tests
npm run build      # production build (a standalone server in .next/standalone)
```

Browser tests (Playwright) and accessibility checks (axe-core) run in CI too.
Locally, after `npm run build`:

```shell
npx playwright install chromium   # once
npm run test:e2e
```

`npm start` runs the production build the same way the Docker image does.

## Layout

| Path | What it holds |
| --- | --- |
| `src/app/` | Routes. Each folder is a URL, e.g. `src/app/alerts/page.tsx` is `/alerts`. |
| `src/components/` | UI pieces: `layout/` (sidebar, header), `ui/` (badges, cards), one folder per screen. |
| `src/lib/api/` | The data layer: `generated/` (types from OpenAPI), `types.ts`, `client.ts` (the interface), `http.ts` (real backend), `mock/` (synthetic data). |
| `src/app/actions.ts` | Server Actions: status changes and notes. |
| `src/lib/format.ts` | Date, age and label formatting. |

Lessons for each milestone are in `docs/learning-notes/` at the repository root.
