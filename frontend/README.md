# SentinelX analyst dashboard

The web interface for SentinelX: the alert queue, incidents, the AI agent's
investigations, and anomaly and threat-intelligence panels.

Built with [Next.js](https://nextjs.org/) (App Router, React Server
Components), TypeScript and Tailwind CSS. All data is synthetic.

## Run it

You need [Node.js](https://nodejs.org/) 22 or newer. From the repository root:

```shell
cd frontend
npm ci          # install the exact versions in package-lock.json
npm run dev     # start the dev server on http://localhost:3000
```

Until the FastAPI backend is connected, the dashboard reads from a built-in
mock API with synthetic data for the Arclight Logistics lab.

## Checks (the same ones CI runs)

```shell
npm run lint       # ESLint
npm run typecheck  # TypeScript, without building
npm test           # Vitest unit and component tests
npm run build      # production build
```

## Layout

| Path | What it holds |
| --- | --- |
| `src/app/` | Routes. Each folder is a URL, e.g. `src/app/alerts/page.tsx` is `/alerts`. |
| `src/components/` | UI pieces: `layout/` (sidebar, header), `ui/` (badges, cards), one folder per screen. |
| `src/lib/api/` | The data layer: `types.ts` (the contract), `client.ts` (the interface), `mock/` (synthetic data). |
| `src/lib/format.ts` | Date, age and label formatting. |

Lessons for each milestone are in `docs/learning-notes/` at the repository root.
