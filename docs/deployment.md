# Running SentinelX with Docker Compose

One command starts the whole system on your own computer:

```shell
docker compose up -d --build
```

Then open **http://localhost:3000**. The first start takes a few minutes while
the images build. After that, `docker compose up -d` starts in seconds.

## What runs

```
 browser ──► frontend (Next.js, :3000)
                │  SENTINELX_API_URL=http://backend:8000 (server side only)
                ▼
             backend (FastAPI, :8000) ──► postgres (:5432)  alerts, incidents, investigations
                │
                ├── starts 7 MCP servers as child processes, talks over stdio:
                │     siem, threat-intel, network, endpoint, incident-response,
                │     anomaly (Isolation Forest), knowledge (RAG)
                │                                   │
                │                                   └──► qdrant (:6333)  knowledge vectors
                └── /data volume: synthetic lab, incident cases, audit log, ML model
             ollama (:11434, optional profile "llm")  local model for the agent's LLM planner
```

| Service | Image | Data kept in |
| --- | --- | --- |
| `postgres` | `postgres:16-alpine` | volume `postgres-data` |
| `qdrant` | `qdrant/qdrant:v1.12.4` | volume `qdrant-data` |
| `backend` | built from `docker/backend.Dockerfile` | volume `sentinelx-data` (mounted at `/data`) |
| `frontend` | built from `frontend/Dockerfile` | nothing (stateless) |
| `ollama` | `ollama/ollama` (profile `llm`) | volume `ollama-models` |

On its first start the backend generates the synthetic lab into `/data`,
applies database migrations, loads the detection rules' alerts (repeat starts
skip alerts already stored), and starts the API. Its health check
(`/api/v1/health`) must pass before the dashboard starts.

## Security choices

- **Every port is bound to 127.0.0.1**, so other computers cannot reach the
  services. Do not change that while the passwords are the lab defaults.
- **The API refuses other websites.** It only answers to the names `localhost`,
  `127.0.0.1`, `[::1]` and `backend` (anything else is a `400`), and refuses
  changes sent by a web page other than the dashboard or its own `/docs` page
  (a `403`). Programs such as `curl` are not web pages and work as before. To
  use another name, list every name in `SENTINELX_ALLOWED_HOSTS`, for example
  `localhost,127.0.0.1,[::1],backend,soc.lan`. Dashboard addresses are listed in
  `SENTINELX_CORS_ORIGINS`.
- **Containers run as unprivileged users** (`sentinelx` and `node`), and only
  the `/data` volume is writable by the backend.
- **The browser never talks to the API.** The dashboard's server calls the
  backend over the Compose network, so the API URL is not shipped to browsers.
- **MCP servers get a minimal environment**: `PATH`, `HOME`, the data folder,
  and only non-secret SentinelX settings (`SENTINELX_QDRANT_URL`,
  `SENTINELX_EMBEDDINGS`). The database URL never reaches them.
- **Synthetic data only.** Nothing in the stack connects to a real network,
  feed or computer.

## Check that it works

```shell
python scripts/smoke_test.py
```

The script imports alerts and runs an investigation through the API (expected:
malicious / critical with a case filed and cited references). It then checks
that Qdrant holds the knowledge base and that the dashboard shows live alerts.
CI runs the same script on every pull request (`compose-smoke` job).

## Optional: a local language model

```shell
docker compose --profile llm up -d
docker compose exec ollama ollama pull qwen2.5:3b
```

The backend reaches it at `http://ollama:11434` (`OLLAMA_HOST`). The model only
proposes tool calls; verdicts always come from the evidence rules.

## Let the dashboard make admin decisions

The dashboard sends no API key by default, so it acts as the anonymous
analyst: it can start investigations, but approving or rejecting actions
and reading the audit log answer "This action needs an admin API key". Create
an admin key in the backend and hand it to the dashboard through a `.env` file
next to `docker-compose.yml` (Git ignores it):

```shell
docker compose exec backend python -m sentinelx.backend create-key --name demo --role admin
```

Paste the printed key into `.env`. macOS or Linux:

```bash
echo "SENTINELX_API_KEY=sx_..." > .env
```

PowerShell (`Set-Content`, because `>` in Windows PowerShell 5 writes UTF-16,
which Compose may fail to read):

```powershell
Set-Content -Path .env -Value "SENTINELX_API_KEY=sx_..."
```

Then restart the dashboard with `docker compose up -d frontend`.

Compose passes the key to the dashboard's server only; the browser never sees
it. `docker compose down -v` deletes the database and with it the key.

## Require an API key

By default a request without a key acts as an analyst. To make the API refuse
such requests, first save an admin key as described above (otherwise the
dashboard is refused too), then add a second line to the same `.env` file.
macOS or Linux:

```bash
echo "SENTINELX_AUTH_REQUIRED=true" >> .env
```

PowerShell (`Add-Content`, because `Set-Content` would replace your saved key):

```powershell
Add-Content -Path .env -Value "SENTINELX_AUTH_REQUIRED=true"
```

Restart with `docker compose up -d` and check that
`http://localhost:8000/api/v1/health` shows `"auth_required":true`. Only that
health check still answers without a key. `scripts/smoke_test.py` sends no key,
so it fails while this is on. To turn it off, delete the line and run
`docker compose up -d` again.

## Optional: tracing and metrics

```shell
SENTINELX_OTEL_ENABLED=true docker compose --profile observability up -d
open http://localhost:3001     # Grafana > Explore > Tempo
```

The `observability` profile adds `grafana/otel-lgtm` (an OpenTelemetry
Collector with Tempo, Prometheus, Loki and Grafana in one container). With
`SENTINELX_OTEL_ENABLED=true` the backend and its MCP servers send OpenTelemetry
spans and metrics to it over OTLP/HTTP, and each investigation appears as one
trace across the API, the agent and every MCP server it used. Without the
variable nothing is sent. Grafana's login is disabled and its data is kept in
memory, so treat it as a lab viewer. How it works:
[learning note](learning-notes/milestone-6-observability-opentelemetry.md).

## Everyday commands

| Task | Command |
| --- | --- |
| Follow the API's log | `docker compose logs -f backend` |
| Open a shell in the backend | `docker compose exec backend bash` |
| Run a CLI investigation inside it | `docker compose exec backend sentinelx --investigate "user kchen"` |
| Regenerate the lab | `docker compose exec backend python -m sentinelx.synthetic.generate` |
| Stop (keep data) | `docker compose down` |
| Stop and delete all data | `docker compose down -v` |
| Rebuild after code changes | `docker compose up -d --build` |

## Troubleshooting

- **`frontend` never starts**: it waits for the backend's health check. Run
  `docker compose logs backend`. A migration error usually means an old
  database volume; `docker compose down -v` resets it (and deletes its data).
- **Port already in use**: something else uses 3000, 8000, 5432 or 6333 (or 3001 and 4318 with the
  `observability` profile). Stop
  it, or change the left-hand port in `docker-compose.yml`, e.g. `"127.0.0.1:3001:3000"`.
  For 5432 on Windows, see the
  [Windows guide](demo/windows-guide.md#if-the-stack-does-not-start).
- **Investigations report `unavailable_servers`**: an MCP server failed to
  start inside the backend. The backend log shows its error; the investigation
  still completes with what the other servers returned.
- **A failed investigation shows only a reference**, such as
  `Reference: 3f9a1c07`: the full error is in the backend's log. Find it with
  `docker compose logs backend`, then search for the reference.
- **The API answers `Invalid host header`**: you opened it under a name it does
  not know. See `SENTINELX_ALLOWED_HOSTS` under "Security choices".
- **Behind a corporate proxy, `docker compose build` cannot download
  packages**: give Docker your proxy settings (Docker Desktop > Settings >
  Resources > Proxies) and make sure your company's certificate is trusted.

## Putting it on the internet

This Compose file is for a single trusted computer. Hosting SentinelX for other
people would need, at minimum, real secrets instead of the lab passwords, HTTPS,
user accounts and authorisation on the API, and a decision on where the data
lives. A hosted server also costs money. Those are deliberate next steps, not
something to switch on by changing a port.
