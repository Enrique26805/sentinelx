# Milestone 4: real situations end to end, and the whole stack in Docker Compose

Brief phases covered: **Phase 11** (integration, end-to-end and failure and
recovery tests, Dockerfiles, Docker Compose, CI) and the wiring of **Phases 6
and 8** (anomaly detection and RAG) into investigations.

## What we built

1. **An end-to-end "real situations" suite** in `tests/end_to_end/`:

   | Situation | What must hold |
   | --- | --- |
   | An analyst works a case through the HTTP API, with the real MCP servers as separate processes | live progress stream ends with `end`; verdict malicious / critical; a case is filed; evidence comes from four servers |
   | The approved scan, through the API | benign, no actions |
   | Attackers change infrastructure (5 variant labs) | every scenario still gets the right verdict with threat intel knowing nothing |
   | An MCP server process dies | the client reconnects on the next call |
   | A server dies and cannot restart | the investigation completes, names the server as unavailable, and still convicts |
   | Corrupted log lines | skipped and counted, never fatal |
   | Four analysts at once | four correct, independent results |
   | An analyst pastes text with an injected instruction | the indicator is used, the instruction is ignored |
   | An IP nobody has seen | benign with "unknown is not safe" in the limitations, no actions |

2. **Variant labs** (`sentinelx.synthetic.variants`): same behaviour, new
   attacker IPs, hashes and domains, different attack intensity.
3. **ML and RAG in every investigation**: anomaly scores become low-weight
   "Model prediction" findings, and cited knowledge goes into a References
   section that is never treated as evidence.
4. **Docker**: `docker/backend.Dockerfile`, `frontend/Dockerfile`, and a
   `docker-compose.yml` with postgres, qdrant, backend, frontend and optional
   ollama. There is also a smoke test (`scripts/smoke_test.py`) and a CI job
   that runs the full stack on every pull request.

## Concepts to understand

### Testing pyramid
Unit tests (one function) are fast and many; integration tests (a server over
stdio, the API with a database) are fewer; end-to-end tests (browser or HTTP
to database through every service) are fewest and slowest, but they are the
only ones that prove the parts fit together. SentinelX now has all three, plus
a smoke test for a deployed stack.

### Robustness testing with variants
A test suite that uses the same data the rules were tuned on can only show the
rules are consistent with that data. Changing what a lazy detector might have
memorised (addresses, hashes, domains) while keeping the behaviour shows
whether it detects *behaviour*. The first variant run caught a real dependency:
the password spray only reached *malicious* because threat intel called its IP
suspicious. The rule was fixed to score the behaviour itself.

### Structured concurrency and the reconnect bug
The first version of the client opened every server connection in one task
and closed them individually. The stdio transport uses anyio *cancel scopes*,
which must be closed in the reverse order they were opened, by the task that
opened them. Closing one server out of order crashed, which the server-crash
test exposed. The fix gives every server its own background task that owns
its connection, so any one server can be stopped or restarted alone. Failed
restarts back off for 30 seconds instead of retrying on every call.

### Containers
- An **image** is a frozen file system plus a start command. A **container**
  is a running copy of an image.
- **Layers and caching**: the Dockerfiles copy the lock files and install
  dependencies before copying code, so changing code does not reinstall
  everything.
- **Volumes** keep data when containers are replaced.
- **Health checks** let Compose start the dashboard only when the API is ready.
- The **Compose network** gives each service a hostname (`backend`,
  `postgres`, `qdrant`), which is why the dashboard uses `http://backend:8000`.

### Configuration through the environment
The same image runs anywhere because settings come from environment variables
(`SENTINELX_DATABASE_URL`, `SENTINELX_QDRANT_URL`, `SENTINELX_API_URL`). The
MCP client passes only an allowlist of non-secret settings to the servers it
starts. That is least privilege again, and it is why Qdrant first stayed empty
in Compose: the knowledge server never received the Qdrant URL until it was
added to the allowlist.

## Commands

```shell
uv run --locked pytest tests/end_to_end           # about a minute: starts real servers
uv run --locked python -m sentinelx.synthetic.variants --seed 7 --out /tmp/variant-7
docker compose up -d --build
python scripts/smoke_test.py
docker compose down
```

## Expected results

- `pytest`: the whole suite passes (the end-to-end part starts the MCP servers
  several times, so it is the slowest).
- `smoke_test.py`: every line starts with `ok`, ending with "All smoke checks passed."

## Common errors

- **Smoke test fails at "API is healthy"**: see `docker compose logs backend`.
- **`Qdrant has no collections`**: the backend has not run an investigation
  that needed references yet, or `SENTINELX_QDRANT_URL` is unset.
- **End-to-end tests are slow on Windows**: starting seven Python processes
  per test takes time. Run `pytest -k "not live and not api"` while iterating.

## Knowledge check

1. What did the variant labs reveal, and why would the fixed lab never have shown it?
2. Why must each stdio connection live in its own task?
3. Why does the dashboard call `http://backend:8000` and not `http://localhost:8000`?
4. Name three things that would have to change before hosting SentinelX for other people.
5. Why are anomaly predictions worth so few points?

## Definition of done

- [x] Another developer can run `docker compose up -d --build`, open the dashboard and run the smoke test.
- [x] End-to-end tests cover the API, live servers, failures and recovery, concurrency, injection and unseen infrastructure.
- [x] Anomaly predictions and cited references appear in every investigation, clearly separated from evidence.
- [x] CI builds and smoke-tests the whole stack.
