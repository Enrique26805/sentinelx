# Test report

Numbers from the commit that added this file (19 December 2026). Re-run them
with the commands below. CI runs all of them on every pull request.

## Summary

| Suite | Command | Result |
| --- | --- | --- |
| Python unit, integration and end-to-end | `uv run --locked pytest` | **271 passed** (plus 8 sub-tests) |
| Backend on PostgreSQL 16 | `SENTINELX_TEST_DATABASE_URL=... uv run --locked pytest tests/backend` | passes in CI (`backend-postgres` job) |
| Dashboard (Vitest) | `cd frontend && npm test` | **91 passed**, 6 skipped (the skipped ones need a running API) |
| Dashboard in a real browser (Playwright + axe-core) | `cd frontend && npm run build && npm run test:e2e` | **19 passed** in Chromium (12 analyst journeys, 7 accessibility checks); CI `frontend-e2e` job |
| Lint and format | `uv run --locked ruff check . && uv run --locked ruff format --check .`; `npm run lint && npm run typecheck` | clean |
| Full stack | `docker compose up -d --build --wait && python scripts/smoke_test.py` | all checks pass (CI `compose-smoke` job) |
| Scorecard | `uv run --locked sentinelx --evaluate` | see [evaluation.md](evaluation.md) |

## Python tests by area

| Area | Files | Tests |
| --- | --- | ---: |
| Investigation engine (every scenario, safety, cases, ML and knowledge wiring) | `test_investigation.py` | 22 |
| Agent (planners, validation, injection, grounding, approval) | `test_agentic.py` | 20 |
| RAG knowledge base | `test_rag.py` | 19 |
| Login detection rules and scoring | `test_detections.py` | 18 |
| MCP servers over the generated lab | `test_lab_servers.py`, `test_*_server.py` | 28 |
| End-to-end real situations | `end_to_end/test_e2e_real_situations.py` | 14 |
| Anomaly detection | `test_ml_anomaly.py` | 13 |
| ML and RAG MCP servers | `test_ml_rag_servers.py` | 11 |
| MCP client (policy, schema, audit, live stdio) | `test_mcp_client.py` | 10 |
| Original host and agent | `test_host.py`, `test_agent.py` | 20 |
| Synthetic lab | `test_synthetic_lab.py` | 9 |
| Incident case store and server | `test_incident_response.py` | 8 |
| Backend API (alerts, incidents, investigations, intel, access, schema, tracing) | `backend/` | 38 |
| OpenTelemetry tracing and metrics (off by default, spans, cross-process trace) | `test_telemetry.py` | 8 |

## What the end-to-end suite proves

| Situation | Expected and observed |
| --- | --- |
| Case worked through the HTTP API with the real servers as processes | live stream ends with `end`; malicious / critical; case filed; evidence from 4 servers |
| Approved vulnerability scan through the API | benign, no actions |
| Five variant labs with unknown attacker infrastructure | every scenario correct on every variant |
| An MCP server process exits | the next call reconnects and succeeds |
| A server cannot restart | the investigation completes, names it unavailable, still convicts |
| Three corrupted log lines | skipped and counted; investigation unaffected |
| Four concurrent investigations | four correct, independent results |
| Injected instruction in a pasted request | indicator used, instruction ignored |
| Never-seen IP | benign, "unknown is not safe" stated, no actions |

## Browser tests by area

The Playwright suite starts the built standalone dashboard (the same server the
Docker image runs) in mock mode, so it needs no backend, and clicks through it
like an analyst. It runs in order on one worker. Demo changes live in each test's
own browser cookie, so tests do not affect each other. See
[frontend milestone 7](learning-notes/frontend-07-standalone-image-and-browser-tests.md).

| Area | File | Tests |
| --- | --- | ---: |
| Accessibility (axe-core, WCAG 2 A and AA, fails on serious or critical) on 7 screens | `e2e/accessibility.spec.ts` | 7 |
| Live investigation streams, then shows the report; invalid IP refused; agent report with grounded narrative | `e2e/investigations.spec.ts` | 3 |
| Alert queue: filter through the URL, search and open details | `e2e/alerts.spec.ts` | 2 |
| Approvals: approve with a note; rejecting needs a reason | `e2e/approvals.spec.ts` | 2 |
| Incidents: timeline accepts a note; status change recorded | `e2e/incidents.spec.ts` | 2 |
| Overview numbers and every sidebar screen opens | `e2e/navigation.spec.ts` | 2 |
| CVE lookup and knowledge search | `e2e/threats.spec.ts` | 1 |

## Known gaps

- The LLM planner's automated tests use scripted fake models, so CI doesn't
  need a model. A real local model (`qwen2.5:3b` through Ollama) was scored
  once by hand on Windows: 88% verdict accuracy, missing the exfiltration
  scenario because it stopped investigating early. See
  [evaluation.md](evaluation.md#the-local-model-honestly). No larger model
  has been scored yet.
- Technique recall is 80% (two documented misses; see evaluation.md).
- The browser tests run against the dashboard's built-in demo data, not the
  live API. The live path is covered by the Compose smoke test (it checks the
  rendered page for live alerts) and the backend's own tests, but no browser
  test clicks through the dashboard against a running backend.
- No load testing beyond four concurrent investigations.
