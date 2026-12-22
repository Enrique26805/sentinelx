# SentinelX for your portfolio

## One-paragraph description

SentinelX is an agentic AI Security Operations Center that investigates
suspicious activity by talking to seven independent security services over the
Model Context Protocol. A deterministic engine and a LangGraph agent gather
evidence across login, endpoint, network, threat-intelligence, anomaly
detection and knowledge-retrieval servers. They correlate it into scored
findings, map them to MITRE ATT&CK, and propose response actions that a person
must approve. Every claim in a report is traceable to evidence, and an
evaluation harness scores it against a synthetic lab's answer key. A FastAPI +
PostgreSQL backend and a Next.js dashboard stream investigations live, and the
whole stack runs with one `docker compose up`.

## Resume bullets

- Built **SentinelX**, an MCP-based agentic SOC platform: 7 MCP servers (42
  tools), a custom multi-server MCP client with role-based tool policy, schema
  validation, audit logging and automatic reconnection, plus a FastAPI /
  PostgreSQL / Next.js stack deployed with Docker Compose.
- Designed a **LangGraph investigation agent** with human-in-the-loop approval
  (interrupt and resume), validated tool calls and layered prompt-injection
  defences. A grounding checker rejects any narrative sentence not backed by
  cited evidence.
- Built an **evaluation harness** over a synthetic attack lab (6 attacks, 2
  benign decoys): 100% verdict accuracy and 100% evidence completeness, held on
  five variant labs with attacker infrastructure that threat intelligence has
  never seen.
- Integrated an **Isolation Forest anomaly detector** and a **hybrid-search RAG
  knowledge base (Qdrant)** as MCP tools. Predictions and retrieved knowledge
  are labelled and kept apart from observed evidence.
- Added **OpenTelemetry distributed tracing and metrics**: one trace per
  investigation across the FastAPI backend, the LangGraph agent's nodes, the MCP
  client and each MCP server process (W3C trace context in MCP `_meta`),
  viewable in Grafana/Tempo from Docker Compose. Off by default.
- 271 Python tests, 91 dashboard unit tests and 19 Playwright browser tests
  (with axe-core accessibility checks), including end-to-end
  failure-and-recovery scenarios. CI runs a full-stack Docker Compose smoke test on every pull request.

(Use only the bullets you can explain in depth. Each one is backed by a lesson
in `docs/learning-notes/`.)

## Five-minute demo script

The full shot-by-shot version, with narration, is
[demo/video-script.md](demo/video-script.md), and
[demo/windows-guide.md](demo/windows-guide.md) walks through setting up and
recording it on Windows. Step 3 needs an admin key for the dashboard (Windows
guide, step A4). The three diagrams to show are in [diagrams.md](diagrams.md).

1. `docker compose up -d --build`, then open http://localhost:3000. Show the
   alert queue (the backend loads the detection rules' alerts on first start).
2. Start an investigation of **203.0.113.45**. Watch live progress. The result:
   critical. The brute force led to jsmith's account, then a remote desktop
   session on WS-001, then an exfiltration tool and an 840 MB upload. Show the
   timeline, the ATT&CK map and the evidence table with provenance.
3. Open the approvals page and approve or reject a proposed action. Point out
   that nothing executes and the decision is audited.
4. Investigate **10.10.1.5**: benign, citing approved change CHG-1042. Then
   **203.0.113.99**: the prompt-injection usernames are reported, not obeyed.
5. In a terminal: `uv run --locked sentinelx --evaluate` for the scorecard, and
   `uv run --locked pytest tests/end_to_end -k variant` to show robustness to
   new attacker infrastructure.

## Interview questions you should be ready for

| Question | Where the answer lives |
| --- | --- |
| What is the difference between an MCP host, client and server? | `docs/architecture.md`, milestone 2 lesson |
| Why use MCP instead of calling functions directly? | ML/RAG tools lesson ("Why separate servers") |
| How do you stop the agent from doing something harmful? | `docs/security/threat-model.md` T1 to T4 |
| How do you know the agent is right? | `docs/evaluation.md`, grounding in milestone 3 |
| Why does the model not decide the verdict? | milestone 3 lesson, "Who decides what" |
| What happens when a server goes down? | milestone 4 lesson, reconnect bug |
| How would you debug a slow or failing investigation? | milestone 6 lesson (tracing and metrics) |
| Isolation Forest: why unsupervised, and how did you evaluate it? | `docs/ml-evaluation.md`, ML lesson |
| How does hybrid search work, and how did you evaluate retrieval? | `docs/rag-evaluation.md`, RAG lesson |
| What would you change to run this for real? | threat model "Residual risks", deployment "Putting it on the internet" |
| What is the weakest part? | evaluation.md "What the numbers say, honestly" |

## Honest limitations to state up front

- Synthetic data and mock threat intelligence: the numbers show consistency
  with scenarios we designed, not performance on a real network.
- A small local model (`qwen2.5:3b`) as the planner reached 88% verdict
  accuracy against the playbook's 100%: it stopped investigating early and
  missed the exfiltration. Say this up front; it is a good interview story
  about why the model proposes and the rules decide
  ([evaluation.md](evaluation.md#the-local-model-honestly)).
- Single-machine deployment; hosting would need secrets, TLS, mandatory
  authentication and a budget.
