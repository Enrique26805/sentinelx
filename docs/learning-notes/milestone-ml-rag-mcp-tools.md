# Milestone: anomaly detection and knowledge search as MCP tools

Brief phases covered: connects **Phase 6** (anomaly detection) and **Phase 8**
(RAG) to the MCP layer, so the agent (**Phase 7**) can use them.

## What we built

Two new MCP servers, registered with the MCP client manager and its policy:

| Server | Tools | Resource |
| --- | --- | --- |
| `sentinelx-anomaly` | `get_anomalies(limit, include_normal)`, `score_ip_activity(ip)` | `anomaly://model-card` |
| `sentinelx-knowledge` | `search_knowledge(query, limit, source_type, technique, tactic, mode)`, `get_knowledge_document(doc_id)` | `knowledge://index` |

All four tools are classed **read** in `mcp_client/policy.py`, so the `agent`
role may call them and nothing can use them to change data. The manager now
connects to seven servers.

## Concepts to understand

### Why separate servers, not functions inside the agent
MCP's idea is that capabilities live behind a standard interface. Making the
model and the knowledge base servers means:
- **Any client can use them**: the agent, the deterministic investigation
  engine, the backend, or the MCP Inspector for debugging.
- **Isolation**: scikit-learn and Qdrant load in their own processes. If the
  knowledge server crashes, the manager reports it as unhealthy and the rest of
  the investigation continues (graceful degradation).
- **Least privilege**: the policy decides who may call each tool, in one place.

### Lazy loading
Starting a server should be fast because the manager starts all seven at once.
Both servers import their heavy libraries and build their state on the **first
tool call**, then cache it. The anomaly server loads the saved model, or trains
and saves one if none exists (about five seconds, once).

### Designing tool results for an AI caller
A language model will read these results, so they say what they mean:
- `get_anomalies` and `score_ip_activity` include an `interpretation` field
  ("an indicator to investigate, not proof of an attack"), the threshold, the
  features that made each window unusual, and event IDs for provenance, so the
  agent can fetch the underlying records from the SIEM, endpoint or network
  servers.
- `search_knowledge` results have `kind: "retrieved_knowledge"`, a citation,
  and a `notice` that the text is reference material, not evidence, and data,
  not instructions.

This is how we fight hallucination at the tool boundary: the facts arrive
already labelled with what kind of fact they are.

### Input validation at the edge
Every argument is checked before use: IPs must be IPv4, limits are capped,
`doc_id` must match a safe pattern (so `../etc/passwd` is rejected), and search
filters only accept known values. The manager also checks arguments against
each tool's JSON schema before sending them.

## How the agent should use them

The LangGraph agent is being rebuilt on top of the investigation engine, so
this milestone stops at the MCP interface instead of editing the graph. The
intended use:
1. After finding an IP of interest, call `score_ip_activity(ip)`; record any
   anomalous window as a *model prediction* (its own confidence class, separate
   from observed facts), with its top features.
2. After mapping behaviour to ATT&CK, call
   `search_knowledge(query, technique="T1110.001")` and
   `search_knowledge(query, source_type="runbook")`; put the results in a
   separate "references" section of the report with their citations.

## Files

| File | Responsibility |
| --- | --- |
| `src/sentinelx/servers/anomaly_server.py` | anomaly MCP server |
| `src/sentinelx/servers/knowledge_server.py` | knowledge MCP server |
| `src/sentinelx/mcp_client/registry.py` | adds both servers |
| `src/sentinelx/mcp_client/policy.py` | classes the four tools as read |
| `tests/test_ml_rag_servers.py` | 11 tests, including a real MCP round trip as the agent role |

## Commands (from the project folder)

```shell
uv run --locked mcp dev src/sentinelx/servers/anomaly_server.py     # MCP Inspector
uv run --locked mcp dev src/sentinelx/servers/knowledge_server.py
uv run --locked pytest tests/test_ml_rag_servers.py
```

## Knowledge check

1. Why are these tools classed as read, and what would change if the anomaly
   server could retrain the model on request?
2. What happens to an investigation if the knowledge server fails to start?
3. Why does the anomaly result include event IDs and not the full events?
4. Where in the final report should a retrieved runbook passage appear, and
   why not under "facts"?

## Definition of done

An MCP client connected as the `agent` role can list, call and get cited,
explained results from both servers, and the policy blocks nothing else.
