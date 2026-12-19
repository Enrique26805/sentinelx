# Frontend milestone 6: knowledge search, the agent's narrative and the MCP registry

## What we built

The backend added endpoints for anomalies, threat intel, knowledge search and
MCP server health, and a rebuilt AI agent. This milestone brings them into the
dashboard:

- **Anomalies and threat intel come from the live backend.** The hand-written
  types from milestone 4 were replaced by types generated from the contract,
  and the anomaly panel now describes the model (Isolation Forest, one window
  = one source IP for one hour, trained on 1,472 windows, 15 features).
- **Security knowledge search (RAG)** on the Anomalies, intel & knowledge
  page: ask a question ("How do I respond to password spraying?") and get
  cited passages from ATT&CK, playbooks and advisories.
- **Investigation reports show the agent's work**: the narrative with its
  evidence references, how many sentences are backed by evidence, the
  proposed actions and their state, and the planning trace (which tool the
  agent chose at each step, and why). Reports also show **reference
  knowledge** for the techniques found, clearly separated from evidence.
- **Agent planner choice** on the new investigation form: rule-based (needs
  nothing installed) or a local language model (needs Ollama).
- **MCP servers** page: all seven servers with health, tool count, calls and
  failures, and every tool with its permission class.

## Key ideas

### Hand-written types are a temporary bridge

In milestone 4 the dashboard needed anomaly and intel data before the backend
had endpoints, so the types were written by hand from the MCP tools' output.
When the backend published `AnomalyList` and `ThreatIntelResult` in the
contract, those hand-written types were deleted in favour of the generated
ones. The backend chose to normalise intel answers itself (one shape, original
answer kept in `details`), so the dashboard's own `normalizeIntel` is now used
only by the mock, to give recorded tool answers the same shape.

### Retrieval-augmented generation (RAG), and why it is not evidence

RAG means: find relevant passages in a document collection (here with
embeddings in Qdrant), then use them to help answer. Two rules show up on the
screen:

- **Citations**: every passage shows its document, section and file, so an
  analyst can check the source.
- **Knowledge is not evidence**: a playbook saying "brute force often leads
  to account takeover" doesn't prove it happened at Arclight. Passages are
  styled differently (violet, "Reference knowledge"), carry the backend's
  notice, and sit apart from the evidence and facts.

The mock search scores passages by shared words, a much simpler method than
the backend's embeddings and hybrid search. The difference is worth being able
to explain: keyword matching misses synonyms ("credential stuffing" vs
"password spraying"); embeddings capture meaning.

### Grounding an AI narrative

The agent writes a narrative, and the backend checks it sentence by sentence
against the collected evidence. The panel shows the result ("6 of 6 sentences
backed by evidence") and whether the text came from the language model or the
deterministic fallback, used when the model's text fails the check. Evidence
references such as `[E001]` appear as tags, so each claim visibly points at
its evidence. This is how SentinelX limits hallucination: the AI may explain,
but every statement has to trace back to data.

### Explainability: the planning trace

For each step the agent records the tool it picked and its reason
("Company-wide sweep of the detectors before following leads"). Showing this
lets an analyst audit the agent's choices, not just its conclusion.

### The MCP server registry

The project brief suggests a registry of MCP servers with health,
capabilities and permissions. `/system` shows it: if a server is unhealthy,
investigations continue without it and report the missing source (graceful
degradation). Each tool's permission class (`read`, `case`, `response`)
connects back to least privilege: the agent may only read, the workflow may
write case files, and response actions always need a person.

## Files

| File | Responsibility |
| --- | --- |
| `frontend/src/lib/api/threats.ts` | Generated anomaly/intel types, `normalizeIntel` (mock), `intelExtras` |
| `frontend/src/lib/api/mock/knowledge.ts` | Recorded passages, keyword search, MCP snapshot |
| `frontend/src/components/knowledge/` | Knowledge results and search form |
| `frontend/src/components/investigations/AgentPanel.tsx` | Narrative, grounding, decisions, trace |
| `frontend/src/app/system/page.tsx` | MCP servers and tools |
| `frontend/src/app/threats/page.tsx` | Model card, knowledge search |

## Commands

```shell
cd frontend
npm run dev     # try /threats?q=encoded%20powershell, /investigations/5, /system
npm test        # 91 tests
```

## Tests

- `knowledge.test.ts`: mock search ranks and cites passages, finds nothing for
  unknown words; the HTTP client sends the question as a query parameter and
  treats missing endpoints as "not offered".
- `agent.test.tsx`: the agent panel shows grounding and the planner; the
  report keeps reference knowledge apart from evidence.
- Against a local backend with an admin key: the MCP servers page showed all
  seven servers healthy, knowledge search, intel and anomalies came from the
  API, and a real agent investigation showed its narrative (6 of 6 sentences
  grounded), planning trace and 8 knowledge passages.

## Knowledge check

1. Why are retrieved passages shown apart from evidence?
2. What does "6 of 6 sentences backed by evidence" check, and what happens
   when the check fails?
3. Why replace the hand-written anomaly types once the contract has them?
4. What would keyword search miss that embedding search finds?

## Definition of done

Anomalies, intel and knowledge come from the live backend (and from recorded
data in mock mode); agent reports show their narrative, grounding and trace;
the MCP servers page shows health and permissions; all CI checks pass.
