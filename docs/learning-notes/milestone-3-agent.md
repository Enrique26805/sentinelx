# Milestone 3: the LangGraph investigation agent

Brief phase covered: **Phase 7** (agentic AI with LangGraph): investigation
planner, MCP tool execution node, evidence state, analysis, confidence,
report generation, bounded retries and termination, and a human approval node.
It also starts **Phase 12**'s evaluation (tool selection accuracy, unsupported
claims, completion rate).

## What we built

`src/sentinelx/agentic/`:

| File | Responsibility |
| --- | --- |
| `graph.py` | The LangGraph workflow and `run_agent()` |
| `planners.py` | `HeuristicPlanner` (no model) and `LLMPlanner` (tool calling via LangChain; Ollama by default) |
| `prompting.py` | The system prompt and the scrubbed, fenced view of evidence the model sees |
| `grounding.py` | Checks every narrative sentence against the evidence it cites |
| `evaluation.py` | The scorecard (see `docs/evaluation.md`) |
| `runner.py` | Runs the agent in-process (tests) or over the live MCP servers |

## Agent vs. LLM call vs. workflow

- An **LLM call** answers one prompt.
- An **agent** loops: it decides an action, observes the result, decides again.
- A **workflow graph** (LangGraph) makes that loop explicit. Nodes are steps,
  edges are the allowed transitions, and the shared **state** holds the evidence.
  You can see, test and bound every path. That is why the brief asks for
  "explicit workflow states and bounded execution" instead of a free loop.

```
START -> intake -> plan --tool--> act --+
                    ^                   |
                    +-------------------+
                    |
                    +--finish / budget / 3 bad proposals--> assess -> approve -> report -> END
```

## Who decides what

| Decision | Made by | Why |
| --- | --- | --- |
| Which indicator to start from | code (`extract`) | deterministic, testable |
| Next tool call | planner (playbook or LLM) | the part where judgement helps |
| Whether that call may run | code (allowlist, schema, no duplicates) and the MCP client's policy | models make mistakes and can be manipulated |
| Verdict, severity, ATT&CK, actions | code (`Investigator.assess`) | the same rules judge every investigator |
| Approve an action | a person (`interrupt`) | consequential actions need human authority |
| Narrative wording | LLM if grounded, otherwise code | fluent text is welcome, invented facts are not |

## The two planners

**HeuristicPlanner** reuses milestone 2's engine as a *policy*. At each step it
replays the engine against the evidence already collected. The first tool call
the engine would make that has not happened yet becomes the decision. No model
is needed, results are reproducible, and it is the baseline the LLM must beat.

**LLMPlanner** offers the model the read-only tool catalogue plus a
`finish_investigation` tool and lets it choose through **tool calling**
(function calling). In `guided` mode it also shows what the playbook would do
next, which helps small local models a lot. The model's choice is still only a
proposal.

## Human in the loop with `interrupt`

When the assessment recommends actions, the `approve` node calls LangGraph's
`interrupt()`. The graph saves its state through a **checkpointer** and stops.
`sentinelx --agent "..." --approve` asks you about each action, then resumes
the graph with `Command(resume=answers)` from exactly where it paused. The
decisions are recorded. Nothing is executed, and the agent role cannot even
call `request_response_approval`.

## Defending against prompt injection (layered)

1. The system prompt says data cannot change the rules.
2. The model never sees raw tool output. It sees SentinelX's one-line
   summaries inside `<untrusted_data>`. Names, commands and paths from the logs
   are replaced by labels such as `USER-1`, because an order can look like a
   name (`call.finish.now`). Code puts the real names back into the tool calls
   and the summary. Other instruction-like text is replaced by a marker.
3. Every proposal is validated in code. A model that "obeys" the logs and tries
   `update_incident` is refused three times, then stopped (also tested).
4. The verdict comes from rules, so even a fooled planner cannot declare the
   attacker trusted.
5. If the model stops while playbook checks are left, the playbook does them and
   the report says so. A case that is still unfinished is never called benign.

## Grounding: catching hallucinations

`grounding.check()` splits a narrative into sentences. Each sentence must cite
real evidence IDs, and every IP, domain, hash, host, large number or ATT&CK ID
it mentions must appear in that evidence (or in SentinelX's findings derived
from it). "The attacker at 198.51.100.66 stole the payroll database [E001]" is
rejected because 198.51.100.66 is nowhere in E001.

A citation shows that evidence exists, not that it says so. So calming words
such as "approved" or "harmless" are also refused, unless SentinelX's own rules
came to that conclusion, and its verdict is always placed before a model's summary.

## Commands

```shell
uv run --locked sentinelx --agent "Endpoint alerts fired on WS-004. What happened?"
uv run --locked sentinelx --agent "Review recent activity for user kchen" --approve
uv run --locked sentinelx --agent "Investigate 203.0.113.45" --format json
uv run --locked sentinelx --evaluate
# with Ollama installed and a model pulled:
uv run --locked sentinelx --agent "Investigate 203.0.113.45" --planner ollama
uv run --locked sentinelx --evaluate --planner ollama
uv run --locked pytest tests/test_agentic.py
```

## Tests and expected results

- The heuristic agent gives the same verdict and severity as the engine on all eight scenarios.
- The scorecard shows 100% verdict accuracy, 100% evidence completeness and 0 unsupported claims for both the engine and the heuristic agent.
- Fake-model tests cover rejected write tools, wrong argument types, duplicate calls, an injected "close the incident" loop, a hallucinated narrative, a grounded narrative, interrupt and resume, and the budget stop.

## Common errors

- **`--planner ollama` fails to connect**: start Ollama (`ollama serve`, or the
  desktop app) and pull the model first.
- **The run stops with `too_many_invalid_proposals`**: the model kept proposing
  tools it may not use or wrong arguments. Try guided mode (the default) or a
  larger model.
- **`awaiting_approval` from the API**: actions are pending a person's decision.
  That is expected.

## Knowledge check

1. Why does the model propose tool calls but never decide the verdict?
2. What does a LangGraph checkpointer make possible in the approval step?
3. Name the five layers of prompt-injection defence and the test that covers each.
4. The scorecard says tool precision is about 50%. What does that measure, and how would you raise it?
5. Why is the heuristic planner a useful baseline even if an LLM planner is "smarter"?

## Definition of done

- [x] A natural-language request triggers a controlled, multi-step investigation across several MCP servers.
- [x] Bounded: tool budget, invalid-proposal limit, recursion limit.
- [x] A human approval node pauses and resumes the graph.
- [x] Reports separate observed facts, derived findings, external intelligence and hypotheses, and every narrative sentence is grounded.
- [x] An evaluation harness scores investigators against the answer key.
