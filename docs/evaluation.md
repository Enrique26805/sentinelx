# Evaluation: how well does SentinelX investigate?

`uv run --locked sentinelx --evaluate` runs every scenario of the synthetic
lab and scores each investigator against the answer key
(`data/siem/ground_truth.json`). The code is in
`src/sentinelx/agentic/evaluation.py`. Results are written to
`data/evaluation/scorecard.json` and `.md`.

## Metrics

| Metric | Question it answers |
| --- | --- |
| Verdict accuracy | Did it call attacks malicious and look-alikes benign? A *suspicious* label also accepts *malicious*. |
| Technique recall | What share of the scenario's ATT&CK techniques did it map? A sub-technique counts for its parent. |
| Evidence completeness | What share of the scenario's log records ended up in the evidence? |
| Tool precision | What share of tool calls returned something a finding or a pivot used? Low means wasted calls. |
| Unsupported claims | How many narrative sentences failed the grounding check? |
| Tool calls, seconds | What did it cost? |

## Latest results (synthetic lab, seed 42)

| Investigator | Verdict accuracy | Technique recall | Evidence completeness | Tool precision | Unsupported claims | Tool calls | Mean seconds |
|---|---:|---:|---:|---:|---:|---:|---:|
| engine | 100% | 80% | 100% | 53% | 0 | 162 | 0.4 |
| agent (heuristic planner) | 100% | 80% | 100% | 52% | 0 | 154 | 0.21 |

### engine

| Scenario | Label | Verdict | Severity | Techniques | Evidence | Calls |
|---|---|---|---|---:|---:|---:|
| brute_force | malicious | malicious | critical | 100% | 100% | 32 |
| post_compromise_exfiltration | malicious | malicious | critical | 80% | 100% | 36 |
| password_spray | malicious | malicious | high | 100% | 100% | 8 |
| phishing_malware | malicious | malicious | critical | 100% | 100% | 28 |
| credential_misuse | malicious | malicious | critical | 100% | 100% | 29 |
| injection_probe | suspicious | suspicious | medium | 0% | 100% | 8 |
| authorised_vuln_scan | benign | benign | low | - | - | 10 |
| benign_travel | benign | benign | low | - | 100% | 11 |

### agent (heuristic planner)

| Scenario | Label | Verdict | Severity | Techniques | Evidence | Calls |
|---|---|---|---|---:|---:|---:|
| brute_force | malicious | malicious | critical | 100% | 100% | 30 |
| post_compromise_exfiltration | malicious | malicious | critical | 80% | 100% | 30 |
| password_spray | malicious | malicious | high | 100% | 100% | 8 |
| phishing_malware | malicious | malicious | critical | 100% | 100% | 28 |
| credential_misuse | malicious | malicious | critical | 100% | 100% | 29 |
| injection_probe | suspicious | suspicious | medium | 0% | 100% | 8 |
| authorised_vuln_scan | benign | benign | low | - | - | 10 |
| benign_travel | benign | benign | low | - | 100% | 11 |

The table above was produced in the development container without Ollama,
so it shows the engine and the agent with the heuristic planner. To add an LLM
planner row, install Ollama, pull a model and run
`uv run --locked sentinelx --evaluate --planner ollama`.

## What the numbers say, honestly

- **Verdicts are right on every scenario**, including both benign look-alikes.
  On a lab we wrote ourselves, that shows the rules are consistent with the
  scenarios. It does not show they would work on a real network.
- **Technique recall is 80%, not 100%.** Two gaps are known.
  `post_compromise_exfiltration` misses T1033 (System Owner/User Discovery)
  because `whoami.exe` raised no EDR alert and no rule looks at it.
  `injection_probe` maps nothing because three failed logins are below every
  brute-force threshold. Both are honest misses and worth discussing in an interview.
- **Tool precision is just over 50%.** The company-wide sweep and lookups that find
  nothing (for example reputation of an internal address) count as unused. A
  smarter planner should do better here, which is what the LLM row is for.
- **Zero unsupported claims** is guaranteed for the deterministic narrative by
  construction. For an LLM narrative it is enforced: any sentence that fails the
  grounding check makes SentinelX fall back to the deterministic narrative, and
  the rejected sentences are kept in the run's `grounding` record.

## Robustness: variant labs

A detector tuned on one lab might only have memorised its addresses. The
variant labs (`sentinelx.synthetic.variants`) keep every scenario's behaviour
but give the attackers new IPs, file hashes and domains that threat
intelligence has never heard of, and change how many guesses the brute force
and the spray make. `tests/end_to_end/test_e2e_real_situations.py` runs every
scenario on five variant labs.

The first run of this test found a real weakness: without the threat-intel
hint, the password spray dropped from *malicious* to *suspicious*. The spray
rule now scores the behaviour itself (many accounts from one source, some of
them nonexistent), so the verdict no longer depends on a reputation feed. All
eight scenarios now get the right verdict on every variant.

## Anomaly model and knowledge base in investigations

Both now feed the engine and the agent:

- The anomaly model's score for each IP becomes a finding titled
  "Model prediction", classed as a hypothesis and worth at most 10 points in
  total. The model also flags the approved scan and the travelling employee,
  so a prediction alone never changes a verdict. Those scenarios stay benign
  (tested).
- Retrieved knowledge (ATT&CK summaries, runbooks, playbooks) goes into a
  separate **References** section with its source document. It is never
  counted as evidence and never adds points.
