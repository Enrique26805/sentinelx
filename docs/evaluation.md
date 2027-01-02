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

Run on Windows with Ollama and `qwen2.5:3b` on 21 December 2026
(`uv run --locked sentinelx --evaluate --planner ollama`). Seconds depend on
the machine: the engine's 12.8 s mean is mostly starting the MCP server
processes on Windows; the same engine takes about 0.4 s a scenario on Linux.

| Investigator | Verdict accuracy | Technique recall | Evidence completeness | Tool precision | Unsupported claims | Tool calls | Mean seconds |
|---|---:|---:|---:|---:|---:|---:|---:|
| engine | 100% | 80% | 100% | 53% | 0 | 162 | 12.785 |
| agent (heuristic planner) | 100% | 80% | 100% | 52% | 0 | 154 | 0.195 |
| agent (qwen2.5:3b) | 88% | 57% | 50% | 30% | 3* | 72 | 15.145 |

\* As scored by that run. All three are the sentence "No findings were made."
in scenarios where the model stopped before anything was found; the scorer
counted that uncited sentence as a claim. The scorer no longer does (see
"The local model" below), so a re-run reports 0.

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

### agent (qwen2.5:3b)

| Scenario | Label | Verdict | Severity | Techniques | Evidence | Calls |
|---|---|---|---|---:|---:|---:|
| brute_force | malicious | malicious | critical | 100% | 100% | 23 |
| post_compromise_exfiltration | malicious | benign (wrong) | low | 0% | 0% | 2 |
| password_spray | malicious | malicious | high | 100% | 0% | 3 |
| phishing_malware | malicious | malicious | high | 40% | 50% | 2 |
| credential_misuse | malicious | malicious | critical | 100% | 100% | 30 |
| injection_probe | suspicious | suspicious | medium | 0% | 100% | 8 |
| authorised_vuln_scan | benign | benign | low | - | - | 2 |
| benign_travel | benign | benign | low | - | 0% | 2 |

## The local model, honestly

A 3-billion-parameter model running on a laptop is the smallest model worth
trying. The results above and the points below are from its first real run; before them the LLM planner had
only been tested with scripted fake models.

- **It stops too early.** It made 72 tool calls in total against the playbook's
  154. In five scenarios it called `finish_investigation` after 2 or 3 calls,
  although the prompt showed it the open leads and the playbook's suggested
  next call. Everything else below follows from this.
- **One wrong verdict, and it is a miss, not a false accusation.** In
  `post_compromise_exfiltration` it made two calls and stopped.
  It never followed the lead to 10.10.4.21, the 840 MB upload or the tool that
  sent it, so no rule had anything to score and the verdict came out benign. A real analyst would call this the dangerous kind of error, because
  an attack goes unreported.
- **The design held.** The model only proposes tool calls; code validates each
  one and the deterministic rules decide the verdict. So wherever it did gather
  the evidence (`brute_force`, `credential_misuse`, `injection_probe`) its
  verdicts and severities match the engine's exactly. It never invented a
  finding: findings come only from the rules, and the agent role's tool policy
  allows nothing but reads.
- **Correct verdicts with thin evidence.** `password_spray` and
  `phishing_malware` are still malicious, but with 0% and 50% of the scenario's
  records collected; `phishing_malware` drops from critical to high and maps 2
  of 5 techniques. The two benign look-alikes are benign, which is right but
  cheap when almost nothing was looked at.
- **The three "unsupported claims" were a scoring bug.** When an investigation
  finds nothing, the report says "No findings were made." That sentence cites
  no evidence, so the grounding check counted it as an unsupported claim. It
  had never shown up because the engine and the playbook always find
  something. The scorer now ignores that sentence
  (`test_no_findings_is_not_an_unsupported_claim`). No sentence written by the
  model was accepted without passing the grounding check.

**What was changed** (31 December 2026): when the model stops while the playbook
still has checks to do, the playbook does them. The model can choose the order,
but it can no longer cut the investigation short. The same scorecard now gives:

| Investigator | Verdict accuracy | Technique recall | Evidence completeness | Tool precision | Unsupported claims | Tool calls | Mean seconds |
|---|---:|---:|---:|---:|---:|---:|---:|
| agent (qwen2.5:3b) | 100% | 80% | 100% | 51% | 0 | 155 | 8.062 |

The model itself did not get better: the playbook made 80 of those 155 calls.
The scorecard shows this number, so a rescued model does not look like a good one.

**What could still improve it:** try `qwen2.5:7b` or another larger model with
better tool calling, and add the LLM row to the variant-lab test. Whichever is
tried, re-run this scorecard and compare.

## What the numbers say, honestly

- **The engine's and the playbook agent's verdicts are right on every scenario**, including both benign look-alikes.
  On a lab we wrote ourselves, that shows the rules are consistent with the
  scenarios. It does not show they would work on a real network.
- **Technique recall is 80%, not 100%.** Two gaps are known.
  `post_compromise_exfiltration` misses T1033 (System Owner/User Discovery)
  because `whoami.exe` raised no EDR alert and no rule looks at it.
  `injection_probe` maps nothing because three failed logins are below every
  brute-force threshold. Both are honest misses and worth discussing in an interview.
- **Tool precision is just over 50%.** The company-wide sweep and lookups that find
  nothing (for example reputation of an internal address) count as unused. A
  smarter planner should do better here. The 3B model did worse (30%): it
  made fewer calls, but proportionally fewer of them led anywhere.
- **Zero unsupported claims** is guaranteed for the deterministic narrative by
  construction (the "No findings were made." sentence is not a claim). For an LLM narrative it is enforced: any sentence that fails the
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
