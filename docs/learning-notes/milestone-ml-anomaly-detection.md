# Milestone: Isolation Forest anomaly detection

Brief phase covered: **Phase 6** (machine-learning anomaly detection).

## What we built

1. **Baseline history** (`ml/history.py`): eight earlier weeks of ordinary
   Arclight activity, made by re-running the lab's own `normal_activity` with
   new random seeds. No attacks.
2. **Feature engineering** (`ml/features.py`): every event goes into a
   *window*, one source IP during one clock hour, and each window becomes 15
   numbers (failed logins, accounts tried, new destinations, how regular repeated
   connections are, encoded PowerShell, accounts created, and so on).
3. **The model** (`ml/model.py`): an Isolation Forest, a threshold, and an
   explanation of which features made each window unusual. It saves to
   `data/models/anomaly_iforest.joblib` with a JSON "model card" beside it.
4. **Evaluation** (`ml/evaluate.py`, `docs/ml-evaluation.md`): precision,
   recall, F1, false positive and false negative rates, ROC AUC, per-scenario
   detection and detection latency, compared with two rule-based baselines.

## Results (from `docs/ml-evaluation.md`)

| Method | Precision | Recall | F1 | False positive rate |
| --- | --- | --- | --- | --- |
| Isolation Forest (baseline + unlabelled lab week) | 0.83 | 1.00 | 0.91 | 0.011 |
| Isolation Forest (baseline only) | 0.57 | 0.40 | 0.47 | 0.016 |
| Hand-written thresholds | 1.00 | 0.50 | 0.67 | 0.000 |
| Existing login rules | 1.00 | 0.20 | 0.33 | 0.000 |

The forest flags all six attack scenarios, including the two no rule catches:
the phishing malware (new destination, a shell started by Word, files dropped)
and the stolen admin password (a 03:00 Sunday login from a never-seen IP that
then creates an account). Its only two false positives are the two **benign
traps**: the approved vulnerability scan and pkumar's hotel login. They *are*
unusual; they are just not malicious. That is the point of the next phases: the
agent checks the approved-change list and the context before calling anything
an incident.

Be honest about scale in an interview: the test week has 197 windows and only
10 contain attack events, so one extra hit or miss moves recall by 0.1.

## Concepts to understand

### An anomaly is not an attack
An anomaly means "unlike what we usually see". Attacks are often unusual, but
so are new employees, travel and scheduled scans. SentinelX reports an anomaly
as an **indicator to investigate**, with the reasons, never as a verdict.

### Supervised vs unsupervised learning
Supervised learning learns from labelled examples ("this is an attack, this is
not"). SOCs rarely have enough labelled attacks, and tomorrow's attack may look
like nothing in the labels. Unsupervised learning finds structure without
labels; anomaly detection learns what normal looks like and measures distance
from it. We use labels **only to evaluate**, never to train.

### Feature engineering
Models need numbers. Choosing them is most of the work and needs security
knowledge: "a successful login after 3+ failures" or "a user logging in from an
IP they never used" encode what an analyst would look for. Two features need
memory of the past, so the builder keeps a set of known user/IP pairs and known
destinations.

Our first version had 20 features, including raw counts of logins, connections
and programs. Those mostly measure how busy someone is, so ordinary busy hours
looked strange. Dropping them raised average precision from 0.66 to 0.75. Fewer,
better features beat more features.

### How Isolation Forest works
Build 300 random trees. Each picks a random feature and a random split value
until every row sits alone. Rows unlike the rest get isolated after very few
splits. The anomaly score comes from the average path length: shorter means
more unusual. Because each split looks at one feature at a time, **no scaling
is needed** (unlike k-nearest neighbours or one-class SVM).

### The surprise: features the forest cannot see
Fitted on normal weeks only, the forest missed most attacks. Why? A tree picks
split values between a feature's minimum and maximum *in its training data*.
"Accounts created" and "encoded PowerShell" are always 0 in normal weeks, so no
tree can ever split on them, and a window with an account created looks normal
on that dimension. Fitting on the baseline **plus the unlabelled week we are
investigating** fixes this. It is still unsupervised (no labels), and the alert
threshold still comes from baseline scores only. Novelty detection (train on
clean data, score new data) and outlier detection (find the odd rows in a
dataset) are different jobs; this is a good interview discussion.

### Choosing a threshold
The forest gives a score, not a yes/no. We flag a window when it is more
unusual than 99% of baseline windows, which roughly fixes the false-positive
rate on normal data at 1%. Lower the percentile and you catch more but waste
more analyst time. ROC AUC (0.998 here) measures ranking quality without any
threshold.

### Metrics and class imbalance
Only 5% of test windows are attacks. A model that never alerts would be 95%
"accurate" and useless, so accuracy is the wrong metric. We report:
- **Precision**: of the alerts, how many were real (analyst time well spent).
- **Recall**: of the attacks, how many we caught.
- **F1**: their balance.
- **False positive rate** and **false negative rate**: the two kinds of mistake.
  A missed attack usually costs more than a wasted alert.
- **Detection latency**: windows are scored when their hour ends, so the
  forest alerts 10 to 60 minutes after an attack begins. A streaming design
  with shorter windows would be faster.

### Explanations
Isolation Forest does not say *why*. For each window we report the three
features furthest from the baseline median in robust z-scores (distance in
"typical spreads", using the interquartile range so a few big values do not
distort it). This describes the window; it is not the forest's internal logic,
and the docs say so.

### Saving models safely
`joblib` uses Python's pickle. Loading a pickle can run arbitrary code, so
`AnomalyModel.load` is only for files this project wrote, and it checks the
type and feature list before use. Never load a model file someone sent you.

## Files

| File | Responsibility |
| --- | --- |
| `src/sentinelx/ml/history.py` | normal baseline weeks |
| `src/sentinelx/ml/features.py` | windows and the 15 features |
| `src/sentinelx/ml/model.py` | train, threshold, explain, save and load |
| `src/sentinelx/ml/evaluate.py` | labels from the answer key, metrics, baselines, report |
| `src/sentinelx/ml/__main__.py` | `train`, `evaluate` and `score` commands |
| `tests/test_ml_anomaly.py` | 13 tests |
| `docs/ml-evaluation.md` | the generated evaluation report |

## Commands (from the project folder)

```shell
uv run --locked python -m sentinelx.synthetic.generate   # the lab week, if not done yet
uv run --locked python -m sentinelx.ml train             # about 5 seconds
uv run --locked python -m sentinelx.ml evaluate --report docs/ml-evaluation.md
uv run --locked python -m sentinelx.ml score --limit 10
uv run --locked pytest tests/test_ml_anomaly.py
```

`train --baseline-only` fits on normal weeks alone, to see the weakness above.

## Common errors

- `FileNotFoundError ... Generate the lab first`: run the generate command.
- `The saved model uses different features; retrain it`: the feature list
  changed after the model was saved. Run `train` again.

## Knowledge check

1. Why is accuracy a poor metric when 5% of windows are attacks?
2. Why does Isolation Forest not need feature scaling?
3. Why did the baseline-only forest miss the stolen-admin scenario?
4. The forest flagged the approved vulnerability scan. Is the model wrong?
   What should happen next?
5. What would you change to alert within five minutes instead of an hour?

## Definition of done

`python -m sentinelx.ml evaluate` reproduces the numbers above, every flagged
window lists the features that made it unusual, and the next milestone can call
the model from an MCP tool.
