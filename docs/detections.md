# Detection rules: brute force and password spraying

This phase turns raw login events into **alerts**. Code lives in
`src/sentinelx/detections/`; tests are in `tests/test_detections.py`.

## The two attacks

| Scenario | What the attacker does | Shape in the logs | ATT&CK technique |
| --- | --- | --- | --- |
| Brute force | Many passwords against **one** account | One IP, one user, many failures in seconds | T1110.001 Password Guessing |
| Password spray | **One** password against many accounts | One IP, many users, one failure each, spread over minutes | T1110.003 Password Spraying |

If either is followed by a **successful** login from the same IP to a targeted
user, the alert becomes `critical` and also gets T1078 Valid Accounts: the
attacker probably has a working password now.

## Thresholds and time windows

Each rule has two knobs:

- **Threshold**: how many suspicious things must happen.
- **Window**: how close together in time they must happen.

| Rule | Counts | Default threshold | Default window |
| --- | --- | --- | --- |
| `brute_force` | failures per (source IP, user) | 10 | 5 minutes |
| `password_spray` | *distinct users* failing per source IP | 5 | 60 minutes |

The rules use a **sliding window**: for each failure, look back one window and
ask "is this slice suspicious?". Every event in a suspicious slice is marked,
and marked events close together are merged into one alert, so a 40-guess
attack produces one alert and not 31.

Why these numbers? In the synthetic week, a real employee fails at most once
before logging in (a typo). Ten failures in five minutes is far beyond any
typing mistake but well below the 40 guesses in the attack. The spray is slow
on purpose (one guess every 2 to 6 minutes) to dodge account lockout, so a
short window misses it. Sweeping the knobs over the synthetic data shows this:

| Spray settings | Result |
| --- | --- |
| threshold 5, window 10 min | **missed** (only about 3 users fit in 10 minutes) |
| threshold 5, window 30 or 60 min | caught, 0 false positives |
| threshold 1, any window | 7 false positives (every typo alerts, and the brute force is mislabeled as a spray) |
| threshold 10, any window | **missed** (only 9 accounts were tried) |

| Brute force settings | Result |
| --- | --- |
| threshold 1 | 15 false positives (every typo alerts) |
| threshold 10, window 5 min | caught, 0 false positives |
| threshold 40, window 1 min | **missed** (the 40 guesses took about 75 seconds) |

## False positives (and why 100% here is not the whole story)

The default rules score precision 1.0 and recall 1.0 on the synthetic data.
That is a sign the data is simple, not that the rules are perfect. In a real
network, expect these false positives:

- **Shared IPs (NAT, VPN, office proxy)**: many employees appear to come from
  one address, so a Monday-morning wave of typos can look like a spray.
  Real SOCs keep an allowlist of known egress IPs or raise thresholds for them.
- **Stale credentials**: a phone or script with an old saved password retries
  every few seconds and looks like brute force against one account.
- **Password expiry days**: many users fail at once after a forced change.

And these false negatives:

- **Distributed brute force**: guesses come from hundreds of IPs, so no single
  (IP, user) pair crosses the threshold. A per-user rule (ignoring IP) catches it.
- **Low and slow**: one guess per hour stays under any short window.

## Scoring

`score_alerts` compares alerts with `data/siem/ground_truth.json`:

- **Precision** = TP / (TP + FP): when we alert, how often are we right?
- **Recall** = TP / (TP + FN): of the real attacks, how many did we catch?

It scores per alert (did each scenario get an alert with the *right* ATT&CK
technique? A correct alert with the wrong label counts as a false positive,
because it misleads the analyst) and per event (how many attack events ended up
as evidence, and how many innocent events were swept in).
