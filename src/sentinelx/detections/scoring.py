"""Score detection alerts against the synthetic answer key (ground_truth.json).

Because the data is synthetic we know exactly which events are attacks, so we
can measure the rules instead of guessing how good they are:

  true positive (TP)   - an alert that points at a real attack
  false positive (FP)  - an alert on innocent activity
  false negative (FN)  - a real attack that no alert caught

  precision = TP / (TP + FP)   "when we alert, how often are we right?"
  recall    = TP / (TP + FN)   "of the real attacks, how many did we catch?"

We score twice: per alert (did each scenario get an alert with the right
ATT&CK technique?) and per event (how many attack events ended up as alert
evidence, and how many innocent events were wrongly swept in?).
"""

from sentinelx.detections.rules import Alert

# Which ATT&CK technique a correct alert for each scenario must carry.
EXPECTED_TECHNIQUES = {
    "brute_force": "T1110.001",
    "password_spray": "T1110.003",
}


def _ratio(numerator: int, denominator: int) -> float:
    return round(numerator / denominator, 3) if denominator else 0.0


def score_alerts(alerts: list[Alert], ground_truth: dict) -> dict:
    """Compare alerts to the ground truth and return a metrics report.

    The lab also contains attacks that login rules cannot see (malware on a
    laptop, a stolen password used without any failures). Those are listed as
    out of scope here and measured by later components instead; counting them
    as misses would blame these rules for a job they were never given.
    """
    scenarios = {
        s["name"]: set(s["event_ids"])
        for s in ground_truth["scenarios"]
        if s["name"] in EXPECTED_TECHNIQUES
    }
    out_of_scope = sorted(
        s["name"] for s in ground_truth["scenarios"] if s["name"] not in EXPECTED_TECHNIQUES
    )

    per_alert = []
    detected: dict[str, bool] = {name: False for name in scenarios}
    for alert in alerts:
        flagged = set(alert.event_ids)
        overlaps = {name: len(flagged & ids) for name, ids in scenarios.items()}
        best = max(overlaps, key=overlaps.get, default=None)
        matched = best if best is not None and overlaps[best] > 0 else None
        technique_ids = {t["id"] for t in alert.techniques}
        technique_ok = matched is not None and EXPECTED_TECHNIQUES.get(matched) in technique_ids
        if matched and technique_ok:
            detected[matched] = True
        per_alert.append(
            {
                "rule": alert.rule,
                "src_ip": alert.src_ip,
                "matched_scenario": matched,
                "correct_technique": technique_ok,
                "verdict": "true_positive" if matched and technique_ok else "false_positive",
            }
        )

    true_positive_alerts = sum(1 for a in per_alert if a["verdict"] == "true_positive")

    attack_events = set().union(*scenarios.values()) if scenarios else set()
    flagged_events = {eid for alert in alerts for eid in alert.event_ids}
    tp_events = len(flagged_events & attack_events)

    return {
        "alerts": {
            "total": len(alerts),
            "true_positives": true_positive_alerts,
            "false_positives": len(alerts) - true_positive_alerts,
            "precision": _ratio(true_positive_alerts, len(alerts)),
        },
        "scenarios": {
            "total": len(scenarios),
            "detected": sum(detected.values()),
            "missed": sorted(name for name, hit in detected.items() if not hit),
            "recall": _ratio(sum(detected.values()), len(scenarios)),
            "out_of_scope": out_of_scope,
        },
        "events": {
            "attack_events": len(attack_events),
            "flagged_events": len(flagged_events),
            "true_positives": tp_events,
            "false_positives": len(flagged_events - attack_events),
            "false_negatives": len(attack_events - flagged_events),
            "precision": _ratio(tp_events, len(flagged_events)),
            "recall": _ratio(tp_events, len(attack_events)),
        },
        "per_alert": per_alert,
    }
