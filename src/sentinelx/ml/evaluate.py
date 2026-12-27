"""Evaluate the anomaly model on the lab week, using its answer key.

The model never sees labels while training. We use the lab's ground truth only
here, to count how often it was right:

  true positive  (TP) - attack window flagged
  false positive (FP) - normal window flagged (wasted analyst time)
  false negative (FN) - attack window missed (the dangerous mistake)
  true negative  (TN) - normal window left alone

A window counts as an attack if it contains any event from a scenario labelled
"malicious" or "suspicious". Events from the two benign "trap" scenarios count
as normal, because flagging them is a false positive.

We compare the model with two baselines, because an ML model is only worth its
complexity if it beats something simpler:
  - the project's existing login rules (sentinelx.detections)
  - a handful of hand-written thresholds on the same features
"""

import json
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

import numpy as np
from sklearn.metrics import average_precision_score, roc_auc_score

from sentinelx.config import GENERATE_HINT, data_path
from sentinelx.detections.rules import run_all_rules
from sentinelx.log_records import (
    read_records,
    usable_endpoint_event,
    usable_flow,
    usable_login,
)
from sentinelx.ml.features import Window, group_windows, parse_time
from sentinelx.ml.model import AnomalyModel

POSITIVE_LABELS = frozenset({"malicious", "suspicious"})


def _load(path: Path, usable: Callable[[dict], bool]) -> list[dict]:
    if not path.exists():
        raise FileNotFoundError(f"{path} is missing. Generate the lab first: {GENERATE_HINT}")
    return read_records(path, usable)[0]


def load_lab(root: Path | None = None) -> dict[str, Any]:
    """Read the lab week's three data sources and its answer key."""

    def path(*parts: str) -> Path:
        return root.joinpath(*parts) if root else data_path(*parts)

    truth_path = path("siem", "ground_truth.json")
    if not truth_path.exists():
        raise FileNotFoundError(f"{truth_path} is missing. Generate the lab first: {GENERATE_HINT}")
    return {
        "auth": _load(path("siem", "auth_events.jsonl"), usable_login),
        "endpoint": _load(path("endpoint", "endpoint_events.jsonl"), usable_endpoint_event),
        "flows": _load(path("network", "flows.jsonl"), usable_flow),
        "truth": json.loads(truth_path.read_text(encoding="utf-8")),
    }


def scenario_index(truth: dict) -> dict[str, dict]:
    """Map every event or flow id to the scenario it belongs to."""
    index: dict[str, dict] = {}
    for scenario in truth.get("scenarios", []):
        for key in ("event_ids", "endpoint_event_ids", "flow_ids"):
            for event_id in scenario.get(key) or []:
                index[event_id] = scenario
    return index


def label_windows(windows: list[Window], truth: dict) -> list[dict]:
    """For each window: is it an attack, and which scenarios touch it."""
    index = scenario_index(truth)
    labels = []
    for window in windows:
        scenarios = {index[e]["name"]: index[e]["label"] for e in window.event_ids if e in index}
        labels.append(
            {
                "positive": any(label in POSITIVE_LABELS for label in scenarios.values()),
                "scenarios": scenarios,
            }
        )
    return labels


def threshold_rules(features: dict[str, float]) -> bool:
    """A simple, readable baseline: the checks an analyst might write by hand."""
    return (
        features["auth_failures"] >= 10
        or features["distinct_users"] >= 5
        or features["distinct_dst_ports"] >= 10
        or features["log_bytes_out"] >= 18.4  # about 100 MB sent in one hour
        or features["encoded_commands"] >= 1
        or features["account_changes"] >= 1
    )


def confusion(predicted: list[bool], actual: list[bool]) -> dict[str, Any]:
    tp = sum(p and a for p, a in zip(predicted, actual, strict=True))
    fp = sum(p and not a for p, a in zip(predicted, actual, strict=True))
    fn = sum(a and not p for p, a in zip(predicted, actual, strict=True))
    tn = sum(not p and not a for p, a in zip(predicted, actual, strict=True))

    def ratio(n: int, d: int) -> float:
        return round(n / d, 4) if d else 0.0

    precision = ratio(tp, tp + fp)
    recall = ratio(tp, tp + fn)
    f1 = round(2 * precision * recall / (precision + recall), 4) if precision + recall else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "false_positive_rate": ratio(fp, fp + tn),
        "false_negative_rate": ratio(fn, fn + tp),
    }


def scenario_results(
    windows: list[Window], labels: list[dict], predicted: list[bool], truth: dict
) -> list[dict]:
    """Per scenario: was any of its windows flagged, and how quickly."""
    results = []
    index = scenario_index(truth)
    all_events = {}
    for window in windows:
        for event in (*window.auth, *window.flows, *window.endpoint):
            event_id = event.get("event_id") or event.get("flow_id")
            all_events[event_id] = event
    for scenario in truth.get("scenarios", []):
        name = scenario["name"]
        ids = [i for i, s in index.items() if s["name"] == name]
        times = [parse_time(all_events[i]["timestamp"]) for i in ids if i in all_events]
        flagged = [
            w
            for w, label, p in zip(windows, labels, predicted, strict=True)
            if p and name in label["scenarios"]
        ]
        latency = None
        if flagged and times:
            first_alert = min(w.end for w in flagged)  # a window is scored when its hour ends
            latency = round((first_alert - min(times)).total_seconds() / 60, 1)
        results.append(
            {
                "scenario": name,
                "label": scenario["label"],
                "flagged": bool(flagged),
                "windows_flagged": len(flagged),
                "windows_total": sum(1 for label in labels if name in label["scenarios"]),
                "detection_latency_minutes": latency,
            }
        )
    return results


def rule_alert_windows(windows: list[Window], auth: list[dict]) -> list[bool]:
    alerted = {event_id for alert in run_all_rules(auth) for event_id in alert.event_ids}
    return [any(e in alerted for e in w.event_ids) for w in windows]


def evaluate(
    model: AnomalyModel,
    lab: dict[str, Any],
    extra_models: dict[str, AnomalyModel] | None = None,
) -> dict[str, Any]:
    """Score the lab week and compare the model with both baselines.

    `extra_models` adds other trained models to the comparison, for example a
    forest fitted on the baseline alone.
    """
    windows = group_windows(lab["auth"], lab["endpoint"], lab["flows"])
    model.feature_builder().build(windows, learn=False)
    labels = label_windows(windows, lab["truth"])
    actual = [label["positive"] for label in labels]
    matrix = np.array([w.vector() for w in windows], dtype=float)
    scores = model.score_matrix(matrix)

    predictions = {
        "isolation_forest": [bool(s >= model.threshold) for s in scores],
        **{
            name: [
                bool(s >= other.threshold)
                for s in other.score_matrix(
                    np.array(
                        [
                            w.vector()
                            for w in other.feature_builder().build(
                                group_windows(lab["auth"], lab["endpoint"], lab["flows"]),
                                learn=False,
                            )
                        ]
                    )
                )
            ]
            for name, other in (extra_models or {}).items()
        },
        "threshold_rules": [threshold_rules(w.features) for w in windows],
        "existing_login_rules": rule_alert_windows(windows, lab["auth"]),
    }
    report: dict[str, Any] = {
        "evaluated_at_window_level": True,
        "windows": len(windows),
        "attack_windows": sum(actual),
        "threshold": round(model.threshold, 4),
        "methods": {},
    }
    for method, predicted in predictions.items():
        report["methods"][method] = {
            **confusion(predicted, actual),
            "scenarios": scenario_results(windows, labels, predicted, lab["truth"]),
        }
    if 0 < sum(actual) < len(actual):
        report["methods"]["isolation_forest"]["roc_auc"] = round(
            float(roc_auc_score(actual, scores)), 4
        )
        report["methods"]["isolation_forest"]["average_precision"] = round(
            float(average_precision_score(actual, scores)), 4
        )
    report["top_windows"] = [
        {
            "entity": w.entity,
            "window_start": w.start.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "anomaly_score": round(float(s), 4),
            "flagged": bool(s >= model.threshold),
            "scenarios": label["scenarios"] or {"(none)": "normal"},
            "top_features": [f["feature"] for f in model.explain(row)],
        }
        for w, s, label, row in sorted(
            zip(windows, scores, labels, matrix, strict=True), key=lambda x: -x[1]
        )[:15]
    ]
    return report


def render_markdown(report: dict[str, Any], metadata: dict[str, Any]) -> str:
    """A short human-readable evaluation report."""
    lines = [
        "# Anomaly detection evaluation",
        "",
        f"Generated {datetime.now().strftime('%Y-%m-%d')} by "
        "`uv run --locked python -m sentinelx.ml evaluate`. Every number below comes from "
        "that command on the synthetic lab; rerun it to reproduce.",
        "",
        f"- Training: {metadata.get('training_windows')} baseline windows "
        f"({metadata.get('training_period', ['?', '?'])[0]} to "
        f"{metadata.get('training_period', ['?', '?'])[1]}), no labels used.",
        f"- Test: the lab week, {report['windows']} windows, "
        f"of which {report['attack_windows']} contain attack events.",
        f"- Threshold: anomaly score >= {report['threshold']} "
        f"(the {metadata.get('threshold_percentile')}th percentile of baseline scores).",
        "",
        "## Window-level metrics",
        "",
        "| Method | TP | FP | FN | TN | Precision | Recall | F1 | FPR | FNR |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for name, m in report["methods"].items():
        lines.append(
            f"| {name} | {m['tp']} | {m['fp']} | {m['fn']} | {m['tn']} | {m['precision']} | "
            f"{m['recall']} | {m['f1']} | {m['false_positive_rate']} | "
            f"{m['false_negative_rate']} |"
        )
    forest = report["methods"]["isolation_forest"]
    if "roc_auc" in forest:
        lines += [
            "",
            f"Isolation Forest ranking quality (threshold-free): ROC AUC {forest['roc_auc']}, "
            f"average precision {forest['average_precision']}.",
        ]
    lines += [
        "",
        "## Scenarios",
        "",
        "| Scenario | Label | " + " | ".join(report["methods"]) + " |",
        "| --- | --- | " + " | ".join("---" for _ in report["methods"]) + " |",
    ]
    methods = list(report["methods"])
    for i, scenario in enumerate(report["methods"]["isolation_forest"]["scenarios"]):
        cells = []
        for method in methods:
            s = report["methods"][method]["scenarios"][i]
            if s["flagged"]:
                cell = f"flagged {s['windows_flagged']}/{s['windows_total']}"
                if s["detection_latency_minutes"] is not None:
                    cell += f", {s['detection_latency_minutes']} min"
            else:
                cell = "missed" if scenario["label"] != "benign" else "not flagged (good)"
            cells.append(cell)
        lines.append(
            f"| {scenario['scenario']} | {scenario['label']} | " + " | ".join(cells) + " |"
        )
    lines += [
        "",
        "Latency is from the scenario's first event to the end of the first flagged hour, "
        "because a window is scored when its hour closes.",
        "",
        "## Most unusual windows",
        "",
        "| Entity | Hour (UTC) | Score | Flagged | Scenario | Top features |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for w in report["top_windows"]:
        lines.append(
            f"| {w['entity']} | {w['window_start']} | {w['anomaly_score']} | "
            f"{'yes' if w['flagged'] else 'no'} | {', '.join(w['scenarios'])} | "
            f"{', '.join(w['top_features'])} |"
        )
    return "\n".join(lines) + "\n"
