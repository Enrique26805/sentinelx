"""Run every detection rule over the SIEM logs and score the alerts.

From the project folder (generate the logs first):
  uv run --locked python -m sentinelx.detections
"""

import json
import sys
from pathlib import Path

from sentinelx.detections.rules import run_all_rules
from sentinelx.detections.scoring import score_alerts

PROJECT_ROOT = Path(__file__).resolve().parents[3]
SIEM_DIR = PROJECT_ROOT / "data" / "siem"
ALERTS_FILE = PROJECT_ROOT / "data" / "detections" / "alerts.jsonl"


def load_jsonl(path: Path) -> list[dict]:
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


def run(siem_dir: Path = SIEM_DIR, alerts_file: Path = ALERTS_FILE) -> dict:
    """Detect, save the alerts as JSON Lines, and return the scored report."""
    events = load_jsonl(siem_dir / "auth_events.jsonl")
    alerts = run_all_rules(events)

    alerts_file.parent.mkdir(parents=True, exist_ok=True)
    with open(alerts_file, "w") as f:
        for alert in alerts:
            f.write(json.dumps(alert.to_dict()) + "\n")

    report = {
        "events_scanned": len(events),
        "alerts": [
            {
                "rule": a.rule,
                "severity": a.severity,
                "techniques": [t["id"] for t in a.techniques],
                "summary": a.summary,
                "first_seen": a.first_seen,
                "last_seen": a.last_seen,
            }
            for a in alerts
        ],
    }
    truth_file = siem_dir / "ground_truth.json"
    if truth_file.exists():
        with open(truth_file) as f:
            report["score"] = score_alerts(alerts, json.load(f))
    return report


def main() -> int:
    try:
        report = run()
    except FileNotFoundError as error:
        print(
            f"{error.filename} not found. Generate the logs first:\n"
            "  uv run --locked python -m sentinelx.synthetic.generate_auth_logs",
            file=sys.stderr,
        )
        return 1
    print(json.dumps(report, indent=2))
    print(f"\nAlerts written to {ALERTS_FILE}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
