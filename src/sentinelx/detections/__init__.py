"""Rule-based detections for SentinelX's synthetic authentication logs."""

from sentinelx.detections.rules import (
    Alert,
    detect_brute_force,
    detect_password_spray,
    run_all_rules,
)
from sentinelx.detections.scoring import score_alerts

__all__ = [
    "Alert",
    "detect_brute_force",
    "detect_password_spray",
    "run_all_rules",
    "score_alerts",
]
