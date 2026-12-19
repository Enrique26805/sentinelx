import contextlib
import io
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sentinelx.detections import (
    detect_brute_force,
    detect_password_spray,
    run_all_rules,
    score_alerts,
)
from sentinelx.detections.__main__ import run
from sentinelx.synthetic import generate_auth_logs

T0 = datetime(2026, 10, 7, 20, 0, 0, tzinfo=timezone.utc)
_counter = 0


def event(seconds, user, ip, outcome="failure", reason="bad_password"):
    """Build a login event `seconds` after T0."""
    global _counter
    _counter += 1
    return {
        "event_id": f"evt-{_counter:08x}",
        "timestamp": (T0 + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source": "auth",
        "host": "vpn-gw-01",
        "event_type": "login",
        "user": user,
        "src_ip": ip,
        "outcome": outcome,
        "failure_reason": reason if outcome == "failure" else None,
    }


def technique_ids(alert):
    return [t["id"] for t in alert.techniques]


class BruteForceRuleTests(unittest.TestCase):
    def test_burst_then_success_is_critical_and_tagged_valid_accounts(self):
        events = [event(i * 2, "jsmith", "203.0.113.45") for i in range(12)]
        events.append(event(30, "jsmith", "203.0.113.45", "success"))

        alerts = detect_brute_force(events)

        self.assertEqual(len(alerts), 1)
        alert = alerts[0]
        self.assertEqual(alert.severity, "critical")
        self.assertTrue(alert.success_after_failures)
        self.assertEqual(technique_ids(alert), ["T1110.001", "T1078"])
        self.assertEqual(alert.failure_count, 12)
        self.assertEqual(len(alert.event_ids), 13)

    def test_burst_without_success_is_high(self):
        events = [event(i * 2, "jsmith", "203.0.113.45") for i in range(10)]

        alerts = detect_brute_force(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].severity, "high")
        self.assertEqual(technique_ids(alerts[0]), ["T1110.001"])

    def test_below_threshold_does_not_alert(self):
        # A user mistyping a password a few times is normal, not an attack.
        events = [event(i * 10, "pkumar", "10.10.4.37") for i in range(3)]
        events.append(event(40, "pkumar", "10.10.4.37", "success"))

        self.assertEqual(detect_brute_force(events), [])

    def test_failures_spread_beyond_window_do_not_alert(self):
        # 10 failures, but one every 10 minutes: never 10 inside 5 minutes.
        events = [event(i * 600, "jsmith", "203.0.113.45") for i in range(10)]

        self.assertEqual(detect_brute_force(events), [])
        # A wider window catches it - at the cost of more false positives.
        self.assertEqual(len(detect_brute_force(events, window=timedelta(hours=2))), 1)

    def test_separate_bursts_become_separate_alerts(self):
        first = [event(i, "jsmith", "203.0.113.45") for i in range(10)]
        second = [event(7200 + i, "jsmith", "203.0.113.45") for i in range(10)]

        self.assertEqual(len(detect_brute_force(first + second)), 2)

    def test_old_success_before_burst_is_not_counted_as_compromise(self):
        events = [event(-3600, "jsmith", "203.0.113.45", "success")]
        events += [event(i, "jsmith", "203.0.113.45") for i in range(10)]

        alert = detect_brute_force(events)[0]

        self.assertFalse(alert.success_after_failures)

    def test_spray_pattern_does_not_trigger_brute_force(self):
        events = [event(i * 120, f"user{i}", "203.0.113.77") for i in range(9)]

        self.assertEqual(detect_brute_force(events), [])


class PasswordSprayRuleTests(unittest.TestCase):
    def test_many_users_from_one_ip_alerts_with_spray_technique(self):
        users = ["jsmith", "pkumar", "adsouza", "mlopez", "admin", "test"]

        def reason(user):
            return "unknown_user" if user in ("admin", "test") else "bad_password"

        events = [
            event(i * 240, user, "203.0.113.77", reason=reason(user))
            for i, user in enumerate(users)
        ]

        alerts = detect_password_spray(events)

        self.assertEqual(len(alerts), 1)
        alert = alerts[0]
        self.assertEqual(technique_ids(alert), ["T1110.003"])
        self.assertEqual(alert.users, sorted(users))
        self.assertEqual(alert.details["failure_reasons"]["unknown_user"], 2)
        self.assertIn("2 nonexistent usernames", alert.summary)

    def test_few_users_do_not_alert(self):
        events = [event(i * 60, f"user{i}", "203.0.113.77") for i in range(4)]

        self.assertEqual(detect_password_spray(events), [])

    def test_slow_spray_evades_short_window(self):
        # One attempt every 5 minutes: only 3 users fit in a 10-minute window.
        events = [event(i * 300, f"user{i}", "203.0.113.77") for i in range(9)]

        self.assertEqual(detect_password_spray(events, window=timedelta(minutes=10)), [])
        self.assertEqual(len(detect_password_spray(events)), 1)

    def test_same_failures_from_different_ips_do_not_alert(self):
        # Five people mistyping at once from their own IPs is not one attacker.
        events = [event(i * 60, f"user{i}", f"198.51.100.{i}") for i in range(5)]

        self.assertEqual(detect_password_spray(events), [])

    def test_success_after_spray_is_critical(self):
        events = [event(i * 60, f"user{i}", "203.0.113.77") for i in range(5)]
        events.append(event(400, "user2", "203.0.113.77", "success"))

        alert = detect_password_spray(events)[0]

        self.assertEqual(alert.severity, "critical")
        self.assertIn("T1078", technique_ids(alert))


class ScoringTests(unittest.TestCase):
    def setUp(self):
        self.brute = [event(i, "jsmith", "203.0.113.45") for i in range(10)]
        self.spray = [event(1000 + i * 60, f"user{i}", "203.0.113.77") for i in range(5)]
        self.normal = [event(5000 + i * 60, "pkumar", "10.10.4.37") for i in range(10)]
        self.truth = {
            "scenarios": [
                {"name": "brute_force", "event_ids": [e["event_id"] for e in self.brute]},
                {"name": "password_spray", "event_ids": [e["event_id"] for e in self.spray]},
            ]
        }

    def test_perfect_detection_scores_one(self):
        score = score_alerts(run_all_rules(self.brute + self.spray), self.truth)

        self.assertEqual(score["alerts"]["precision"], 1.0)
        self.assertEqual(score["scenarios"]["recall"], 1.0)
        self.assertEqual(score["events"]["recall"], 1.0)

    def test_alert_on_normal_activity_is_false_positive(self):
        # pkumar failing 10 times in 10 minutes would trip a loose rule.
        alerts = detect_brute_force(self.brute + self.normal, window=timedelta(minutes=10))

        score = score_alerts(alerts, self.truth)

        self.assertEqual(score["alerts"]["false_positives"], 1)
        self.assertEqual(score["alerts"]["precision"], 0.5)
        self.assertEqual(score["events"]["false_positives"], 10)

    def test_missed_scenario_lowers_recall(self):
        score = score_alerts(detect_brute_force(self.brute + self.spray), self.truth)

        self.assertEqual(score["scenarios"]["missed"], ["password_spray"])
        self.assertEqual(score["scenarios"]["recall"], 0.5)

    def test_wrong_technique_counts_as_false_positive(self):
        # Spray rule set to 1 user fires on the brute force IP: right events,
        # wrong label, so an analyst would be misled.
        alerts = detect_password_spray(self.brute, threshold=1)

        score = score_alerts(alerts, self.truth)

        self.assertFalse(score["per_alert"][0]["correct_technique"])
        self.assertEqual(score["alerts"]["false_positives"], 1)

    def test_no_alerts_scores_zero(self):
        score = score_alerts([], self.truth)

        self.assertEqual(score["alerts"]["precision"], 0.0)
        self.assertEqual(score["scenarios"]["recall"], 0.0)


class EndToEndTests(unittest.TestCase):
    def test_default_rules_catch_both_synthetic_attacks_with_no_false_positives(self):
        with tempfile.TemporaryDirectory() as tmp:
            siem_dir = Path(tmp) / "siem"
            original = generate_auth_logs.OUTPUT_DIR
            generate_auth_logs.OUTPUT_DIR = siem_dir
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    generate_auth_logs.main()
            finally:
                generate_auth_logs.OUTPUT_DIR = original

            alerts_file = Path(tmp) / "alerts.jsonl"
            report = run(siem_dir, alerts_file)

            score = report["score"]
            self.assertEqual(score["scenarios"]["missed"], [])
            self.assertEqual(score["alerts"]["false_positives"], 0)
            self.assertEqual(score["events"]["false_positives"], 0)
            self.assertEqual(score["events"]["recall"], 1.0)
            saved = [json.loads(line) for line in alerts_file.read_text().splitlines()]
            self.assertEqual([a["rule"] for a in saved], ["brute_force", "password_spray"])


if __name__ == "__main__":
    unittest.main()
