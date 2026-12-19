"""Detection rules that turn raw login events into alerts.

A detection rule answers one question about the logs, for example "did one
IP address fail to log in to one account many times in a few minutes?".
Every rule here has two knobs:

  threshold - how many suspicious things must happen before we alert
  window    - how close together in time they must happen

Raising the threshold or shrinking the window means fewer false positives
(alerts on innocent activity) but more false negatives (missed attacks).
Lowering the threshold or widening the window does the opposite.
"""

from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta

# MITRE ATT&CK technique IDs. ATT&CK is a public catalogue of attacker
# behaviour (https://attack.mitre.org); tagging alerts with it tells an
# analyst *what kind* of attack this looks like, in a shared vocabulary.
PASSWORD_GUESSING = {"id": "T1110.001", "name": "Brute Force: Password Guessing"}
PASSWORD_SPRAYING = {"id": "T1110.003", "name": "Brute Force: Password Spraying"}
VALID_ACCOUNTS = {"id": "T1078", "name": "Valid Accounts"}

# Defaults, tuned on the synthetic data and explained in docs/detections.md.
BRUTE_FORCE_THRESHOLD = 10  # failures on ONE account from ONE IP...
BRUTE_FORCE_WINDOW = timedelta(minutes=5)  # ...within 5 minutes
SPRAY_THRESHOLD = 5  # DIFFERENT accounts failing from ONE IP...
SPRAY_WINDOW = timedelta(minutes=60)  # ...within 60 minutes


@dataclass
class Alert:
    """One finding produced by a rule, with the evidence that triggered it."""

    rule: str
    severity: str
    src_ip: str
    users: list[str]
    first_seen: str
    last_seen: str
    failure_count: int
    success_after_failures: bool
    techniques: list[dict]
    event_ids: list[str]
    summary: str
    details: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


def parse_time(event: dict) -> datetime:
    """Turn the event's ISO 8601 timestamp (ending in Z = UTC) into a datetime."""
    return datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))


def _group_by(events: list[dict], *keys: str) -> dict[tuple, list[dict]]:
    """Group events by the given fields, keeping each group in time order."""
    groups: dict[tuple, list[dict]] = {}
    for event in sorted(events, key=parse_time):
        groups.setdefault(tuple(event[k] for k in keys), []).append(event)
    return groups


def _bursts(events: list[dict], window: timedelta, qualifies) -> list[list[dict]]:
    """Find runs of events where some `window`-long slice satisfies `qualifies`.

    This is a *sliding window*: for each event we look back `window` in time
    and ask whether the slice of events in that span is suspicious. Every
    event inside a suspicious slice is marked, and marked events that sit
    within `window` of each other are merged into one burst, so one attack
    becomes one alert instead of dozens.
    """
    times = [parse_time(e) for e in events]
    marked = [False] * len(events)
    left = 0
    for right in range(len(events)):
        while times[right] - times[left] > window:
            left += 1
        if qualifies(events[left : right + 1]):
            for i in range(left, right + 1):
                marked[i] = True

    bursts: list[list[dict]] = []
    last_time = None
    for event, when, is_marked in zip(events, times, marked, strict=True):
        if not is_marked:
            continue
        if bursts and when - last_time <= window:
            bursts[-1].append(event)
        else:
            bursts.append([event])
        last_time = when
    return bursts


def _successes_after(events, src_ip, users, start, end, window) -> list[dict]:
    """Successful logins from the attacker IP to a targeted user soon after the burst."""
    return [
        e
        for e in events
        if e["outcome"] == "success"
        and e["src_ip"] == src_ip
        and e["user"] in users
        and start <= parse_time(e) <= end + window
    ]


def detect_brute_force(
    events: list[dict],
    threshold: int = BRUTE_FORCE_THRESHOLD,
    window: timedelta = BRUTE_FORCE_WINDOW,
) -> list[Alert]:
    """Alert when one IP fails `threshold`+ times against ONE user within `window`.

    A success right after the burst is the worst case: the guessing probably
    worked, so the alert is raised to critical and tagged Valid Accounts too.
    """
    failures = [e for e in events if e["outcome"] == "failure"]
    alerts = []
    for (src_ip, user), group in _group_by(failures, "src_ip", "user").items():
        for burst in _bursts(group, window, lambda s: len(s) >= threshold):
            start, end = parse_time(burst[0]), parse_time(burst[-1])
            successes = _successes_after(events, src_ip, {user}, start, end, window)
            compromised = bool(successes)
            evidence = burst + successes
            alerts.append(
                Alert(
                    rule="brute_force",
                    severity="critical" if compromised else "high",
                    src_ip=src_ip,
                    users=[user],
                    first_seen=burst[0]["timestamp"],
                    last_seen=evidence[-1]["timestamp"],
                    failure_count=len(burst),
                    success_after_failures=compromised,
                    techniques=[PASSWORD_GUESSING] + ([VALID_ACCOUNTS] if compromised else []),
                    event_ids=[e["event_id"] for e in evidence],
                    summary=(
                        f"{len(burst)} failed logins for {user} from {src_ip}"
                        + (", followed by a successful login" if compromised else "")
                    ),
                    details={"threshold": threshold, "window_minutes": window.total_seconds() / 60},
                )
            )
    return alerts


def detect_password_spray(
    events: list[dict],
    threshold: int = SPRAY_THRESHOLD,
    window: timedelta = SPRAY_WINDOW,
) -> list[Alert]:
    """Alert when one IP fails against `threshold`+ DIFFERENT users within `window`.

    Spraying tries one password on many accounts, a few attempts each, so a
    per-account counter never sees it. Counting *distinct users* per IP does.
    Attempts on usernames that don't exist (failure_reason=unknown_user) are a
    strong extra signal: real employees know their own usernames.
    """
    failures = [e for e in events if e["outcome"] == "failure"]
    alerts = []

    def many_users(slice_: list[dict]) -> bool:
        return len({e["user"] for e in slice_}) >= threshold

    for (src_ip,), group in _group_by(failures, "src_ip").items():
        for burst in _bursts(group, window, many_users):
            users = sorted({e["user"] for e in burst})
            start, end = parse_time(burst[0]), parse_time(burst[-1])
            successes = _successes_after(events, src_ip, set(users), start, end, window)
            compromised = bool(successes)
            evidence = sorted(burst + successes, key=parse_time)
            reasons = Counter(e["failure_reason"] for e in burst)
            alerts.append(
                Alert(
                    rule="password_spray",
                    severity="critical" if compromised else "high",
                    src_ip=src_ip,
                    users=users,
                    first_seen=evidence[0]["timestamp"],
                    last_seen=evidence[-1]["timestamp"],
                    failure_count=len(burst),
                    success_after_failures=compromised,
                    techniques=[PASSWORD_SPRAYING] + ([VALID_ACCOUNTS] if compromised else []),
                    event_ids=[e["event_id"] for e in evidence],
                    summary=(
                        f"{len(users)} different accounts failed from {src_ip}"
                        f" ({reasons.get('unknown_user', 0)} nonexistent usernames)"
                        + (", followed by a successful login" if compromised else "")
                    ),
                    details={
                        "threshold": threshold,
                        "window_minutes": window.total_seconds() / 60,
                        "failure_reasons": dict(reasons),
                    },
                )
            )
    return alerts


def run_all_rules(events: list[dict]) -> list[Alert]:
    """Run every rule with its default settings, earliest alert first."""
    alerts = detect_brute_force(events) + detect_password_spray(events)
    return sorted(alerts, key=lambda a: a.first_seen)
