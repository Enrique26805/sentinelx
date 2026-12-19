"""Feature engineering: from raw security events to one row of numbers per window.

A machine-learning model cannot read a login event. It needs numbers. We group
events into *windows*: everything one source IP address did during one clock
hour (UTC). For each window we count things an analyst would look at, such as
failed logins, distinct accounts tried, ports contacted and bytes sent.

Which IP a window belongs to:
  - login events: the IP the login came from (`src_ip`)
  - network flows: the IP that opened the connection (`src_ip`)
  - endpoint events: the IP of the computer they happened on (`host_ip`)

Two features need memory of the past ("has this user ever logged in from this
IP?", "has anyone ever talked to this destination?"). `FeatureBuilder` keeps
that memory, so it must see windows in time order.
"""

import math
import statistics
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from sentinelx.synthetic.company import EXPECTED_PORTS

# India Standard Time, where Arclight Logistics works (UTC+05:30).
LOCAL_OFFSET = timedelta(hours=5, minutes=30)
OFFICE_START_HOUR = 9  # 09:00 local
OFFICE_END_HOUR = 19  # 19:00 local

# Programs that are normal for administrators and also popular with attackers
# ("living off the land"). Counting them is useful; alerting on each is not.
ADMIN_TOOLS = frozenset(
    {
        "powershell.exe",
        "pwsh.exe",
        "cmd.exe",
        "net.exe",
        "net1.exe",
        "whoami.exe",
        "nltest.exe",
        "rundll32.exe",
        "regsvr32.exe",
        "mshta.exe",
        "certutil.exe",
        "wmic.exe",
        "schtasks.exe",
    }
)
ACCOUNT_EVENTS = frozenset({"user_created", "group_membership_change"})
# Web traffic on 443 is expected everywhere; the lab lists the other ports.
NORMAL_PORTS = frozenset(EXPECTED_PORTS | {443})
BEACON_MIN_CONNECTIONS = 5

# The order here is the column order of the feature matrix. Changing it means
# retraining the model. We tried a longer list first (raw counts of logins,
# connections and programs); those counts mostly measure how busy someone is,
# which made ordinary busy hours look unusual. Keeping the features that
# describe *how* activity looks, not how much of it there is, raised average
# precision from 0.66 to 0.75 on the baseline-only model.
FEATURE_NAMES = (
    "auth_failures",
    "distinct_users",
    "success_after_failure",
    "new_user_source_pairs",
    "off_hours_fraction",
    "distinct_dst_ports",
    "unexpected_port_flows",
    "log_bytes_out",
    "new_destinations",
    "beacon_regularity",
    "admin_tool_starts",
    "encoded_commands",
    "account_changes",
    "registry_changes",
    "file_creates",
)

FEATURE_DESCRIPTIONS = {
    "auth_failures": "failed login attempts",
    "distinct_users": "different accounts tried",
    "success_after_failure": "a successful login after at least 3 failures (1 = yes)",
    "new_user_source_pairs": "logins by an account from an IP it never used before",
    "off_hours_fraction": "share of events outside office hours or at the weekend",
    "distinct_dst_ports": "different destination ports",
    "unexpected_port_flows": "connections to ports outside the usual set",
    "log_bytes_out": "log(1 + bytes sent)",
    "new_destinations": "destinations no machine had contacted before",
    "beacon_regularity": "how evenly spaced repeated connections are (1 = clockwork)",
    "admin_tool_starts": "admin tools started (PowerShell, cmd, net...)",
    "encoded_commands": "PowerShell commands with an encoded (hidden) payload",
    "account_changes": "accounts created or added to groups",
    "registry_changes": "registry values written",
    "file_creates": "files created",
}


def parse_time(timestamp: str) -> datetime:
    return datetime.fromisoformat(timestamp.replace("Z", "+00:00"))


def is_off_hours(when: datetime) -> bool:
    local = when.astimezone(UTC) + LOCAL_OFFSET
    if local.weekday() >= 5:
        return True
    return not (OFFICE_START_HOUR <= local.hour < OFFICE_END_HOUR)


def _entity(event: dict) -> str | None:
    if event.get("source") == "endpoint":
        return event.get("host_ip") or event.get("host")
    return event.get("src_ip")


def _event_id(event: dict) -> str:
    return event.get("event_id") or event.get("flow_id") or ""


@dataclass
class Window:
    """Everything one source IP did in one clock hour, plus its feature row."""

    entity: str
    start: datetime
    auth: list[dict] = field(default_factory=list)
    flows: list[dict] = field(default_factory=list)
    endpoint: list[dict] = field(default_factory=list)
    features: dict[str, float] = field(default_factory=dict)

    @property
    def end(self) -> datetime:
        return self.start + timedelta(hours=1)

    @property
    def event_ids(self) -> list[str]:
        return [_event_id(e) for e in (*self.auth, *self.flows, *self.endpoint)]

    def vector(self) -> list[float]:
        return [self.features[name] for name in FEATURE_NAMES]

    def summary(self) -> dict:
        return {
            "entity": self.entity,
            "window_start": self.start.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "window_end": self.end.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "users": sorted({e["user"] for e in (*self.auth, *self.endpoint) if e.get("user")}),
            "hosts": sorted({e["host"] for e in (*self.auth, *self.endpoint) if e.get("host")}),
            "event_counts": {
                "auth": len(self.auth),
                "network": len(self.flows),
                "endpoint": len(self.endpoint),
            },
        }


def group_windows(auth: list[dict], endpoint: list[dict], flows: list[dict]) -> list[Window]:
    """Put every event into its (entity, hour) window; return windows in time order."""
    windows: dict[tuple[str, datetime], Window] = {}
    for kind, events in (("auth", auth), ("endpoint", endpoint), ("flows", flows)):
        for event in events:
            entity = _entity(event)
            if not entity:
                continue
            start = parse_time(event["timestamp"]).replace(minute=0, second=0, microsecond=0)
            key = (entity, start)
            if key not in windows:
                windows[key] = Window(entity=entity, start=start)
            getattr(windows[key], kind).append(event)
    ordered = sorted(windows.values(), key=lambda w: (w.start, w.entity))
    for window in ordered:
        for events in (window.auth, window.flows, window.endpoint):
            events.sort(key=lambda e: e["timestamp"])
    return ordered


def _beacon_regularity(flows: list[dict]) -> float:
    """1 / (1 + coefficient of variation) of gaps between repeated connections.

    Malware that "phones home" every 60 seconds produces gaps that are nearly
    identical (coefficient of variation near 0, so the score is near 1).
    People browsing produce irregular gaps.
    """
    by_pair: dict[tuple, list[datetime]] = defaultdict(list)
    for flow in flows:
        by_pair[(flow.get("dst_ip"), flow.get("dst_port"))].append(parse_time(flow["timestamp"]))
    best = 0.0
    for times in by_pair.values():
        if len(times) < BEACON_MIN_CONNECTIONS:
            continue
        times.sort()
        gaps = [(b - a).total_seconds() for a, b in zip(times, times[1:], strict=False)]
        mean = statistics.fmean(gaps)
        if mean <= 0:
            continue
        cv = statistics.pstdev(gaps) / mean
        best = max(best, 1.0 / (1.0 + cv))
    return round(best, 4)


class FeatureBuilder:
    """Turns windows into feature rows, remembering what it has seen before."""

    def __init__(
        self,
        seen_user_sources: set[tuple[str, str]] | None = None,
        seen_destinations: set[str] | None = None,
    ):
        self.seen_user_sources = set(seen_user_sources or ())
        self.seen_destinations = set(seen_destinations or ())

    def build(self, windows: list[Window], *, learn: bool = True) -> list[Window]:
        """Fill `window.features` for each window, in time order.

        With learn=True the builder adds each window's user/IP pairs and
        destinations to its memory after computing the features, so later
        windows see them as familiar. Scoring a fixed week uses learn=False,
        so the result does not depend on the order of earlier calls.
        """
        for window in windows:
            window.features = self._features(window)
            if learn:
                self._remember(window)
        return windows

    def _remember(self, window: Window) -> None:
        for event in window.auth:
            if event.get("outcome") == "success" and event.get("user"):
                self.seen_user_sources.add((event["user"], window.entity))
        for flow in window.flows:
            if flow.get("dst_ip"):
                self.seen_destinations.add(flow["dst_ip"])

    def _features(self, window: Window) -> dict[str, float]:
        auth = window.auth
        failures = [e for e in auth if e.get("outcome") == "failure"]
        successes = [e for e in auth if e.get("outcome") == "success"]
        success_after_failure = 0.0
        if successes and len(failures) >= 3:
            first_failure = min(e["timestamp"] for e in failures)
            if any(e["timestamp"] > first_failure for e in successes):
                success_after_failure = 1.0
        new_pairs = {
            (e["user"], window.entity)
            for e in successes
            if e.get("user") and (e["user"], window.entity) not in self.seen_user_sources
        }

        all_events = [*auth, *window.flows, *window.endpoint]
        off_hours = sum(is_off_hours(parse_time(e["timestamp"])) for e in all_events)

        flows = window.flows
        bytes_out = sum(int(f.get("bytes_out") or 0) for f in flows)
        new_destinations = {
            f["dst_ip"]
            for f in flows
            if f.get("dst_ip") and f["dst_ip"] not in self.seen_destinations
        }

        processes = [e for e in window.endpoint if e.get("event_type") == "process_start"]
        names = [(e.get("process") or {}).get("name", "").lower() for e in processes]
        encoded = sum(
            1
            for e in processes
            if " -enc" in ((e.get("process") or {}).get("command_line") or "").lower()
        )

        return {
            "auth_failures": float(len(failures)),
            "distinct_users": float(len({e.get("user") for e in auth if e.get("user")})),
            "success_after_failure": success_after_failure,
            "new_user_source_pairs": float(len(new_pairs)),
            "off_hours_fraction": round(off_hours / len(all_events), 4) if all_events else 0.0,
            "distinct_dst_ports": float(len({f.get("dst_port") for f in flows})),
            "unexpected_port_flows": float(
                sum(1 for f in flows if f.get("dst_port") not in NORMAL_PORTS)
            ),
            "log_bytes_out": round(math.log1p(bytes_out), 4),
            "new_destinations": float(len(new_destinations)),
            "beacon_regularity": _beacon_regularity(flows),
            "admin_tool_starts": float(sum(1 for n in names if n in ADMIN_TOOLS)),
            "encoded_commands": float(encoded),
            "account_changes": float(
                sum(1 for e in window.endpoint if e.get("event_type") in ACCOUNT_EVENTS)
            ),
            "registry_changes": float(
                sum(1 for e in window.endpoint if e.get("event_type") == "registry_set")
            ),
            "file_creates": float(
                sum(1 for e in window.endpoint if e.get("event_type") == "file_create")
            ),
        }
