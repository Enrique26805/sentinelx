"""Baseline history: earlier weeks of ordinary activity at Arclight Logistics.

The lab in `sentinelx.synthetic.generate` covers one week that contains
attacks. A model that learns "what normal looks like" needs normal examples,
so this module re-runs the lab's own `normal_activity` with a different random
seed for each earlier week and moves the timestamps back in time.

No attacks are injected here. In a real SOC the baseline would be last month's
logs, which may hide an attack nobody noticed; docs/learning-notes explains
why Isolation Forest tolerates a little of that "contamination".
"""

from datetime import datetime, timedelta

from sentinelx.synthetic.generate import SEED, Lab, normal_activity, ts

DEFAULT_WEEKS = 8


def _shift(timestamp: str, delta: timedelta) -> str:
    when = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    return ts(when + delta)


def build_history(weeks: int = DEFAULT_WEEKS, seed: int = SEED) -> dict[str, list[dict]]:
    """Return normal auth, endpoint and network events for `weeks` weeks before the lab."""
    if weeks < 1:
        raise ValueError("weeks must be at least 1")
    history: dict[str, list[dict]] = {"auth": [], "endpoint": [], "flows": []}
    for week in range(weeks, 0, -1):  # oldest week first
        lab = Lab(seed + 1000 + week)
        normal_activity(lab)
        delta = timedelta(days=-7 * week)
        for source in ("auth", "endpoint", "flows"):
            for event in getattr(lab, source):
                event["timestamp"] = _shift(event["timestamp"], delta)
                history[source].append(event)
    for events in history.values():
        events.sort(key=lambda e: e["timestamp"])
    return history
