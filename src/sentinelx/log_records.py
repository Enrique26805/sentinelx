"""Read log files without letting one bad record spoil the rest.

Every detector goes through all records of a source. If a single record has no
`src_ip`, or a time nobody can read, the detector would stop with an error and
stop looking for *every* attack, not just the one in that record. So each
record is checked once, here, when the file is read. A bad one is skipped and
counted, and the count is shown to the analyst: skipping silently would hide
that something is missing.
"""

import json
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

SEVERITIES = frozenset({"low", "medium", "high", "critical"})


def _has_text(record: dict[str, Any], *fields: str) -> bool:
    return all(isinstance(record.get(f), str) and record[f] for f in fields)


def _has_time(record: dict[str, Any]) -> bool:
    """The timestamp must be readable and say its time zone, or it cannot be compared."""
    try:
        when = datetime.fromisoformat(record["timestamp"].replace("Z", "+00:00"))
    except (KeyError, AttributeError, ValueError):
        return False
    return when.tzinfo is not None


def _is_count(value: Any) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool) and value >= 0


def usable_login(record: dict[str, Any]) -> bool:
    return (
        _has_time(record)
        and _has_text(record, "event_id", "host", "src_ip", "logon_type")
        # An empty username is a real login attempt, so only its type matters.
        and isinstance(record.get("user"), str)
        and record.get("outcome") in ("success", "failure")
        and isinstance(record.setdefault("failure_reason", None), str | None)
    )


def usable_flow(record: dict[str, Any]) -> bool:
    return (
        _has_time(record)
        and _has_text(record, "flow_id", "src_ip", "dst_ip", "protocol")
        and _is_count(record.get("dst_port"))
        and _is_count(record.get("bytes_out"))
        and _is_count(record.get("bytes_in"))
        and isinstance(record.setdefault("dns_query", None), str | None)
    )


# What the nested part of each endpoint event must contain.
_ENDPOINT_PARTS = {
    "process": ("name", "command_line"),
    "file": ("sha256",),
    "account": ("target_user",),
}
_PART_OF_EVENT = {"process_start": "process", "file_create": "file"}


def usable_endpoint_event(record: dict[str, Any]) -> bool:
    if not (_has_time(record) and _has_text(record, "event_id", "host", "user", "event_type")):
        return False
    for part, fields in _ENDPOINT_PARTS.items():
        value = record.setdefault(part, None)
        if value is None:
            if _PART_OF_EVENT.get(record["event_type"]) == part:
                return False
        elif not (isinstance(value, dict) and _has_text(value, *fields)):
            return False
    alert = record.setdefault("alert", None)
    return alert is None or (
        isinstance(alert, dict)
        and _has_text(alert, "name", "technique_id")
        and alert.get("severity") in SEVERITIES
    )


def read_records(
    path: Path, usable: Callable[[dict[str, Any]], bool]
) -> tuple[list[dict[str, Any]], int]:
    """Return the usable records of a JSON Lines file and how many were skipped."""
    records: list[dict[str, Any]] = []
    skipped = 0
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except (ValueError, RecursionError):  # cut off, or not JSON at all
                skipped += 1
                continue
            if isinstance(record, dict) and usable(record):
                records.append(record)
            else:
                skipped += 1
    return records, skipped
