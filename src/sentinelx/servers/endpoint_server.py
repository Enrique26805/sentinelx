"""Endpoint-security MCP server over the lab's synthetic EDR events.

EDR (Endpoint Detection and Response) software runs on each computer and
records what happens there: programs started, files written, accounts
changed, plus alerts when something looks dangerous. This server reads the
lab's pre-generated EDR file. It is read-only: it can describe a computer but
never change, isolate or clean one.
"""

import json
from collections import Counter
from pathlib import Path

from mcp.server import MCPServer

from sentinelx.config import data_path
from sentinelx.log_records import usable_endpoint_event
from sentinelx.servers.common import check_limit, in_range, load_jsonl, page, skipped_note
from sentinelx.synthetic.company import EMPLOYEES, SERVER_IPS, WORKSTATION_IPS

mcp = MCPServer("sentinelx-endpoint")

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
HOSTS = {**WORKSTATION_IPS, **{k: v for k, v in SERVER_IPS.items() if k in {"dc-01", "fs-01"}}}


def event_file() -> Path:
    return data_path("endpoint", "endpoint_events.jsonl")


def load_endpoint_events() -> list[dict]:
    return load_jsonl(event_file(), usable_endpoint_event)


def _check_host(hostname: str) -> str:
    if hostname not in HOSTS:
        raise ValueError(f"Unknown host {hostname!r}. Known hosts: {', '.join(sorted(HOSTS))}.")
    return hostname


@mcp.tool()
def lookup_user_endpoint(username: str) -> dict:
    """Look up a user's fictional workstation assignment, not live endpoint telemetry."""
    employee = EMPLOYEES.get(username)
    if employee is None:
        return {
            "username": username,
            "found": False,
            "source": "SentinelX mock endpoint inventory",
            "simulated": True,
            "message": "No matching user exists in the fictional inventory.",
        }
    workstation = employee["workstation"]
    return {
        "username": username,
        "found": True,
        "employee_name": employee["name"],
        "role": employee["role"],
        "endpoint": {"hostname": workstation, "ip": WORKSTATION_IPS[workstation]},
        "source": "SentinelX mock endpoint inventory",
        "simulated": True,
        "message": "This is an inventory record, not live endpoint telemetry.",
    }


@mcp.tool()
def get_endpoint_alerts(hostname: str | None = None, min_severity: str = "low") -> dict:
    """Return EDR alerts, optionally for one host and at or above a severity."""
    if min_severity not in SEVERITY_ORDER:
        raise ValueError("min_severity must be low, medium, high or critical.")
    if hostname is not None:
        _check_host(hostname)
    threshold = SEVERITY_ORDER[min_severity]
    alerts = [
        {
            "event_id": e["event_id"],
            "timestamp": e["timestamp"],
            "host": e["host"],
            "user": e["user"],
            "event_type": e["event_type"],
            "alert_name": e["alert"]["name"],
            "severity": e["alert"]["severity"],
            "technique_id": e["alert"]["technique_id"],
        }
        for e in load_endpoint_events()
        if e["alert"]
        and SEVERITY_ORDER[e["alert"]["severity"]] >= threshold
        and (hostname is None or e["host"] == hostname)
    ]
    return {
        "hostname": hostname,
        "min_severity": min_severity,
        "count": len(alerts),
        "alerts": alerts,
        **skipped_note(event_file()),
    }


@mcp.tool()
def get_process_history(
    hostname: str, start: str | None = None, end: str | None = None, limit: int = 100
) -> dict:
    """Return programs started on one host, oldest first, with parent and command line."""
    _check_host(hostname)
    check_limit(limit)
    rows = [
        {
            "event_id": e["event_id"],
            "timestamp": e["timestamp"],
            "user": e["user"],
            **e["process"],
            "alert": e["alert"],
        }
        for e in load_endpoint_events()
        if e["host"] == hostname
        and e["event_type"] == "process_start"
        and in_range(e["timestamp"], start, end)
    ]
    return {"hostname": hostname, **page(rows, limit), "processes": rows[:limit]}


@mcp.tool()
def get_user_activity(username: str, limit: int = 100) -> dict:
    """Return every EDR event recorded for one user, across all hosts."""
    check_limit(limit)
    rows = [e for e in load_endpoint_events() if e["user"] == username]
    return {
        "username": username,
        "hosts": sorted({e["host"] for e in rows}),
        "event_types": dict(Counter(e["event_type"] for e in rows)),
        **page(rows, limit),
        "events": rows[:limit],
    }


@mcp.tool()
def get_file_events(
    hostname: str | None = None, sha256: str | None = None, limit: int = 100
) -> dict:
    """Return files written, filtered by host and/or SHA-256 hash."""
    check_limit(limit)
    if hostname is not None:
        _check_host(hostname)
    rows = [
        {
            "event_id": e["event_id"],
            "timestamp": e["timestamp"],
            "host": e["host"],
            "user": e["user"],
            **e["file"],
        }
        for e in load_endpoint_events()
        if e["event_type"] == "file_create"
        and (hostname is None or e["host"] == hostname)
        and (sha256 is None or e["file"]["sha256"] == sha256.lower())
    ]
    return {**page(rows, limit), "files": rows[:limit]}


@mcp.tool()
def get_account_changes(hostname: str | None = None) -> dict:
    """Return account creations and group membership changes (e.g. new admins)."""
    rows = [
        {
            "event_id": e["event_id"],
            "timestamp": e["timestamp"],
            "host": e["host"],
            "actor": e["user"],
            "change": e["event_type"],
            **e["account"],
        }
        for e in load_endpoint_events()
        if e["account"] and (hostname is None or e["host"] == hostname)
    ]
    return {"count": len(rows), "changes": rows}


@mcp.tool()
def get_endpoint_status(hostname: str) -> dict:
    """Describe one host: IP, last activity, open alerts. Read-only; never isolates."""
    _check_host(hostname)
    events = [e for e in load_endpoint_events() if e["host"] == hostname]
    alerts = [e["alert"] for e in events if e["alert"]]
    owner = next((u for u, info in EMPLOYEES.items() if info["workstation"] == hostname), None)
    return {
        "hostname": hostname,
        "ip": HOSTS[hostname],
        "assigned_user": owner,
        "edr_agent": "SimEDR 4.2 (simulated)",
        "last_seen": events[-1]["timestamp"] if events else None,
        "event_count": len(events),
        "alert_count": len(alerts),
        "highest_alert_severity": max(
            (a["severity"] for a in alerts), key=SEVERITY_ORDER.get, default=None
        ),
        "isolation_state": "not_isolated",
        "simulated": True,
    }


@mcp.resource(
    "endpoint://inventory",
    name="Endpoint Inventory",
    description="Hosts covered by the simulated EDR and who uses each workstation.",
    mime_type="application/json",
)
def get_inventory() -> str:
    owners = {info["workstation"]: user for user, info in EMPLOYEES.items()}
    return json.dumps(
        {host: {"ip": ip, "assigned_user": owners.get(host)} for host, ip in HOSTS.items()},
        indent=2,
    )


if __name__ == "__main__":
    from sentinelx.servers.common import run_server

    run_server(mcp)
