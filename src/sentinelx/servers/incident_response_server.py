"""Incident Response MCP server: case files, evidence, severity and approvals.

This is the only SentinelX server that *writes*. What it writes is bookkeeping
(cases, notes, evidence, approval requests); it never acts on a computer,
account or firewall. A response action such as "disable this account" can only
be requested here. A person approves or rejects it through the SentinelX API,
and even then a human responder carries it out.
"""

import json

from mcp.server import MCPServer

from sentinelx.config import PROJECT_ROOT
from sentinelx.incidents.store import RESPONSE_ACTIONS, IncidentStore
from sentinelx.servers.common import check_ipv4, in_range
from sentinelx.synthetic.company import APPROVED_CHANGES

mcp = MCPServer("sentinelx-incident-response")

PLAYBOOK_DIR = PROJECT_ROOT / "docs" / "playbooks"


def store() -> IncidentStore:
    return IncidentStore()


@mcp.tool()
def create_incident(
    title: str, summary: str, severity: str = "medium", indicators: list[str] | None = None
) -> dict:
    """Open a new incident case. Severity: low, medium, high or critical."""
    return store().create_incident(title, summary, severity, indicators)


@mcp.tool()
def get_incident(incident_id: str) -> dict:
    """Return one incident with its notes, evidence and approval requests."""
    return store().get_incident(incident_id)


@mcp.tool()
def list_incidents(status: str | None = None) -> dict:
    """List incidents, optionally only those with one status."""
    incidents = store().list_incidents(status)
    return {"count": len(incidents), "incidents": incidents}


@mcp.tool()
def update_incident(incident_id: str, status: str | None = None, note: str | None = None) -> dict:
    """Change an incident's status (open, investigating, contained, closed) and/or add a note."""
    return store().update_incident(incident_id, status, note)


@mcp.tool()
def assign_severity(incident_id: str, severity: str, rationale: str) -> dict:
    """Set an incident's severity and record why."""
    return store().assign_severity(incident_id, severity, rationale)


@mcp.tool()
def add_evidence(
    incident_id: str,
    source_server: str,
    tool: str,
    summary: str,
    reference: str | None = None,
    observed_at: str | None = None,
    confidence: str = "observed",
) -> dict:
    """Attach evidence with its provenance: which server and tool, which record, when.

    confidence: observed (straight from a log), derived (computed from logs),
    external (threat intelligence) or hypothesis (needs confirmation).
    """
    return store().add_evidence(
        incident_id, source_server, tool, summary, reference, observed_at, confidence
    )


@mcp.tool()
def generate_incident_report(incident_id: str) -> dict:
    """Write the incident up as a Markdown report."""
    return {
        "incident_id": incident_id,
        "format": "markdown",
        "report": store().render_report(incident_id),
    }


@mcp.tool()
def request_response_approval(
    incident_id: str, action: str, target: str, justification: str
) -> dict:
    """Ask a person to approve a response action. Nothing is executed.

    action: isolate_host, disable_account, reset_password, block_ip,
    block_domain or quarantine_file.
    """
    approval = store().request_approval(incident_id, action, target, justification)
    return {
        **approval,
        "executed": False,
        "message": "Recorded for human review. Nothing was executed.",
    }


@mcp.tool()
def get_approval_status(approval_id: str) -> dict:
    """Return the state of an approval request: pending, approved or rejected."""
    return store().get_approval(approval_id)


@mcp.tool()
def list_approved_changes(source_ip: str | None = None, at: str | None = None) -> dict:
    """List approved IT changes, e.g. a scheduled scan, optionally for one IP and time.

    Use this before calling unusual activity malicious: it may be planned work.
    """
    if source_ip is not None:
        source_ip = check_ipv4(source_ip)
    changes = [
        c
        for c in APPROVED_CHANGES
        if (source_ip is None or c["source_ip"] == source_ip)
        and (at is None or in_range(at, c["window_start"], c["window_end"]))
    ]
    return {"count": len(changes), "changes": changes}


@mcp.resource(
    "incidents://open",
    name="Open Incidents",
    description="Incidents that are not closed yet.",
    mime_type="application/json",
)
def open_incidents() -> str:
    rows = [i for i in store().list_incidents() if i["status"] != "closed"]
    return json.dumps(rows, indent=2)


@mcp.resource(
    "playbooks://{name}",
    name="Incident Response Playbook",
    description=(
        "Step-by-step response guidance: brute_force, phishing, "
        "data_exfiltration, credential_misuse."
    ),
    mime_type="text/markdown",
)
def playbook(name: str) -> str:
    if not name.replace("_", "").isalnum():
        raise ValueError("Playbook names contain only letters, digits and underscores.")
    path = PLAYBOOK_DIR / f"{name}.md"
    if not path.exists():
        available = sorted(p.stem for p in PLAYBOOK_DIR.glob("*.md"))
        raise ValueError(f"No playbook {name!r}. Available: {', '.join(available)}.")
    return path.read_text(encoding="utf-8")


@mcp.prompt(
    name="triage_incident",
    title="Triage an incident",
    description="A checklist for reviewing an incident before deciding on response.",
)
def triage_incident(incident_id: str) -> str:
    return (
        f"Triage incident {incident_id}. Read it with get_incident. For each piece of "
        "evidence, say whether it is observed, derived, external or a hypothesis. Check "
        "list_approved_changes before treating unusual activity as malicious. Recommend "
        f"response actions from this list only: {', '.join(RESPONSE_ACTIONS)}, and request "
        "approval for each one; never claim an action was carried out."
    )


if __name__ == "__main__":
    from sentinelx.servers.common import run_server

    run_server(mcp)
