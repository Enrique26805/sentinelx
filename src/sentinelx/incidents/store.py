"""A small incident case store backed by SQLite.

An *incident* is a case file: one security problem, the evidence collected
about it, its severity, and any response actions people have been asked to
approve. SQLite keeps everything in one local file, which suits a lab; the
same table design works on PostgreSQL.

Response actions are only *requested and recorded* here. Nothing in SentinelX
isolates a computer or disables an account: a person decides, and even an
approved action is a record for a human responder to carry out.
"""

import json
import sqlite3
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

from sentinelx.config import data_path

SEVERITIES = ("low", "medium", "high", "critical")
STATUSES = ("open", "investigating", "contained", "closed")
RESPONSE_ACTIONS = (
    "isolate_host",
    "disable_account",
    "reset_password",
    "block_ip",
    "block_domain",
    "quarantine_file",
)
APPROVAL_STATES = ("pending", "approved", "rejected")

SCHEMA = """
CREATE TABLE IF NOT EXISTS incidents (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    status TEXT NOT NULL,
    severity TEXT NOT NULL,
    severity_rationale TEXT,
    indicators TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT NOT NULL REFERENCES incidents(id),
    created_at TEXT NOT NULL,
    author TEXT NOT NULL,
    note TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS evidence (
    id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL REFERENCES incidents(id),
    source_server TEXT NOT NULL,
    tool TEXT NOT NULL,
    summary TEXT NOT NULL,
    reference TEXT,
    observed_at TEXT,
    collected_at TEXT NOT NULL,
    confidence TEXT NOT NULL,
    data TEXT
);
CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL REFERENCES incidents(id),
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    justification TEXT NOT NULL,
    status TEXT NOT NULL,
    requested_at TEXT NOT NULL,
    requested_by TEXT NOT NULL,
    decided_at TEXT,
    decided_by TEXT,
    decision_note TEXT
);
CREATE INDEX IF NOT EXISTS idx_evidence_incident ON evidence(incident_id);
CREATE INDEX IF NOT EXISTS idx_approvals_incident ON approvals(incident_id);
"""


def now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _choice(value: str, allowed: tuple[str, ...], field: str) -> str:
    if value not in allowed:
        raise ValueError(f"{field} must be one of: {', '.join(allowed)}.")
    return value


def _text(value: str, field: str, max_len: int = 4000) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must not be empty.")
    if len(value) > max_len:
        raise ValueError(f"{field} must be at most {max_len} characters.")
    return value.strip()


class IncidentStore:
    def __init__(self, path: Path | None = None):
        self.path = path or data_path("incidents", "incidents.db")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db:
            db.executescript(SCHEMA)

    @contextmanager
    def _connect(self):
        db = sqlite3.connect(self.path)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        try:
            yield db
            db.commit()
        finally:
            db.close()

    def _next_id(self, db, table: str, prefix: str) -> str:
        count = db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]  # noqa: S608 (fixed names)
        return f"{prefix}-{count + 1:04d}"

    # ----- incidents ------------------------------------------------------
    def create_incident(
        self,
        title: str,
        summary: str,
        severity: str = "medium",
        indicators: list[str] | None = None,
        author: str = "sentinelx",
    ) -> dict:
        title = _text(title, "title", 200)
        summary = _text(summary, "summary")
        _choice(severity, SEVERITIES, "severity")
        indicators = [str(i)[:256] for i in (indicators or [])][:100]
        with self._connect() as db:
            incident_id = self._next_id(db, "incidents", "INC")
            stamp = now()
            db.execute(
                "INSERT INTO incidents VALUES (?, ?, ?, 'open', ?, NULL, ?, ?, ?)",
                (incident_id, title, summary, severity, json.dumps(indicators), stamp, stamp),
            )
            db.execute(
                "INSERT INTO notes (incident_id, created_at, author, note) VALUES (?, ?, ?, ?)",
                (incident_id, stamp, author, "Incident created."),
            )
        return self.get_incident(incident_id)

    def get_incident(self, incident_id: str) -> dict:
        with self._connect() as db:
            row = db.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if row is None:
                raise KeyError(f"No incident {incident_id!r}.")
            incident = dict(row)
            incident["indicators"] = json.loads(incident["indicators"])
            incident["notes"] = [
                dict(r)
                for r in db.execute(
                    "SELECT created_at, author, note FROM notes WHERE incident_id = ? ORDER BY id",
                    (incident_id,),
                )
            ]
            incident["evidence"] = [
                {**dict(r), "data": json.loads(r["data"]) if r["data"] else None}
                for r in db.execute(
                    "SELECT * FROM evidence WHERE incident_id = ? ORDER BY observed_at, id",
                    (incident_id,),
                )
            ]
            incident["approvals"] = [
                dict(r)
                for r in db.execute(
                    "SELECT * FROM approvals WHERE incident_id = ? ORDER BY id", (incident_id,)
                )
            ]
        return incident

    def list_incidents(self, status: str | None = None) -> list[dict]:
        if status is not None:
            _choice(status, STATUSES, "status")
        with self._connect() as db:
            query = "SELECT id, title, status, severity, created_at, updated_at FROM incidents"
            rows = (
                db.execute(query + " WHERE status = ? ORDER BY id", (status,))
                if status
                else db.execute(query + " ORDER BY id")
            )
            return [dict(r) for r in rows]

    def update_incident(
        self,
        incident_id: str,
        status: str | None = None,
        note: str | None = None,
        author: str = "sentinelx",
    ) -> dict:
        self.get_incident(incident_id)
        if status is None and note is None:
            raise ValueError("Give a new status, a note, or both.")
        with self._connect() as db:
            stamp = now()
            if status is not None:
                _choice(status, STATUSES, "status")
                db.execute(
                    "UPDATE incidents SET status = ?, updated_at = ? WHERE id = ?",
                    (status, stamp, incident_id),
                )
                note = (f"Status changed to {status}. " + (note or "")).strip()
            db.execute(
                "INSERT INTO notes (incident_id, created_at, author, note) VALUES (?, ?, ?, ?)",
                (incident_id, stamp, author, _text(note, "note")),
            )
            db.execute("UPDATE incidents SET updated_at = ? WHERE id = ?", (stamp, incident_id))
        return self.get_incident(incident_id)

    def assign_severity(
        self, incident_id: str, severity: str, rationale: str, author: str = "sentinelx"
    ) -> dict:
        self.get_incident(incident_id)
        _choice(severity, SEVERITIES, "severity")
        rationale = _text(rationale, "rationale")
        with self._connect() as db:
            stamp = now()
            db.execute(
                "UPDATE incidents SET severity = ?, severity_rationale = ?, updated_at = ?"
                " WHERE id = ?",
                (severity, rationale, stamp, incident_id),
            )
            db.execute(
                "INSERT INTO notes (incident_id, created_at, author, note) VALUES (?, ?, ?, ?)",
                (incident_id, stamp, author, f"Severity set to {severity}: {rationale}"),
            )
        return self.get_incident(incident_id)

    # ----- evidence -------------------------------------------------------
    def add_evidence(
        self,
        incident_id: str,
        source_server: str,
        tool: str,
        summary: str,
        reference: str | None = None,
        observed_at: str | None = None,
        confidence: str = "observed",
        data: dict | None = None,
    ) -> dict:
        """Attach one piece of evidence, keeping where it came from (its provenance)."""
        self.get_incident(incident_id)
        _choice(confidence, ("observed", "derived", "external", "hypothesis"), "confidence")
        payload = json.dumps(data) if data is not None else None
        if payload and len(payload) > 200_000:
            raise ValueError("Evidence data is too large; store a reference instead.")
        with self._connect() as db:
            evidence_id = self._next_id(db, "evidence", "EV")
            stamp = now()
            db.execute(
                "INSERT INTO evidence VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    evidence_id,
                    incident_id,
                    _text(source_server, "source_server", 100),
                    _text(tool, "tool", 100),
                    _text(summary, "summary"),
                    reference,
                    observed_at,
                    stamp,
                    confidence,
                    payload,
                ),
            )
            db.execute("UPDATE incidents SET updated_at = ? WHERE id = ?", (stamp, incident_id))
        return {"evidence_id": evidence_id, "incident_id": incident_id, "collected_at": stamp}

    # ----- approvals ------------------------------------------------------
    def request_approval(
        self,
        incident_id: str,
        action: str,
        target: str,
        justification: str,
        requested_by: str = "sentinelx",
    ) -> dict:
        self.get_incident(incident_id)
        _choice(action, RESPONSE_ACTIONS, "action")
        with self._connect() as db:
            approval_id = self._next_id(db, "approvals", "APR")
            db.execute(
                "INSERT INTO approvals VALUES (?, ?, ?, ?, ?, 'pending', ?, ?, NULL, NULL, NULL)",
                (
                    approval_id,
                    incident_id,
                    action,
                    _text(target, "target", 256),
                    _text(justification, "justification"),
                    now(),
                    requested_by,
                ),
            )
        return self.get_approval(approval_id)

    def get_approval(self, approval_id: str) -> dict:
        with self._connect() as db:
            row = db.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
        if row is None:
            raise KeyError(f"No approval request {approval_id!r}.")
        return dict(row)

    def decide_approval(
        self, approval_id: str, approved: bool, decided_by: str, note: str = ""
    ) -> dict:
        """Record a person's decision. Only the API calls this, never an AI agent."""
        approval = self.get_approval(approval_id)
        if approval["status"] != "pending":
            raise ValueError(f"{approval_id} was already {approval['status']}.")
        status = "approved" if approved else "rejected"
        with self._connect() as db:
            db.execute(
                "UPDATE approvals SET status = ?, decided_at = ?, decided_by = ?,"
                " decision_note = ? WHERE id = ?",
                (status, now(), _text(decided_by, "decided_by", 100), note[:2000], approval_id),
            )
            db.execute(
                "INSERT INTO notes (incident_id, created_at, author, note) VALUES (?, ?, ?, ?)",
                (
                    approval["incident_id"],
                    now(),
                    decided_by,
                    f"{approval_id} ({approval['action']} {approval['target']}) {status}."
                    " No action was executed by SentinelX.",
                ),
            )
        return self.get_approval(approval_id)

    # ----- reporting ------------------------------------------------------
    def render_report(self, incident_id: str) -> str:
        """Write the incident up as Markdown, with every claim tied to its evidence."""
        inc = self.get_incident(incident_id)
        lines = [
            f"# {inc['id']}: {inc['title']}",
            "",
            f"- **Status:** {inc['status']}",
            f"- **Severity:** {inc['severity']}"
            + (f" ({inc['severity_rationale']})" if inc["severity_rationale"] else ""),
            f"- **Created:** {inc['created_at']}  **Updated:** {inc['updated_at']}",
            "",
            "## Summary",
            "",
            inc["summary"],
            "",
            "## Indicators",
            "",
        ]
        lines += [f"- `{i}`" for i in inc["indicators"]] or ["- none recorded"]
        lines += [
            "",
            "## Evidence",
            "",
            "| ID | Observed | Source | Confidence | Finding |",
            "|---|---|---|---|---|",
        ]
        for ev in inc["evidence"]:
            finding = ev["summary"].replace("|", "\\|").replace("\n", " ")
            ref = f" (ref {ev['reference']})" if ev["reference"] else ""
            lines.append(
                f"| {ev['id']} | {ev['observed_at'] or 'n/a'} | {ev['source_server']}.{ev['tool']}"
                f" | {ev['confidence']} | {finding}{ref} |"
            )
        if not inc["evidence"]:
            lines.append("| - | - | - | - | No evidence attached yet |")
        lines += ["", "## Response actions", ""]
        for ap in inc["approvals"]:
            decided = f" by {ap['decided_by']}" if ap["decided_by"] else ""
            lines.append(
                f"- {ap['id']}: {ap['action']} `{ap['target']}`: **{ap['status']}**{decided}."
                f" {ap['justification']}"
            )
        if not inc["approvals"]:
            lines.append("- No response actions requested.")
        lines += ["", "## Case notes", ""]
        lines += [f"- {n['created_at']} ({n['author']}): {n['note']}" for n in inc["notes"]]
        lines += [
            "",
            "## Limitations",
            "",
            "Generated from SentinelX's synthetic lab data. Evidence marked `observed` comes "
            "straight from a log record; `derived` was computed from records; `external` comes "
            "from (mock) threat intelligence; `hypothesis` is an interpretation that needs "
            "confirmation. SentinelX does not execute response actions.",
        ]
        return "\n".join(lines) + "\n"
