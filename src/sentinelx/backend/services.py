"""Business logic, kept apart from HTTP so it can be tested and reused directly.

The API routers only translate HTTP into calls to these functions and back.
"""

import hashlib
import logging
from datetime import datetime
from pathlib import Path
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from sentinelx.backend import schemas
from sentinelx.backend.models import Alert, Incident, IncidentNote, Investigation, severity_rank

logger = logging.getLogger(__name__)


class NotFoundError(LookupError):
    """Raised when a requested row does not exist."""


class ConflictError(ValueError):
    """Raised when a request would break a rule, such as a duplicate alert."""


def alert_fingerprint(rule: str, src_ip: str | None, first_seen: datetime) -> str:
    """Identify an alert by what it detected, so re-imports are idempotent."""
    key = f"{rule}|{src_ip or ''}|{first_seen.isoformat()}"
    return hashlib.sha256(key.encode()).hexdigest()


def _parse_timestamp(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


# --- Alerts -----------------------------------------------------------------


def create_alert(session: Session, data: schemas.AlertCreate) -> Alert:
    src_ip = str(data.src_ip) if data.src_ip is not None else None
    fingerprint = alert_fingerprint(data.rule, src_ip, data.first_seen)
    if session.scalar(select(Alert.id).where(Alert.fingerprint == fingerprint)) is not None:
        raise ConflictError("An alert for this rule, source IP and start time already exists.")
    if data.last_seen < data.first_seen:
        raise ConflictError("last_seen must not be earlier than first_seen.")

    alert = Alert(
        fingerprint=fingerprint,
        rule=data.rule,
        source=data.source,
        severity=data.severity,
        src_ip=src_ip,
        users=data.users,
        first_seen=data.first_seen,
        last_seen=data.last_seen,
        techniques=[t.model_dump() for t in data.techniques],
        event_ids=data.event_ids,
        summary=data.summary,
        details=data.details,
        raw=data.model_dump(mode="json"),
    )
    session.add(alert)
    session.commit()
    return alert


def import_detection_alerts(session: Session, siem_dir: Path) -> schemas.AlertImportResult:
    """Run SentinelX's detection rules over the synthetic logs and store new alerts."""
    from sentinelx.detections.rules import run_all_rules
    from sentinelx.log_records import read_records, usable_login

    events_file = siem_dir / "auth_events.jsonl"
    events, damaged = read_records(events_file, usable_login)
    if damaged:
        logger.warning("Alert import skipped %d damaged record(s) in %s", damaged, events_file.name)

    created: list[Alert] = []
    skipped = 0
    for detection in run_all_rules(events):
        raw: dict[str, Any] = detection.to_dict()
        first_seen = _parse_timestamp(raw["first_seen"])
        fingerprint = alert_fingerprint(raw["rule"], raw["src_ip"], first_seen)
        if session.scalar(select(Alert.id).where(Alert.fingerprint == fingerprint)) is not None:
            skipped += 1
            continue
        details = dict(raw.get("details") or {})
        details["failure_count"] = raw["failure_count"]
        details["success_after_failures"] = raw["success_after_failures"]
        alert = Alert(
            fingerprint=fingerprint,
            rule=raw["rule"],
            source="detections",
            severity=raw["severity"],
            src_ip=raw["src_ip"],
            users=raw["users"],
            first_seen=first_seen,
            last_seen=_parse_timestamp(raw["last_seen"]),
            techniques=raw["techniques"],
            event_ids=raw["event_ids"],
            summary=raw["summary"],
            details=details,
            raw=raw,
        )
        session.add(alert)
        created.append(alert)
    session.commit()
    return schemas.AlertImportResult(
        events_scanned=len(events),
        created=len(created),
        skipped_duplicates=skipped,
        alert_ids=[alert.id for alert in created],
    )


def get_alert(session: Session, alert_id: int) -> Alert:
    alert = session.get(Alert, alert_id)
    if alert is None:
        raise NotFoundError(f"Alert {alert_id} not found.")
    return alert


def list_alerts(
    session: Session,
    *,
    severity: str | None = None,
    status: str | None = None,
    src_ip: str | None = None,
    incident_id: int | None = None,
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[Alert], int]:
    query = select(Alert)
    if severity is not None:
        query = query.where(Alert.severity == severity)
    if status is not None:
        query = query.where(Alert.status == status)
    if src_ip is not None:
        query = query.where(Alert.src_ip == src_ip)
    if incident_id is not None:
        query = query.where(Alert.incident_id == incident_id)
    total = session.scalar(select(func.count()).select_from(query.subquery())) or 0
    rows = session.scalars(
        query.order_by(Alert.first_seen.desc(), Alert.id.desc()).limit(limit).offset(offset)
    ).all()
    return list(rows), total


def update_alert(session: Session, alert_id: int, data: schemas.AlertUpdate) -> Alert:
    alert = get_alert(session, alert_id)
    alert.status = data.status
    session.commit()
    return alert


# --- Incidents --------------------------------------------------------------


def _load_alerts(session: Session, alert_ids: list[int]) -> list[Alert]:
    alerts = list(session.scalars(select(Alert).where(Alert.id.in_(alert_ids))).all())
    missing = set(alert_ids) - {alert.id for alert in alerts}
    if missing:
        raise NotFoundError(f"Alerts not found: {sorted(missing)}")
    return alerts


def _link_alerts(session: Session, incident: Incident, alerts: list[Alert]) -> None:
    for alert in alerts:
        if alert.incident is not None and alert.incident is not incident:
            raise ConflictError(
                f"Alert {alert.id} already belongs to incident {alert.incident_id}."
            )
    for alert in alerts:
        if alert.incident is incident:
            continue
        alert.incident = incident
        if alert.status == "new":
            alert.status = "triaged"
        session.add(
            IncidentNote(
                incident=incident,
                kind="alert_linked",
                message=f"Linked alert {alert.id}: {alert.summary}",
                data={"alert_id": alert.id},
            )
        )


def create_incident(session: Session, data: schemas.IncidentCreate) -> Incident:
    alerts = _load_alerts(session, data.alert_ids) if data.alert_ids else []
    severity = data.severity
    if severity is None:
        severity = max((a.severity for a in alerts), key=severity_rank, default="medium")
    incident = Incident(title=data.title, description=data.description, severity=severity)
    session.add(incident)
    session.add(IncidentNote(incident=incident, kind="created", message="Incident opened."))
    _link_alerts(session, incident, alerts)
    session.commit()
    return incident


def get_incident(session: Session, incident_id: int) -> Incident:
    incident = session.get(Incident, incident_id)
    if incident is None:
        raise NotFoundError(f"Incident {incident_id} not found.")
    return incident


def list_incidents(
    session: Session,
    *,
    status: str | None = None,
    severity: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[schemas.IncidentSummary], int]:
    alert_count = (
        select(func.count(Alert.id)).where(Alert.incident_id == Incident.id).scalar_subquery()
    )
    query = select(Incident, alert_count.label("alert_count"))
    count_query = select(func.count(Incident.id))
    if status is not None:
        query = query.where(Incident.status == status)
        count_query = count_query.where(Incident.status == status)
    if severity is not None:
        query = query.where(Incident.severity == severity)
        count_query = count_query.where(Incident.severity == severity)
    total = session.scalar(count_query) or 0
    rows = session.execute(
        query.order_by(Incident.updated_at.desc(), Incident.id.desc()).limit(limit).offset(offset)
    ).all()
    items = [
        schemas.IncidentSummary(
            id=incident.id,
            title=incident.title,
            severity=incident.severity,
            status=incident.status,
            case_ref=incident.case_ref,
            created_at=incident.created_at,
            updated_at=incident.updated_at,
            alert_count=count,
        )
        for incident, count in rows
    ]
    return items, total


def update_incident(session: Session, incident_id: int, data: schemas.IncidentUpdate) -> Incident:
    incident = get_incident(session, incident_id)
    if data.title is not None:
        incident.title = data.title
    if data.description is not None:
        incident.description = data.description
    if data.severity is not None and data.severity != incident.severity:
        session.add(
            IncidentNote(
                incident=incident,
                kind="severity_change",
                message=f"Severity changed from {incident.severity} to {data.severity}.",
                data={"from": incident.severity, "to": data.severity},
            )
        )
        incident.severity = data.severity
    if data.status is not None and data.status != incident.status:
        session.add(
            IncidentNote(
                incident=incident,
                kind="status_change",
                message=f"Status changed from {incident.status} to {data.status}.",
                data={"from": incident.status, "to": data.status},
            )
        )
        incident.status = data.status
    session.commit()
    return incident


def link_alerts(session: Session, incident_id: int, alert_ids: list[int]) -> Incident:
    incident = get_incident(session, incident_id)
    _link_alerts(session, incident, _load_alerts(session, alert_ids))
    session.commit()
    return incident


def add_note(
    session: Session, incident_id: int, message: str, author: str = "analyst"
) -> IncidentNote:
    incident = get_incident(session, incident_id)
    note = IncidentNote(incident=incident, kind="comment", message=message, data={"author": author})
    session.add(note)
    session.commit()
    return note


def _attack_events(session: Session, incident_id: int) -> list[schemas.TimelineEntry]:
    """What happened on the systems, as reconstructed by the investigation engine.

    The same log event can appear in several investigations; keep it once.
    """
    seen: set[tuple[str, str]] = set()
    entries: list[schemas.TimelineEntry] = []
    for investigation in session.scalars(
        select(Investigation)
        .where(Investigation.incident_id == incident_id, Investigation.status == "completed")
        .order_by(Investigation.id)
    ).all():
        for event in (investigation.report or {}).get("timeline") or []:
            key = (event.get("timestamp", ""), event.get("description", ""))
            timestamp = _parse_optional(event.get("timestamp"))
            if key in seen or timestamp is None:
                continue
            seen.add(key)
            title = event.get("description", "")
            if event.get("technique"):
                title = f"{title} ({event['technique']})"
            entries.append(
                schemas.TimelineEntry(
                    timestamp=timestamp,
                    kind="event",
                    title=title,
                    detail=", ".join(event.get("record_ids") or [])[:500],
                    source=event.get("source", "engine"),
                    ref_type="investigation",
                    ref_id=investigation.id,
                )
            )
    return entries


def _parse_optional(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = _parse_timestamp(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else None


def build_timeline(session: Session, incident_id: int) -> schemas.Timeline:
    """Merge everything that happened in an incident into one time-ordered list."""
    incident = get_incident(session, incident_id)
    entries: list[schemas.TimelineEntry] = []
    for alert in incident.alerts:
        entries.append(
            schemas.TimelineEntry(
                timestamp=alert.first_seen,
                kind="alert",
                title=f"{alert.rule} alert ({alert.severity})",
                detail=alert.summary,
                source=alert.source,
                ref_type="alert",
                ref_id=alert.id,
            )
        )
    for note in incident.notes:
        entries.append(
            schemas.TimelineEntry(
                timestamp=note.created_at,
                kind="note",
                title=note.kind.replace("_", " "),
                detail=note.message,
                source="analyst" if note.kind == "comment" else "sentinelx",
                ref_type="note",
                ref_id=note.id,
            )
        )
    for investigation in session.scalars(
        select(Investigation).where(Investigation.incident_id == incident.id)
    ).all():
        if investigation.finished_at is not None:
            entries.append(
                schemas.TimelineEntry(
                    timestamp=investigation.finished_at,
                    kind="investigation",
                    title=f"Investigation {investigation.id} {investigation.status}",
                    detail=(investigation.report or {}).get("summary") or investigation.error or "",
                    source=f"{investigation.mode} runner",
                    ref_type="investigation",
                    ref_id=investigation.id,
                )
            )
        for item in investigation.evidence:
            entries.append(
                schemas.TimelineEntry(
                    # When it happened in the logs if known, otherwise when we found it.
                    timestamp=item.observed_at or item.collected_at,
                    kind="evidence",
                    title=f"{item.confidence} evidence from {item.source_server}",
                    detail=item.summary,
                    source=f"{item.source_server}.{item.tool}",
                    ref_type="evidence",
                    ref_id=item.id,
                )
            )
    entries.extend(_attack_events(session, incident.id))
    entries.sort(key=lambda entry: (entry.timestamp, entry.kind, entry.ref_id))
    return schemas.Timeline(incident_id=incident.id, entries=entries)
