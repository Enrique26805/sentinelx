from typing import Annotated

from fastapi import APIRouter, Query, status

from sentinelx.backend import schemas, services
from sentinelx.backend.api.deps import SessionDep
from sentinelx.backend.auth import Analyst, Viewer, audit
from sentinelx.backend.validation import Offset, PathId

router = APIRouter(prefix="/incidents", tags=["incidents"])


@router.get("", response_model=schemas.IncidentPage)
def list_incidents(
    _: Viewer,
    session: SessionDep,
    status_filter: Annotated[schemas.IncidentStatus | None, Query(alias="status")] = None,
    severity: schemas.Severity | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Offset = 0,
) -> schemas.IncidentPage:
    """List incidents, most recently updated first."""
    items, total = services.list_incidents(
        session, status=status_filter, severity=severity, limit=limit, offset=offset
    )
    return schemas.IncidentPage(items=items, total=total, limit=limit, offset=offset)


@router.post("", response_model=schemas.IncidentRead, status_code=status.HTTP_201_CREATED)
def create_incident(
    principal: Analyst, session: SessionDep, body: schemas.IncidentCreate
) -> schemas.IncidentRead:
    """Open an incident, optionally grouping existing alerts into it."""
    incident = services.create_incident(session, body)
    audit(session, principal, "incident.create", f"incident {incident.id}", body.model_dump())
    return schemas.IncidentRead.model_validate(incident)


@router.get("/{incident_id}", response_model=schemas.IncidentRead)
def get_incident(_: Viewer, session: SessionDep, incident_id: PathId) -> schemas.IncidentRead:
    return schemas.IncidentRead.model_validate(services.get_incident(session, incident_id))


@router.patch("/{incident_id}", response_model=schemas.IncidentRead)
def update_incident(
    principal: Analyst, session: SessionDep, incident_id: PathId, body: schemas.IncidentUpdate
) -> schemas.IncidentRead:
    """Change title, description, severity or status; changes are logged as notes."""
    incident = services.update_incident(session, incident_id, body)
    audit(
        session,
        principal,
        "incident.update",
        f"incident {incident_id}",
        body.model_dump(exclude_none=True),
    )
    return schemas.IncidentRead.model_validate(incident)


@router.post("/{incident_id}/alerts", response_model=schemas.IncidentRead)
def link_alerts(
    principal: Analyst, session: SessionDep, incident_id: PathId, body: schemas.IncidentAlertLink
) -> schemas.IncidentRead:
    incident = services.link_alerts(session, incident_id, body.alert_ids)
    audit(session, principal, "incident.link_alerts", f"incident {incident_id}", body.model_dump())
    return schemas.IncidentRead.model_validate(incident)


@router.post(
    "/{incident_id}/notes", response_model=schemas.NoteRead, status_code=status.HTTP_201_CREATED
)
def add_note(
    principal: Analyst, session: SessionDep, incident_id: PathId, body: schemas.NoteCreate
) -> schemas.NoteRead:
    note = services.add_note(session, incident_id, body.message, author=principal.name)
    audit(session, principal, "incident.note", f"incident {incident_id}")
    return schemas.NoteRead.model_validate(note)


@router.get("/{incident_id}/timeline", response_model=schemas.Timeline)
def get_timeline(_: Viewer, session: SessionDep, incident_id: PathId) -> schemas.Timeline:
    """Everything that happened in the incident, oldest first."""
    return services.build_timeline(session, incident_id)
