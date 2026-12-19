from typing import Annotated

from fastapi import APIRouter, Query, status

from sentinelx.backend import schemas, services
from sentinelx.backend.api.deps import SessionDep

router = APIRouter(prefix="/incidents", tags=["incidents"])


@router.get("", response_model=schemas.IncidentPage)
def list_incidents(
    session: SessionDep,
    status_filter: Annotated[schemas.IncidentStatus | None, Query(alias="status")] = None,
    severity: schemas.Severity | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> schemas.IncidentPage:
    """List incidents, most recently updated first."""
    items, total = services.list_incidents(
        session, status=status_filter, severity=severity, limit=limit, offset=offset
    )
    return schemas.IncidentPage(items=items, total=total, limit=limit, offset=offset)


@router.post("", response_model=schemas.IncidentRead, status_code=status.HTTP_201_CREATED)
def create_incident(session: SessionDep, body: schemas.IncidentCreate) -> schemas.IncidentRead:
    """Open an incident, optionally grouping existing alerts into it."""
    return schemas.IncidentRead.model_validate(services.create_incident(session, body))


@router.get("/{incident_id}", response_model=schemas.IncidentRead)
def get_incident(session: SessionDep, incident_id: int) -> schemas.IncidentRead:
    return schemas.IncidentRead.model_validate(services.get_incident(session, incident_id))


@router.patch("/{incident_id}", response_model=schemas.IncidentRead)
def update_incident(
    session: SessionDep, incident_id: int, body: schemas.IncidentUpdate
) -> schemas.IncidentRead:
    """Change title, description, severity or status; changes are logged as notes."""
    return schemas.IncidentRead.model_validate(services.update_incident(session, incident_id, body))


@router.post("/{incident_id}/alerts", response_model=schemas.IncidentRead)
def link_alerts(
    session: SessionDep, incident_id: int, body: schemas.IncidentAlertLink
) -> schemas.IncidentRead:
    return schemas.IncidentRead.model_validate(
        services.link_alerts(session, incident_id, body.alert_ids)
    )


@router.post(
    "/{incident_id}/notes", response_model=schemas.NoteRead, status_code=status.HTTP_201_CREATED
)
def add_note(session: SessionDep, incident_id: int, body: schemas.NoteCreate) -> schemas.NoteRead:
    return schemas.NoteRead.model_validate(services.add_note(session, incident_id, body.message))


@router.get("/{incident_id}/timeline", response_model=schemas.Timeline)
def get_timeline(session: SessionDep, incident_id: int) -> schemas.Timeline:
    """Everything that happened in the incident, oldest first."""
    return services.build_timeline(session, incident_id)
