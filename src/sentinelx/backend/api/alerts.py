from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, Request, status

from sentinelx.backend import schemas, services
from sentinelx.backend.api.deps import SessionDep
from sentinelx.backend.auth import Analyst, Viewer, audit
from sentinelx.backend.validation import CleanText, Offset, PathId, QueryId
from sentinelx.config import GENERATE_HINT

router = APIRouter(prefix="/alerts", tags=["alerts"])


@router.get("", response_model=schemas.AlertPage)
def list_alerts(
    _: Viewer,
    session: SessionDep,
    severity: schemas.Severity | None = None,
    status_filter: Annotated[schemas.AlertStatus | None, Query(alias="status")] = None,
    src_ip: CleanText | None = None,
    incident_id: QueryId | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Offset = 0,
) -> schemas.AlertPage:
    """List alerts, newest first, with optional filters."""
    items, total = services.list_alerts(
        session,
        severity=severity,
        status=status_filter,
        src_ip=src_ip,
        incident_id=incident_id,
        limit=limit,
        offset=offset,
    )
    return schemas.AlertPage(
        items=[schemas.AlertRead.model_validate(a) for a in items],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.post("", response_model=schemas.AlertRead, status_code=status.HTTP_201_CREATED)
def create_alert(
    principal: Analyst, session: SessionDep, body: schemas.AlertCreate
) -> schemas.AlertRead:
    """Store one alert sent by another component (for example the anomaly detector)."""
    alert = services.create_alert(session, body)
    audit(session, principal, "alert.create", f"alert {alert.id}", {"rule": alert.rule})
    return schemas.AlertRead.model_validate(alert)


@router.post("/import", response_model=schemas.AlertImportResult)
def import_alerts(
    principal: Analyst, session: SessionDep, request: Request
) -> schemas.AlertImportResult:
    """Run the detection rules over the synthetic SIEM logs and store any new alerts."""
    siem_dir = request.app.state.settings.siem_dir
    try:
        result = services.import_detection_alerts(session, siem_dir)
        audit(session, principal, "alert.import", "detections", {"created": result.created})
        return result
    except FileNotFoundError as error:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Synthetic logs not found. Run: {GENERATE_HINT}",
        ) from error


@router.get("/{alert_id}", response_model=schemas.AlertRead)
def get_alert(_: Viewer, session: SessionDep, alert_id: PathId) -> schemas.AlertRead:
    return schemas.AlertRead.model_validate(services.get_alert(session, alert_id))


@router.patch("/{alert_id}", response_model=schemas.AlertRead)
def update_alert(
    principal: Analyst, session: SessionDep, alert_id: PathId, body: schemas.AlertUpdate
) -> schemas.AlertRead:
    alert = services.update_alert(session, alert_id, body)
    audit(session, principal, "alert.update", f"alert {alert_id}", body.model_dump())
    return schemas.AlertRead.model_validate(alert)
