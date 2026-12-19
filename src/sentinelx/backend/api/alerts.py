from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, Request, status

from sentinelx.backend import schemas, services
from sentinelx.backend.api.deps import SessionDep
from sentinelx.config import GENERATE_HINT

router = APIRouter(prefix="/alerts", tags=["alerts"])


@router.get("", response_model=schemas.AlertPage)
def list_alerts(
    session: SessionDep,
    severity: schemas.Severity | None = None,
    status_filter: Annotated[schemas.AlertStatus | None, Query(alias="status")] = None,
    src_ip: str | None = None,
    incident_id: int | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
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
def create_alert(session: SessionDep, body: schemas.AlertCreate) -> schemas.AlertRead:
    """Store one alert sent by another component (for example the anomaly detector)."""
    return schemas.AlertRead.model_validate(services.create_alert(session, body))


@router.post("/import", response_model=schemas.AlertImportResult)
def import_alerts(session: SessionDep, request: Request) -> schemas.AlertImportResult:
    """Run the detection rules over the synthetic SIEM logs and store any new alerts."""
    siem_dir = request.app.state.settings.siem_dir
    try:
        return services.import_detection_alerts(session, siem_dir)
    except FileNotFoundError as error:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Synthetic logs not found. Run: {GENERATE_HINT}",
        ) from error


@router.get("/{alert_id}", response_model=schemas.AlertRead)
def get_alert(session: SessionDep, alert_id: int) -> schemas.AlertRead:
    return schemas.AlertRead.model_validate(services.get_alert(session, alert_id))


@router.patch("/{alert_id}", response_model=schemas.AlertRead)
def update_alert(
    session: SessionDep, alert_id: int, body: schemas.AlertUpdate
) -> schemas.AlertRead:
    return schemas.AlertRead.model_validate(services.update_alert(session, alert_id, body))
