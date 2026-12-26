import asyncio
import json
from collections.abc import AsyncIterator
from typing import Annotated

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request, status
from fastapi.responses import StreamingResponse

from sentinelx.backend import investigations, schemas
from sentinelx.backend.api.deps import SessionDep
from sentinelx.backend.auth import (
    Analyst,
    Principal,
    Viewer,
    audit,
    get_stream_principal,
    require,
    still_valid,
)
from sentinelx.backend.validation import Offset, PathId, QueryId

router = APIRouter(prefix="/investigations", tags=["investigations"])

# Like Viewer, but the key may also be in the URL (see get_stream_principal).
StreamViewer = Annotated[Principal, Depends(require("viewer", get_stream_principal))]

TERMINAL = {"completed", "failed"}
POLL_SECONDS = 0.5


@router.post("", response_model=schemas.InvestigationRead, status_code=status.HTTP_202_ACCEPTED)
def start_investigation(
    principal: Analyst,
    session: SessionDep,
    request: Request,
    background: BackgroundTasks,
    body: schemas.InvestigationCreate,
) -> schemas.InvestigationRead:
    """Queue an investigation and run it in the background.

    `202 Accepted` means "received, not finished". Follow progress with
    `GET /investigations/{id}/events` or poll `GET /investigations/{id}`.
    """
    limit = request.app.state.settings.max_active_investigations
    try:
        investigation = investigations.create_investigation(session, body, max_active=limit)
    except investigations.LimitReachedError as error:
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            f"{limit} investigations are already queued or running; try again shortly.",
            headers={"Retry-After": "10"},
        ) from error
    audit(
        session,
        principal,
        "investigation.start",
        f"investigation {investigation.id}",
        body.model_dump(mode="json"),
    )
    background.add_task(
        investigations.execute_investigation,
        request.app.state.loop_session_factory,
        request.app.state.runners,
        investigation.id,
    )
    return schemas.InvestigationRead.model_validate(investigation)


@router.get("", response_model=schemas.InvestigationPage)
def list_investigations(
    _: Viewer,
    session: SessionDep,
    status_filter: Annotated[schemas.InvestigationStatus | None, Query(alias="status")] = None,
    incident_id: QueryId | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Offset = 0,
) -> schemas.InvestigationPage:
    items, total = investigations.list_investigations(
        session, status=status_filter, incident_id=incident_id, limit=limit, offset=offset
    )
    return schemas.InvestigationPage(
        items=[schemas.InvestigationSummary.model_validate(i) for i in items],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/{investigation_id}", response_model=schemas.InvestigationRead)
def get_investigation(
    _: Viewer, session: SessionDep, investigation_id: PathId
) -> schemas.InvestigationRead:
    """The investigation with its steps, evidence and (when finished) report."""
    return schemas.InvestigationRead.model_validate(
        investigations.get_investigation(session, investigation_id)
    )


@router.get("/{investigation_id}/evidence", response_model=list[schemas.EvidenceRead])
def list_evidence(
    _: Viewer, session: SessionDep, investigation_id: PathId
) -> list[schemas.EvidenceRead]:
    investigation = investigations.get_investigation(session, investigation_id)
    return [schemas.EvidenceRead.model_validate(e) for e in investigation.evidence]


def _sse(event: str, data: dict) -> str:
    return f"event: {event}\ndata: {json.dumps(data, default=str)}\n\n"


@router.get(
    "/{investigation_id}/events",
    response_class=StreamingResponse,
    responses={
        200: {
            "description": (
                "A Server-Sent Events stream. Event types: `step` (StepRead), "
                "`evidence` (EvidenceRead), `status` ({status}) and finally `end` "
                "(InvestigationSummary). Lines starting with ':' are keep-alives. "
                "Browsers' EventSource cannot send headers, so this endpoint also "
                "accepts the API key as an `api_key` query parameter. The stream "
                "closes without an `end` event if that key is revoked."
            ),
            "content": {"text/event-stream": {"schema": {"type": "string"}}},
        }
    },
)
async def stream_events(
    principal: StreamViewer, request: Request, investigation_id: PathId
) -> StreamingResponse:
    """Stream the investigation's progress live, then close when it finishes.

    Server-Sent Events (SSE) is a simple one-way stream over ordinary HTTP:
    the browser's EventSource keeps the connection open and receives events.
    """
    factory = request.app.state.loop_session_factory
    # Fail fast with a 404 before starting the stream.
    with factory() as session:
        investigations.get_investigation(session, investigation_id)

    async def generate() -> AsyncIterator[str]:
        last_step = 0
        last_evidence = 0
        last_status = None
        idle_polls = 0
        while True:
            with factory() as session:
                # The key was checked when the stream opened, which may be
                # minutes ago. Check again before sending anything more.
                if not still_valid(session, principal):
                    return
                steps, evidence, investigation = investigations.iter_new_activity(
                    session, investigation_id, last_step, last_evidence
                )
                current_status = investigation.status
                summary = schemas.InvestigationSummary.model_validate(investigation)
                step_models = [schemas.StepRead.model_validate(s) for s in steps]
                evidence_models = [schemas.EvidenceRead.model_validate(e) for e in evidence]
            for step in step_models:
                yield _sse("step", step.model_dump(mode="json"))
                last_step = step.seq
            for item in evidence_models:
                yield _sse("evidence", item.model_dump(mode="json"))
                last_evidence = item.id
            if current_status != last_status:
                yield _sse("status", {"status": current_status})
                last_status = current_status
            if current_status in TERMINAL:
                yield _sse("end", summary.model_dump(mode="json"))
                return
            if await request.is_disconnected():
                return
            idle_polls = 0 if (step_models or evidence_models) else idle_polls + 1
            if idle_polls and idle_polls % 30 == 0:
                yield ": keep-alive\n\n"
            await asyncio.sleep(POLL_SECONDS)

    return StreamingResponse(
        generate(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )
