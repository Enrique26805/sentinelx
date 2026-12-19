"""Case files and approval requests from the Incident Response MCP server.

These routes *read through* to that server's case store instead of copying
it into PostgreSQL, so there is only one copy of each case. Backend incidents
point at a case with `case_ref`.

Approval decisions are made here and only here: an AI agent can *request* a
response action through MCP, but only a person with an admin API key can
approve or reject it, and SentinelX never executes the action either way.
"""

from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, status
from sqlalchemy import select

from sentinelx.backend import schemas
from sentinelx.backend.api.deps import SessionDep
from sentinelx.backend.auth import Admin, Viewer, audit
from sentinelx.backend.models import Incident, IncidentNote, Investigation
from sentinelx.incidents.store import IncidentStore

router = APIRouter(tags=["cases and approvals"])


def _store() -> IncidentStore:
    return IncidentStore()  # path comes from SENTINELX_DATA_DIR at call time


@router.get("/cases", response_model=list[schemas.CaseSummary])
def list_cases(
    _: Viewer,
    status_filter: Annotated[str | None, Query(alias="status")] = None,
) -> list[schemas.CaseSummary]:
    try:
        rows = _store().list_incidents(status_filter)
    except ValueError as error:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(error)) from error
    return [schemas.CaseSummary.model_validate(row) for row in rows]


@router.get("/cases/{case_id}", response_model=schemas.CaseRead)
def get_case(_: Viewer, case_id: str) -> schemas.CaseRead:
    try:
        return schemas.CaseRead.model_validate(_store().get_incident(case_id))
    except KeyError as error:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"Case {case_id} not found.") from error


def _with_investigation(session, approvals: list[dict]) -> list[schemas.Approval]:
    case_ids = {a["incident_id"] for a in approvals}
    by_case = (
        dict(
            session.execute(
                select(Investigation.case_ref, Investigation.id).where(
                    Investigation.case_ref.in_(case_ids)
                )
            ).all()
        )
        if case_ids
        else {}
    )
    return [
        schemas.Approval.model_validate({**a, "investigation_id": by_case.get(a["incident_id"])})
        for a in approvals
    ]


@router.get("/approvals", response_model=list[schemas.Approval])
def list_approvals(
    _: Viewer,
    session: SessionDep,
    status_filter: Annotated[schemas.ApprovalStatus | None, Query(alias="status")] = None,
) -> list[schemas.Approval]:
    """Approval requests across all cases, oldest first."""
    store = _store()
    approvals = [
        approval
        for case in store.list_incidents()
        for approval in store.get_incident(case["id"])["approvals"]
        if status_filter is None or approval["status"] == status_filter
    ]
    approvals.sort(key=lambda a: (a["requested_at"], a["id"]))
    return _with_investigation(session, approvals)


@router.post("/approvals/{approval_id}/decision", response_model=schemas.Approval)
def decide_approval(
    principal: Admin,
    session: SessionDep,
    approval_id: str,
    body: schemas.ApprovalDecision,
) -> schemas.Approval:
    """Approve or reject a requested response action. Nothing is executed."""
    store = _store()
    try:
        decided = store.decide_approval(
            approval_id,
            body.decision == "approved",
            decided_by=principal.name,
            note=body.note,
        )
    except KeyError as error:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"{approval_id} not found.") from error
    except ValueError as error:  # already decided
        raise HTTPException(status.HTTP_409_CONFLICT, str(error)) from error

    incident = session.scalar(select(Incident).where(Incident.case_ref == decided["incident_id"]))
    if incident is not None:
        session.add(
            IncidentNote(
                incident=incident,
                kind="approval_decision",
                message=(
                    f"{principal.name} {decided['status']} {decided['action']} on "
                    f"{decided['target']} ({approval_id}). No action was executed by SentinelX."
                ),
                data={"approval_id": approval_id, "status": decided["status"]},
            )
        )
    audit(
        session,
        principal,
        "approval.decide",
        approval_id,
        {"decision": body.decision, "action": decided["action"], "target": decided["target"]},
    )
    return _with_investigation(session, [decided])[0]
