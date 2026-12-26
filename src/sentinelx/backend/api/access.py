"""Who am I, API key management and the audit log."""

from typing import Annotated

from fastapi import APIRouter, Query, Request, status
from sqlalchemy import func, select

from sentinelx.backend import schemas
from sentinelx.backend.api.deps import SessionDep
from sentinelx.backend.auth import Admin, Viewer, audit, create_api_key
from sentinelx.backend.db import utcnow
from sentinelx.backend.models import ApiKey, AuditEvent
from sentinelx.backend.services import NotFoundError
from sentinelx.backend.validation import CleanText, Offset, PathId

router = APIRouter(tags=["access"])


@router.get("/me", response_model=schemas.WhoAmI)
def whoami(principal: Viewer, request: Request) -> schemas.WhoAmI:
    """Who the API thinks you are, so the dashboard can show or hide admin actions."""
    return schemas.WhoAmI(
        name=principal.name,
        role=principal.role,
        authenticated=principal.authenticated,
        auth_required=request.app.state.settings.auth_required,
    )


@router.get("/api-keys", response_model=list[schemas.ApiKeyRead])
def list_keys(_: Admin, session: SessionDep) -> list[schemas.ApiKeyRead]:
    rows = session.scalars(select(ApiKey).order_by(ApiKey.id)).all()
    return [schemas.ApiKeyRead.model_validate(r) for r in rows]


@router.post("/api-keys", response_model=schemas.ApiKeyCreated, status_code=status.HTTP_201_CREATED)
def create_key(
    principal: Admin, session: SessionDep, body: schemas.ApiKeyCreate
) -> schemas.ApiKeyCreated:
    row, secret = create_api_key(session, body.name, body.role)
    audit(
        session, principal, "api_key.create", f"key {row.id}", {"name": row.name, "role": row.role}
    )
    return schemas.ApiKeyCreated(**schemas.ApiKeyRead.model_validate(row).model_dump(), key=secret)


@router.delete("/api-keys/{key_id}", response_model=schemas.ApiKeyRead)
def revoke_key(principal: Admin, session: SessionDep, key_id: PathId) -> schemas.ApiKeyRead:
    """Revoke a key. It stays listed (for the audit trail) but stops working."""
    row = session.get(ApiKey, key_id)
    if row is None:
        raise NotFoundError(f"API key {key_id} not found.")
    if row.revoked_at is None:
        row.revoked_at = utcnow()
        audit(session, principal, "api_key.revoke", f"key {row.id}", {"name": row.name})
    return schemas.ApiKeyRead.model_validate(row)


@router.get("/audit", response_model=schemas.AuditPage)
def list_audit(
    _: Admin,
    session: SessionDep,
    action: CleanText | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Offset = 0,
) -> schemas.AuditPage:
    """Who changed what through the API, newest first."""
    query = select(AuditEvent)
    if action is not None:
        query = query.where(AuditEvent.action == action)
    total = session.scalar(select(func.count()).select_from(query.subquery())) or 0
    rows = session.scalars(query.order_by(AuditEvent.id.desc()).limit(limit).offset(offset)).all()
    return schemas.AuditPage(
        items=[schemas.AuditEventRead.model_validate(r) for r in rows],
        total=total,
        limit=limit,
        offset=offset,
    )
