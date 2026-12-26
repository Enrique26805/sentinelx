"""API keys, roles and the audit log.

Authentication answers "who is calling?" (the API key). Authorisation answers
"may they do this?" (the key's role). Roles are ordered, and each includes the
ones before it:

  viewer  - read alerts, incidents, investigations, evidence
  analyst - also create and change them, and start investigations
  admin   - also decide approval requests, manage API keys, read the audit log

Keys are random 256-bit secrets. Only their SHA-256 hash is stored, so a copy
of the database does not reveal usable keys. (A slow password hash such as
bcrypt is for human passwords, which are guessable; a random 256-bit key is
not, so a fast hash is enough.)
"""

import hashlib
import hmac
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from typing import Annotated, Any

from fastapi import Depends, HTTPException, Request, Security, status
from fastapi.security import APIKeyHeader
from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinelx.backend.api.deps import SessionDep
from sentinelx.backend.db import utcnow
from sentinelx.backend.models import ROLES, ApiKey, AuditEvent

KEY_PREFIX = "sx_"
api_key_header = APIKeyHeader(
    name="X-API-Key",
    auto_error=False,
    description="An API key created with `python -m sentinelx.backend create-key`.",
)


@dataclass(frozen=True)
class Principal:
    """The caller of the current request."""

    name: str
    role: str
    key_id: int | None = None

    @property
    def authenticated(self) -> bool:
        return self.key_id is not None


ANONYMOUS = Principal(name="anonymous", role="analyst")


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def generate_key() -> str:
    return KEY_PREFIX + secrets.token_urlsafe(32)


def create_api_key(session: Session, name: str, role: str) -> tuple[ApiKey, str]:
    """Create a key and return it with its secret, which is shown only this once."""
    if role not in ROLES:
        raise ValueError(f"role must be one of: {', '.join(ROLES)}")
    secret = generate_key()
    row = ApiKey(name=name, role=role, prefix=secret[:10], key_hash=hash_key(secret))
    session.add(row)
    session.commit()
    return row, secret


def _lookup(session: Session, presented: str) -> ApiKey | None:
    digest = hash_key(presented)
    row = session.scalar(select(ApiKey).where(ApiKey.key_hash == digest))
    # compare_digest takes the same time whether or not the strings match,
    # so response timing does not leak how much of a hash was right.
    if row is None or not hmac.compare_digest(row.key_hash, digest) or row.revoked_at:
        return None
    return row


def _authenticate(request: Request, session: Session, presented: str | None) -> Principal:
    if presented:
        row = _lookup(session, presented)
        if row is None:
            raise HTTPException(
                status.HTTP_401_UNAUTHORIZED,
                "Invalid or revoked API key.",
                headers={"WWW-Authenticate": "APIKey"},
            )
        row.last_used_at = utcnow()
        session.commit()
        return Principal(name=row.name, role=row.role, key_id=row.id)
    if request.app.state.settings.auth_required:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "An API key is required (X-API-Key header).",
            headers={"WWW-Authenticate": "APIKey"},
        )
    return ANONYMOUS


def get_principal(
    request: Request,
    session: SessionDep,
    header_key: Annotated[str | None, Security(api_key_header)] = None,
) -> Principal:
    """Identify the caller from the X-API-Key header only."""
    return _authenticate(request, session, header_key)


def get_stream_principal(
    request: Request,
    session: SessionDep,
    header_key: Annotated[str | None, Security(api_key_header)] = None,
) -> Principal:
    """Like get_principal, but also accept the key as ?api_key=.

    Only for the live event stream: browsers' EventSource cannot send headers.
    Query strings can end up in logs, so every other route ignores them.
    """
    return _authenticate(request, session, header_key or request.query_params.get("api_key"))


def require(role: str, identify: Callable[..., Principal] = get_principal):
    """Build a dependency that allows only callers with at least `role`.

    `identify` is the dependency that works out who is calling.
    """
    minimum = ROLES.index(role)

    def check(principal: Annotated[Principal, Depends(identify)]) -> Principal:
        if role == "admin" and not principal.authenticated:
            raise HTTPException(
                status.HTTP_401_UNAUTHORIZED,
                "This action needs an admin API key.",
                headers={"WWW-Authenticate": "APIKey"},
            )
        if ROLES.index(principal.role) < minimum:
            raise HTTPException(
                status.HTTP_403_FORBIDDEN, f"This action needs the {role} role or higher."
            )
        return principal

    return check


def still_valid(session: Session, principal: Principal) -> bool:
    """Whether the caller's key still works, for connections that stay open."""
    if principal.key_id is None:
        return True  # no key was needed
    row = session.get(ApiKey, principal.key_id)
    return row is not None and row.revoked_at is None


Viewer = Annotated[Principal, Depends(require("viewer"))]
Analyst = Annotated[Principal, Depends(require("analyst"))]
Admin = Annotated[Principal, Depends(require("admin"))]


def audit(
    session: Session,
    principal: Principal,
    action: str,
    target: str,
    detail: dict[str, Any] | None = None,
) -> None:
    """Append one record to the audit log and commit it."""
    session.add(
        AuditEvent(
            actor=principal.name,
            role=principal.role,
            action=action,
            target=target[:128],
            detail=detail or {},
        )
    )
    session.commit()
