from importlib.metadata import version

from fastapi import APIRouter
from sqlalchemy import text

from sentinelx.backend import schemas
from sentinelx.backend.api.deps import SessionDep

router = APIRouter(tags=["health"])


@router.get("/health", response_model=schemas.Health)
def health(session: SessionDep) -> schemas.Health:
    """Report whether the API is running and can reach its database."""
    try:
        session.execute(text("SELECT 1"))
        database = "ok"
    except Exception:
        database = "unavailable"
    return schemas.Health(
        status="ok" if database == "ok" else "degraded",
        database=database,
        version=version("sentinelx"),
    )
