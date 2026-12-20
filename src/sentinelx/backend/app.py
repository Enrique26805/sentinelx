"""Create the FastAPI application.

`create_app()` is a *factory*: tests call it with their own settings (a
throwaway database), while `uvicorn` calls it with the real environment.
"""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from sentinelx import telemetry
from sentinelx.backend.api import access, alerts, cases, health, incidents, intel, investigations
from sentinelx.backend.config import Settings, get_settings
from sentinelx.backend.db import make_engine, make_session_factory
from sentinelx.backend.gateway import Gateway, LiveGateway
from sentinelx.backend.investigations import DEFAULT_RUNNERS, Runner, mark_interrupted
from sentinelx.backend.services import ConflictError, NotFoundError

API_PREFIX = "/api/v1"

DESCRIPTION = """
REST API for SentinelX, a learning project that investigates **synthetic**
security data. It stores alerts and incidents in PostgreSQL and serves the
dashboard. Nothing here connects to real systems or takes response actions.
"""


def create_app(
    settings: Settings | None = None,
    runners: dict[str, Runner] | None = None,
    gateway: Gateway | None = None,
) -> FastAPI:
    settings = settings or get_settings()
    # Install the tracing providers before the engine is created, so the
    # SQLAlchemy instrumentation sees it. A no-op when telemetry is off.
    tracing = settings.otel_enabled and telemetry.configure_telemetry(
        "sentinelx-api", instrument_libraries=True
    )
    engine = make_engine(settings.database_url)
    session_factory = make_session_factory(engine)
    gateway = gateway or LiveGateway()

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        # Investigations that were running when the API last stopped can never
        # finish; mark them failed so nobody waits on them forever.
        mark_interrupted(session_factory)
        yield
        await gateway.close()
        engine.dispose()

    app = FastAPI(
        title="SentinelX API", version="0.1.0", description=DESCRIPTION, lifespan=lifespan
    )
    app.state.settings = settings
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.runners = runners or DEFAULT_RUNNERS
    app.state.gateway = gateway

    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(settings.cors_origins),
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Turn service-layer errors into HTTP status codes in one place, so each
    # route does not need its own try/except.
    @app.exception_handler(NotFoundError)
    async def not_found(_: Request, error: NotFoundError) -> JSONResponse:
        return JSONResponse(status_code=status.HTTP_404_NOT_FOUND, content={"detail": str(error)})

    @app.exception_handler(ConflictError)
    async def conflict(_: Request, error: ConflictError) -> JSONResponse:
        return JSONResponse(status_code=status.HTTP_409_CONFLICT, content={"detail": str(error)})

    for module in (health, access, alerts, incidents, investigations, cases, intel):
        app.include_router(module.router, prefix=API_PREFIX)
    if tracing:
        telemetry.instrument_fastapi(app)
    return app
