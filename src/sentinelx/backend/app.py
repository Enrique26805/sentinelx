"""Create the FastAPI application.

`create_app()` is a *factory*: tests call it with their own settings (a
throwaway database), while `uvicorn` calls it with the real environment.
"""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse

from sentinelx import telemetry
from sentinelx.backend.api import access, alerts, cases, health, incidents, intel, investigations
from sentinelx.backend.config import Settings, get_settings
from sentinelx.backend.db import make_engine, make_session_factory
from sentinelx.backend.gateway import Gateway, LiveGateway
from sentinelx.backend.guard import OriginCheckMiddleware
from sentinelx.backend.investigations import DEFAULT_RUNNERS, Runner, mark_interrupted
from sentinelx.backend.services import ConflictError, NotFoundError

API_PREFIX = "/api/v1"

DESCRIPTION = """
REST API for SentinelX, a learning project that investigates **synthetic**
security data. It stores alerts and incidents in PostgreSQL and serves the
dashboard. Nothing here connects to real systems or takes response actions.
"""


def _printable(value: str | int) -> str | int:
    if isinstance(value, str):
        return value.encode("utf-8", "backslashreplace").decode()
    return value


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
    # Investigations and live streams use the database from the server's event
    # loop, the one thread that also finishes every request. If they shared the
    # requests' connections, a burst could take them all: the loop would then
    # wait for a connection that only the loop itself can free. With their own
    # connections they never wait for a request.
    loop_engine = make_engine(settings.database_url)
    gateway = gateway or LiveGateway()

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        # Investigations that were running when the API last stopped can never
        # finish; mark them failed so nobody waits on them forever.
        mark_interrupted(session_factory)
        yield
        await gateway.close()
        engine.dispose()
        loop_engine.dispose()

    app = FastAPI(
        title="SentinelX API", version="0.1.0", description=DESCRIPTION, lifespan=lifespan
    )
    app.state.settings = settings
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.loop_session_factory = make_session_factory(loop_engine)
    app.state.runners = runners or DEFAULT_RUNNERS
    app.state.gateway = gateway

    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(settings.cors_origins),
        allow_methods=["*"],
        allow_headers=["*"],
    )
    # The middleware added last runs first: host check, origin check, then CORS.
    app.add_middleware(OriginCheckMiddleware, allowed_origins=settings.cors_origins)
    app.add_middleware(
        TrustedHostMiddleware, allowed_hosts=list(settings.allowed_hosts), www_redirect=False
    )

    @app.exception_handler(RequestValidationError)
    async def invalid_request(_: Request, error: RequestValidationError) -> JSONResponse:
        # FastAPI's default answer repeats the refused value. If that value is
        # NaN or broken text, writing the answer fails too and the 422 becomes a
        # 500. Say where the problem is and what is wrong, without the value.
        detail = [
            {
                "type": item["type"],
                "loc": [_printable(part) for part in item["loc"]],
                "msg": _printable(item["msg"]),
            }
            for item in error.errors()
        ]
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, content={"detail": detail}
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
