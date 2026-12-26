"""Backend settings, read from environment variables.

Settings live in the environment (not in code) so the same code can run on a
laptop with SQLite, in Docker Compose with PostgreSQL, and in CI, without edits.
"""

import os
from dataclasses import dataclass
from pathlib import Path

from sentinelx.config import PROJECT_ROOT, data_path
from sentinelx.telemetry import is_enabled

__all__ = ["PROJECT_ROOT", "Settings", "get_settings"]

DEFAULT_ALLOWED_HOSTS = ("localhost", "127.0.0.1", "[::1]", "backend")


def _split(value: str) -> tuple[str, ...]:
    return tuple(item.strip() for item in value.split(",") if item.strip())


@dataclass(frozen=True)
class Settings:
    # SQLAlchemy URL. Without SENTINELX_DATABASE_URL a local SQLite file in the
    # data folder is used. For PostgreSQL use, for example:
    #   postgresql+psycopg://sentinelx:sentinelx@localhost:5432/sentinelx
    database_url: str
    # Folder that holds the synthetic SIEM logs used by the alert import.
    siem_dir: Path
    # Comma-separated browser origins allowed to call the API (the dashboard).
    cors_origins: tuple[str, ...]
    # Names this API answers to (the Host header, without the port). Any other
    # name is refused, see guard.py. "backend" is the API's name in Docker Compose.
    allowed_hosts: tuple[str, ...] = DEFAULT_ALLOWED_HOSTS
    # When true, every request needs an API key. When false (local default),
    # requests without a key act as an analyst; admin actions such as
    # approval decisions always need an admin key.
    auth_required: bool = False
    # Investigations are expensive (they start five MCP servers), so cap how
    # many can be queued or running at once.
    max_active_investigations: int = 3
    # OpenTelemetry tracing and metrics (see sentinelx/telemetry.py). Off by
    # default; SENTINELX_OTEL_ENABLED=true turns it on.
    otel_enabled: bool = False


def get_settings() -> Settings:
    return Settings(
        database_url=os.environ.get(
            "SENTINELX_DATABASE_URL", f"sqlite:///{data_path('backend', 'sentinelx.db')}"
        ),
        siem_dir=data_path("siem"),
        cors_origins=_split(os.environ.get("SENTINELX_CORS_ORIGINS", "http://localhost:3000")),
        allowed_hosts=_split(os.environ.get("SENTINELX_ALLOWED_HOSTS", ""))
        or DEFAULT_ALLOWED_HOSTS,
        auth_required=os.environ.get("SENTINELX_AUTH_REQUIRED", "").lower() in ("1", "true", "yes"),
        max_active_investigations=int(os.environ.get("SENTINELX_MAX_ACTIVE_INVESTIGATIONS", "3")),
        otel_enabled=is_enabled(),
    )
