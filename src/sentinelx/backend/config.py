"""Backend settings, read from environment variables.

Settings live in the environment (not in code) so the same code can run on a
laptop with SQLite, in Docker Compose with PostgreSQL, and in CI, without edits.
"""

import os
from dataclasses import dataclass
from pathlib import Path

from sentinelx.config import PROJECT_ROOT, data_path

__all__ = ["PROJECT_ROOT", "Settings", "get_settings"]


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


def get_settings() -> Settings:
    origins = os.environ.get("SENTINELX_CORS_ORIGINS", "http://localhost:3000")
    return Settings(
        database_url=os.environ.get(
            "SENTINELX_DATABASE_URL", f"sqlite:///{data_path('backend', 'sentinelx.db')}"
        ),
        siem_dir=data_path("siem"),
        cors_origins=tuple(origin.strip() for origin in origins.split(",") if origin.strip()),
    )
