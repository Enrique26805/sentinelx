"""Fixtures for the backend tests.

The tests run against a fresh SQLite file by default. Set
SENTINELX_TEST_DATABASE_URL to a PostgreSQL URL (CI does) to run the same
tests against PostgreSQL; its tables are created and dropped per test.
The synthetic lab itself comes from tests/conftest.py.
"""

import os
from pathlib import Path

import pytest


@pytest.fixture
def database_url(tmp_path: Path):
    from sentinelx.backend.migrate import alembic_config, upgrade

    url = os.environ.get("SENTINELX_TEST_DATABASE_URL") or f"sqlite:///{tmp_path / 'test.db'}"
    upgrade(url)
    yield url
    if not url.startswith("sqlite"):
        from alembic import command

        command.downgrade(alembic_config(url), "base")


@pytest.fixture
def client(database_url: str):
    from fastapi.testclient import TestClient

    from sentinelx.backend.app import create_app
    from sentinelx.backend.config import get_settings

    settings = get_settings()
    app = create_app(
        type(settings)(
            database_url=database_url,
            siem_dir=settings.siem_dir,
            cors_origins=("http://localhost:3000",),
        )
    )
    with TestClient(app, base_url="http://localhost") as test_client:
        yield test_client
    app.state.engine.dispose()
