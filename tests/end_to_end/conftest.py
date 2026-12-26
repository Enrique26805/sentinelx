"""API fixtures for the end-to-end tests (same pattern as tests/backend)."""

import os
from pathlib import Path

import pytest


@pytest.fixture
def database_url(tmp_path: Path):
    from sentinelx.backend.migrate import alembic_config, upgrade

    url = os.environ.get("SENTINELX_TEST_DATABASE_URL") or f"sqlite:///{tmp_path / 'e2e.db'}"
    upgrade(url)
    yield url
    if not url.startswith("sqlite"):
        from alembic import command

        command.downgrade(alembic_config(url), "base")


@pytest.fixture
def client(database_url: str):
    """The real app with its default runners: investigations use the live MCP servers."""
    from fastapi.testclient import TestClient

    from sentinelx.backend.app import create_app
    from sentinelx.backend.config import get_settings

    settings = get_settings()
    app = create_app(
        type(settings)(database_url=database_url, siem_dir=settings.siem_dir, cors_origins=())
    )
    with TestClient(app, base_url="http://localhost") as test_client:
        yield test_client
    app.state.engine.dispose()
