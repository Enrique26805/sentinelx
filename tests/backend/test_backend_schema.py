"""Checks that keep the database migrations and the API contract honest."""

import json

from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import create_engine

from sentinelx.backend.__main__ import OPENAPI_FILE, openapi_document
from sentinelx.backend.db import Base


def test_migrations_match_models(database_url):
    """If this fails, a model changed without a migration. Add one in migrations/versions."""
    engine = create_engine(database_url)
    with engine.connect() as connection:
        context = MigrationContext.configure(connection, opts={"compare_type": False})
        differences = compare_metadata(context, Base.metadata)
    engine.dispose()
    assert differences == []


def test_committed_openapi_contract_is_current():
    """If this fails, run: uv run --locked python -m sentinelx.backend openapi"""
    assert OPENAPI_FILE.exists(), "docs/api/openapi.json is missing"
    assert json.loads(OPENAPI_FILE.read_text()) == json.loads(openapi_document())
