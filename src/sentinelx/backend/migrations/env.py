"""Alembic environment: how migrations connect to the database."""

from alembic import context
from sqlalchemy import engine_from_config, pool

from sentinelx.backend import models  # noqa: F401  (registers every table on Base)
from sentinelx.backend.db import Base

config = context.config
target_metadata = Base.metadata


def run_migrations_online() -> None:
    connectable = engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            # SQLite cannot ALTER most things in place; "batch" mode rebuilds
            # the table instead, so the same migrations work on both databases.
            render_as_batch=connection.dialect.name == "sqlite",
            compare_type=True,
        )
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    raise SystemExit("Offline (SQL script) migrations are not supported; run online.")
run_migrations_online()
