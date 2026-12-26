"""Database engine, sessions and shared column types.

SQLAlchemy is the "ORM" (object-relational mapper): Python classes map to
tables, objects map to rows. An *engine* manages the pool of connections; a
*session* is one unit of work (a transaction) that we open per HTTP request.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime

import sqlalchemy
from sqlalchemy import JSON, DateTime, Engine, event, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
from sqlalchemy.types import TypeDecorator

# PostgreSQL gets JSONB (binary JSON that can be indexed and queried);
# SQLite, used for quick local runs and tests, falls back to plain JSON text.
JSONType = JSON().with_variant(JSONB(), "postgresql")


class UTCDateTime(TypeDecorator):
    """Store every timestamp in UTC and always hand back timezone-aware values.

    PostgreSQL keeps the timezone; SQLite silently drops it. Normalising here
    means the API returns the same "...+00:00" timestamps on both databases.
    """

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            raise ValueError("Timestamps must be timezone-aware.")
        return value.astimezone(UTC)

    def process_result_value(self, value: datetime | None, dialect) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)


def utcnow() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    """Parent class for every table; its metadata is what Alembic compares against."""


def make_engine(database_url: str) -> Engine:
    # `sqlalchemy.create_engine` is looked up at call time on purpose: when
    # tracing is on, OpenTelemetry replaces that function to add query spans,
    # and a name imported earlier with `from sqlalchemy import create_engine`
    # would still point at the original and silently skip them.
    create_engine = sqlalchemy.create_engine
    if database_url.startswith("sqlite"):
        engine = create_engine(database_url, connect_args={"check_same_thread": False})

        # SQLite ignores foreign keys unless asked, unlike PostgreSQL.
        @event.listens_for(engine, "connect")
        def _enable_foreign_keys(dbapi_connection, _record) -> None:
            dbapi_connection.execute("PRAGMA foreign_keys=ON")

        return engine
    return create_engine(database_url, pool_pre_ping=True)


def make_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, expire_on_commit=False)


@contextmanager
def exclusive(session: Session, lock_id: int) -> Iterator[None]:
    """Run a block in a transaction that only one caller at a time can be in.

    Use it when a decision ("is there a free slot?") and the write that depends
    on it must happen as one step. Commit inside the block. Other callers wait
    until this one commits or fails, then see its result. The lock is held by
    the database, so it also works across several API processes.
    """
    session.rollback()  # start clean: SQLite cannot begin inside a transaction
    if session.get_bind().dialect.name == "postgresql":
        # An "advisory" lock protects an idea rather than a table: only callers
        # that ask for the same number wait for each other.
        session.execute(text("SELECT pg_advisory_xact_lock(:id)"), {"id": lock_id})
    else:
        # SQLite allows one writer at a time; IMMEDIATE takes that place now
        # instead of at the first write, which would be after the count.
        session.execute(text("BEGIN IMMEDIATE"))
    try:
        yield
    except Exception:
        # Let the next caller in now, not when the whole request has ended.
        session.rollback()
        raise


def session_scope(factory: sessionmaker[Session]) -> Iterator[Session]:
    """Yield a session and always close it, rolling back if the request failed."""
    session = factory()
    try:
        yield session
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
