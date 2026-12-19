"""Shared FastAPI dependencies.

A dependency is a function FastAPI calls before the route handler; whatever it
returns (here a database session) is passed into the handler as an argument.
"""

from collections.abc import Iterator
from typing import Annotated

from fastapi import Depends, Request
from sqlalchemy.orm import Session

from sentinelx.backend.db import session_scope


def get_session(request: Request) -> Iterator[Session]:
    yield from session_scope(request.app.state.session_factory)


SessionDep = Annotated[Session, Depends(get_session)]
