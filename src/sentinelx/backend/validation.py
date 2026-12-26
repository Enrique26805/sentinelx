"""Checks on incoming values, made before anything is saved.

Some values are valid JSON but cannot be stored or sent back:
  - half of an emoji ("\\ud83d" without its second half) is not real text, so
    it cannot be written as UTF-8;
  - PostgreSQL text cannot hold the NUL character ("\\u0000");
  - NaN and Infinity are not part of the JSON standard;
  - numbers outside a column's range, and dates near year 1 or 9999, overflow.

Refusing them here gives the sender a 422 that says what is wrong. Letting them
through used to crash the request or, worse, save a row nobody could read back.
"""

import json
import math
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import Path, Query
from pydantic import AfterValidator, BaseModel, Field, IPvAnyAddress, model_validator

# The largest number PostgreSQL's INTEGER columns (every ID) can hold.
MAX_INTEGER = 2**31 - 1
# How deeply lists and objects may be nested. Pydantic refuses to write out
# extremely nested data, so a deep value could be saved but never read.
MAX_NESTING = 20
# `details` is free-form, so its size is measured as JSON text.
MAX_DETAILS_BYTES = 64 * 1024

EARLIEST = datetime(1970, 1, 1, tzinfo=UTC)
LATEST = datetime(2100, 1, 1, tzinfo=UTC)


def check_text(value: str) -> str:
    if "\x00" in value:
        raise ValueError("text must not contain the NUL character")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("text contains a broken character (half of an emoji?)") from None
    return value


def check_json(value: Any) -> None:
    """Check every string, key and number inside a decoded JSON value."""
    # A list of work instead of recursion, so deep nesting cannot overflow the stack.
    todo: list[tuple[Any, int]] = [(value, 0)]
    while todo:
        item, depth = todo.pop()
        if depth > MAX_NESTING:
            raise ValueError(f"data is nested more than {MAX_NESTING} levels deep")
        if isinstance(item, str):
            check_text(item)
        elif isinstance(item, float) and not math.isfinite(item):
            raise ValueError("NaN and Infinity are not valid numbers")
        elif isinstance(item, dict):
            todo.extend((key, depth + 1) for key in item)
            todo.extend((child, depth + 1) for child in item.values())
        elif isinstance(item, list):
            todo.extend((child, depth + 1) for child in item)


def check_details_size(value: dict[str, Any]) -> dict[str, Any]:
    size = len(json.dumps(value, ensure_ascii=False).encode())
    if size > MAX_DETAILS_BYTES:
        raise ValueError(f"must be at most {MAX_DETAILS_BYTES} bytes as JSON, got {size}")
    return value


def check_timestamp(value: datetime) -> datetime:
    if value.tzinfo is None:
        raise ValueError("timestamp must include a timezone, for example 'Z'")
    if not EARLIEST <= value < LATEST:
        raise ValueError("timestamp must be between the years 1970 and 2099")
    return value


def check_ip(value: Any) -> Any:
    # An IPv6 "zone" (fe80::1%eth0) is free text and only means something on one computer.
    if getattr(value, "scope_id", None) is not None:
        raise ValueError("IP address must not include a zone such as '%eth0'")
    return value


class RequestModel(BaseModel):
    """Base class for every request body: refuses values that cannot be stored."""

    @model_validator(mode="before")
    @classmethod
    def refuse_unstorable_values(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        for name, value in data.items():
            try:
                check_json(name)
                check_json(value)
            except ValueError as error:
                where = name if name in cls.model_fields else "unknown field"
                raise ValueError(f"{where}: {error}") from None
        return data


CleanText = Annotated[str, AfterValidator(check_text)]
Timestamp = Annotated[datetime, AfterValidator(check_timestamp)]
IPAddress = Annotated[IPvAnyAddress, AfterValidator(check_ip)]
RowId = Annotated[int, Field(ge=1, le=MAX_INTEGER)]
PathId = Annotated[int, Path(ge=1, le=MAX_INTEGER)]
QueryId = Annotated[int, Query(ge=1, le=MAX_INTEGER)]
Offset = Annotated[int, Query(ge=0, le=MAX_INTEGER)]
