"""Helpers shared by the SentinelX MCP servers.

Each server reads its own synthetic data file. Loading is cached and reloaded
only when the file changes, so a tool call stays fast even as the lab grows.
"""

import ipaddress
import json
from datetime import datetime
from pathlib import Path

from sentinelx.config import GENERATE_HINT

_cache: dict[Path, tuple[float, list[dict]]] = {}
_skipped: dict[Path, int] = {}

MAX_LIMIT = 500  # never return more rows than this from one tool call


def load_jsonl(path: Path) -> list[dict]:
    """Read a JSON Lines file, reusing the parsed rows until the file changes."""
    if not path.exists():
        raise FileNotFoundError(
            f"{path} does not exist. Generate the synthetic lab first: {GENERATE_HINT}"
        )
    mtime = path.stat().st_mtime
    cached = _cache.get(path)
    if cached and cached[0] == mtime:
        return cached[1]
    rows, skipped = [], 0
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                skipped += 1  # a truncated or corrupted line must not take the server down
                continue
            if isinstance(row, dict):
                rows.append(row)
            else:
                skipped += 1
    _cache[path] = (mtime, rows)
    _skipped[path] = skipped
    return rows


def skipped_lines(path: Path) -> int:
    """How many unreadable lines the last load of `path` skipped."""
    return _skipped.get(path, 0)


def parse_time(value: str) -> datetime:
    """Parse an ISO 8601 time such as 2026-10-07T20:44:00Z."""
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise ValueError(
            f"{value!r} is not an ISO 8601 time such as 2026-10-07T20:44:00Z."
        ) from error


def in_range(timestamp: str, start: str | None, end: str | None) -> bool:
    """True when `timestamp` lies within [start, end]; a missing bound is open."""
    when = parse_time(timestamp)
    if start and when < parse_time(start):
        return False
    return not (end and when > parse_time(end))


def check_limit(limit: int) -> int:
    if limit < 1 or limit > MAX_LIMIT:
        raise ValueError(f"limit must be between 1 and {MAX_LIMIT}.")
    return limit


def check_ipv4(ip: str) -> str:
    """Validate an IPv4 address and return it in canonical form."""
    try:
        parsed = ipaddress.ip_address(ip.strip())
    except ValueError as error:
        raise ValueError(f"{ip!r} is not a valid IP address.") from error
    if not isinstance(parsed, ipaddress.IPv4Address):
        raise ValueError("SentinelX's lab data only contains IPv4 addresses.")
    return str(parsed)


def page(rows: list[dict], limit: int) -> dict:
    """Return at most `limit` rows and say whether more were left out."""
    return {"count": len(rows), "returned": min(len(rows), limit), "truncated": len(rows) > limit}


def run_server(mcp) -> None:
    """Start an MCP server over stdio, with tracing when SentinelX turns it on.

    The host passes its telemetry settings to each server process. The MCP SDK
    already opens a server span for every request and continues the host's trace
    from the `traceparent` in the request; this only installs somewhere to send
    those spans, and flushes them when the host closes the server.
    """
    from sentinelx.telemetry import configure_telemetry, shutdown_telemetry

    configure_telemetry(mcp.name, batch_delay_ms=500)
    try:
        mcp.run()  # no argument = stdio transport
    finally:
        shutdown_telemetry()
