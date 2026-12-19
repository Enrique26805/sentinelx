"""Append-only audit trail of MCP tool calls.

Each line records who called which tool with which arguments, the policy
decision, how long it took and whether it worked. Values whose key looks like
a secret (password, token, api_key...) are replaced with "[redacted]" before
anything is written, and very long strings are shortened.
"""

import json
import re
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sentinelx.config import data_path

SECRET_KEY = re.compile(r"pass(word)?|secret|token|api[_-]?key|authorization|cookie", re.I)
MAX_VALUE = 500
_lock = threading.Lock()


def audit_file() -> Path:
    return data_path("audit", "mcp_tool_calls.jsonl")


def redact(value: Any, key: str = "") -> Any:
    if key and SECRET_KEY.search(key):
        return "[redacted]"
    if isinstance(value, dict):
        return {k: redact(v, str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v) for v in value[:50]]
    if isinstance(value, str) and len(value) > MAX_VALUE:
        return value[:MAX_VALUE] + f"... [{len(value) - MAX_VALUE} more characters]"
    return value


def write_audit(record: dict[str, Any], path: Path | None = None) -> dict[str, Any]:
    entry = {"timestamp": datetime.now(UTC).isoformat(), **redact(record)}
    target = path or audit_file()
    target.parent.mkdir(parents=True, exist_ok=True)
    with _lock, target.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry, default=str) + "\n")
    return entry


def read_audit(limit: int = 200, path: Path | None = None) -> list[dict[str, Any]]:
    target = path or audit_file()
    if not target.exists():
        return []
    with target.open(encoding="utf-8") as f:
        lines = f.readlines()[-limit:]
    return [json.loads(line) for line in lines if line.strip()]
