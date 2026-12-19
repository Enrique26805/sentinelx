"""Shared configuration: where SentinelX keeps its local data.

Every component reads and writes under one data folder. By default that is
`<project>/data`, which is Git-ignored. Set the environment variable
`SENTINELX_DATA_DIR` to use another folder, for example inside a Docker volume.
"""

import os
from pathlib import Path

# This file is at <project>/src/sentinelx/config.py, so parents[2] is the project.
PROJECT_ROOT = Path(__file__).resolve().parents[2]


def data_dir() -> Path:
    """Return the data folder, read fresh each call so tests can override it."""
    override = os.environ.get("SENTINELX_DATA_DIR")
    return Path(override).resolve() if override else PROJECT_ROOT / "data"


def data_path(*parts: str) -> Path:
    """Build a path inside the data folder, e.g. data_path("siem", "auth_events.jsonl")."""
    return data_dir().joinpath(*parts)


GENERATE_HINT = "uv run --locked python -m sentinelx.synthetic.generate"
