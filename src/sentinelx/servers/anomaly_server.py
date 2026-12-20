"""Anomaly detection MCP server.

Wraps the Isolation Forest from `sentinelx.ml` so any MCP client (the agent,
the investigation engine, the MCP Inspector) can ask "which (IP, hour) windows
look unlike the baseline, and why?".

The model is loaded from data/models/anomaly_iforest.joblib. If that file does
not exist yet, the first tool call trains one (about five seconds) and saves it.

Every answer says what an anomaly is: unusual compared with the baseline, which
needs investigation. It is never proof of an attack on its own.
"""

import json
import threading
from typing import Any

from mcp.server import MCPServer

from sentinelx.servers.common import check_ipv4

mcp = MCPServer("sentinelx-anomaly")

MAX_WINDOWS = 50
INTERPRETATION = (
    "An anomaly means this activity is unlike the learned baseline. It is an "
    "indicator to investigate, not proof of an attack. Data is simulated."
)
_lock = threading.Lock()
_state: dict[str, Any] = {}


def _model_and_lab() -> tuple[Any, dict[str, Any]]:
    """Load (or train once) the model and read the lab week; cached per process."""
    from sentinelx.ml.evaluate import load_lab
    from sentinelx.ml.model import AnomalyModel, default_model_path, train

    with _lock:
        path = default_model_path()
        if "model" not in _state:
            if path.exists():
                _state["model"] = AnomalyModel.load(path)
            else:
                lab = load_lab()
                target = {k: lab[k] for k in ("auth", "endpoint", "flows")}
                model = train(target=target)
                model.save(path)
                _state["model"] = model
        lab = load_lab()
        return _state["model"], lab


def _scored() -> tuple[Any, list[dict]]:
    model, lab = _model_and_lab()
    return model, model.score_events(lab["auth"], lab["endpoint"], lab["flows"])


def _public(window: dict, max_event_ids: int = 20) -> dict:
    ids = window["event_ids"]
    return {
        "entity": window["entity"],
        "window_start": window["window_start"],
        "window_end": window["window_end"],
        "anomaly_score": window["anomaly_score"],
        "is_anomaly": window["is_anomaly"],
        "users": window["users"],
        "hosts": window["hosts"],
        "event_counts": window["event_counts"],
        "top_features": window["top_features"],
        "event_ids": ids[:max_event_ids],
        "event_ids_truncated": len(ids) > max_event_ids,
    }


@mcp.tool()
def get_anomalies(limit: int = 10, include_normal: bool = False) -> dict:
    """List the most unusual (source IP, hour) windows in the lab week, with reasons.

    By default only windows above the model's threshold are returned. Set
    include_normal=true to see the highest-scoring windows even below it.
    """
    if limit < 1 or limit > MAX_WINDOWS:
        raise ValueError(f"limit must be between 1 and {MAX_WINDOWS}.")
    model, results = _scored()
    chosen = results if include_normal else [r for r in results if r["is_anomaly"]]
    return {
        "source": "SentinelX Isolation Forest anomaly model",
        "simulated": True,
        "interpretation": INTERPRETATION,
        "threshold": round(model.threshold, 4),
        "windows_scored": len(results),
        "anomalous_windows": sum(r["is_anomaly"] for r in results),
        "windows": [_public(r) for r in chosen[:limit]],
    }


@mcp.tool()
def score_ip_activity(ip: str) -> dict:
    """Anomaly scores and explanations for every hour in which an IP was active.

    The IP is matched as the source of logins and connections, or as the address
    of the computer where endpoint events happened.
    """
    ip = check_ipv4(ip)
    model, results = _scored()
    windows = sorted((r for r in results if r["entity"] == ip), key=lambda r: r["window_start"])
    return {
        "ip": ip,
        "source": "SentinelX Isolation Forest anomaly model",
        "simulated": True,
        "interpretation": INTERPRETATION,
        "threshold": round(model.threshold, 4),
        "found": bool(windows),
        "anomalous_windows": sum(w["is_anomaly"] for w in windows),
        "max_anomaly_score": max((w["anomaly_score"] for w in windows), default=None),
        "windows": [_public(w) for w in windows[:MAX_WINDOWS]],
    }


@mcp.resource(
    "anomaly://model-card",
    name="Anomaly Model Card",
    description="How the anomaly model was trained: features, window, threshold, data period.",
    mime_type="application/json",
)
def get_model_card() -> str:
    model, _ = _model_and_lab()
    return json.dumps(model.metadata, indent=2)


if __name__ == "__main__":
    from sentinelx.servers.common import run_server

    run_server(mcp)
