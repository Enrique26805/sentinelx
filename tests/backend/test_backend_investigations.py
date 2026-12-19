"""Investigations: background runs, live progress, evidence and reports."""

import asyncio
import json
from contextlib import asynccontextmanager

import pytest

from sentinelx.backend import investigations
from sentinelx.backend.mcp_bridge import ToolOutcome, open_toolbox
from sentinelx.servers import endpoint_server, network_server, siem_server, threat_intel_server

API = "/api/v1"
ATTACKER_IP = "203.0.113.45"

LOCAL_TOOLS = {
    "get_events_by_ip": ("sentinelx-siem", siem_server.get_events_by_ip),
    "get_events_by_user": ("sentinelx-siem", siem_server.get_events_by_user),
    "lookup_ip_reputation": ("sentinelx-threat-intel", threat_intel_server.lookup_ip_reputation),
    "get_network_activity_by_ip": (
        "sentinelx-network",
        network_server.get_network_activity_by_ip,
    ),
    "lookup_user_endpoint": ("sentinelx-endpoint", endpoint_server.lookup_user_endpoint),
}


class LocalToolBox:
    """Calls the server functions directly, so runner tests need no subprocesses."""

    def __init__(self, broken: set[str] | None = None):
        self.calls: list[str] = []
        self.broken = broken or set()

    async def call(self, tool, arguments):
        self.calls.append(tool)
        server, function = LOCAL_TOOLS[tool]
        if tool in self.broken:
            return ToolOutcome(server, tool, arguments, False, error="server unavailable")
        return ToolOutcome(server, tool, arguments, True, result=function(**arguments))


def local_factory(box):
    @asynccontextmanager
    async def factory():
        yield box

    return factory


def playbook_with(box):
    async def runner(spec, recorder):
        return await investigations.run_playbook(spec, recorder, toolbox_factory=local_factory(box))

    return runner


@pytest.fixture
def box():
    return LocalToolBox()


@pytest.fixture
def client_with_runner(database_url, box):
    from fastapi.testclient import TestClient

    from sentinelx.backend.app import create_app
    from sentinelx.backend.config import get_settings

    async def failing(spec, recorder):
        recorder.status("About to fail.")
        raise RuntimeError("Ollama is not running")

    settings = get_settings()
    app = create_app(
        type(settings)(database_url=database_url, siem_dir=settings.siem_dir, cors_origins=()),
        runners={"playbook": playbook_with(box), "agent": failing},
    )
    with TestClient(app) as client:
        yield client


def start(client, **body):
    response = client.post(f"{API}/investigations", json=body)
    assert response.status_code == 202, response.text
    return response.json()


def parse_sse(text):
    events = []
    for block in text.strip().split("\n\n"):
        lines = [line for line in block.splitlines() if not line.startswith(":")]
        if not lines:
            continue
        name = lines[0].removeprefix("event: ")
        data = json.loads(lines[1].removeprefix("data: "))
        events.append((name, data))
    return events


def test_playbook_investigation_collects_evidence_and_report(client_with_runner, box):
    queued = start(client_with_runner, target_ip=ATTACKER_IP)
    assert queued["status"] == "queued"

    result = client_with_runner.get(f"{API}/investigations/{queued['id']}").json()
    assert result["status"] == "completed", result["error"]
    assert box.calls[:3] == [
        "get_events_by_ip",
        "lookup_ip_reputation",
        "get_network_activity_by_ip",
    ]
    assert "lookup_user_endpoint" in box.calls  # followed the evidence to jsmith's computer

    seqs = [step["seq"] for step in result["steps"]]
    assert seqs == list(range(1, len(seqs) + 1))
    by_tool = {item["tool"]: item for item in result["evidence"]}
    events = by_tool["get_events_by_ip"]
    assert events["confidence"] == "observed"
    assert events["entity"] == ATTACKER_IP
    assert events["data"]["event_count"] == len(events["references"]) > 0
    assert events["raw"]["ip"] == ATTACKER_IP  # original tool result preserved
    assert by_tool["lookup_ip_reputation"]["confidence"] == "external"
    assert by_tool["get_network_activity_by_ip"]["confidence"] == "derived"

    report = result["report"]
    assert any(ATTACKER_IP in fact for fact in report["facts"])
    assert report["hypotheses"] and report["recommended_actions"]
    assert any("synthetic" in item for item in report["limitations"])


def test_event_stream_replays_progress_and_ends(client_with_runner):
    investigation = start(client_with_runner, target_ip=ATTACKER_IP)
    response = client_with_runner.get(f"{API}/investigations/{investigation['id']}/events")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/event-stream")
    events = parse_sse(response.text)
    names = [name for name, _ in events]
    statuses = [data["status"] for name, data in events if name == "status"]
    assert statuses[-1] == "completed"
    assert "step" in names and "evidence" in names
    assert names[-1] == "end"
    assert events[-1][1]["status"] == "completed"


def test_failed_tool_becomes_a_limitation_not_a_crash(database_url):
    box = LocalToolBox(broken={"lookup_ip_reputation"})
    from fastapi.testclient import TestClient

    from sentinelx.backend.app import create_app
    from sentinelx.backend.config import get_settings

    settings = get_settings()
    app = create_app(
        type(settings)(database_url=database_url, siem_dir=settings.siem_dir, cors_origins=()),
        runners={"playbook": playbook_with(box)},
    )
    with TestClient(app) as client:
        result = client.get(f"{API}/investigations/{start(client, target_ip=ATTACKER_IP)['id']}")
    body = result.json()
    assert body["status"] == "completed"
    failed = [s for s in body["steps"] if s["tool"] == "lookup_ip_reputation"]
    assert failed and failed[0]["success"] is False
    assert any("lookup_ip_reputation failed" in item for item in body["report"]["limitations"])
    assert "lookup_ip_reputation" not in {e["tool"] for e in body["evidence"]}


def test_runner_error_marks_investigation_failed(client_with_runner):
    investigation = start(client_with_runner, mode="agent", request="Investigate jsmith")
    body = client_with_runner.get(f"{API}/investigations/{investigation['id']}").json()
    assert body["status"] == "failed"
    assert "Ollama is not running" in body["error"]
    assert body["steps"][-1]["kind"] == "error"
    assert body["report"] is None


def test_validation(client_with_runner):
    post = client_with_runner.post
    assert post(f"{API}/investigations", json={"mode": "playbook"}).status_code == 422
    assert post(f"{API}/investigations", json={"mode": "agent"}).status_code == 422
    assert post(f"{API}/investigations", json={"target_ip": "nope"}).status_code == 422
    missing = post(f"{API}/investigations", json={"target_ip": ATTACKER_IP, "incident_id": 999})
    assert missing.status_code == 404
    assert client_with_runner.get(f"{API}/investigations/999").status_code == 404
    assert client_with_runner.get(f"{API}/investigations/999/events").status_code == 404


def test_investigation_linked_to_incident_shows_on_timeline(client_with_runner):
    incident = client_with_runner.post(f"{API}/incidents", json={"title": "Brute force"}).json()
    investigation = start(
        client_with_runner, target_user="jsmith", target_ip=ATTACKER_IP, incident_id=incident["id"]
    )
    listing = client_with_runner.get(
        f"{API}/investigations", params={"incident_id": incident["id"]}
    ).json()
    assert [item["id"] for item in listing["items"]] == [investigation["id"]]

    timeline = client_with_runner.get(f"{API}/incidents/{incident['id']}/timeline").json()
    kinds = {entry["kind"] for entry in timeline["entries"]}
    assert {"note", "evidence", "investigation"} <= kinds
    first = timeline["entries"][0]
    assert first["kind"] == "evidence"  # the logged attack predates the case

    evidence = client_with_runner.get(f"{API}/investigations/{investigation['id']}/evidence")
    assert {e["entity"] for e in evidence.json()} >= {ATTACKER_IP, "jsmith"}


def test_interrupted_investigations_are_failed_on_startup(database_url):
    from sentinelx.backend.db import make_engine, make_session_factory
    from sentinelx.backend.models import Investigation

    engine = make_engine(database_url)
    factory = make_session_factory(engine)
    with factory() as session:
        session.add(
            Investigation(mode="playbook", status="running", request="", target_ip="1.2.3.4")
        )
        session.commit()
    assert investigations.mark_interrupted(factory) == 1
    with factory() as session:
        assert session.query(Investigation).one().status == "failed"
    engine.dispose()


def test_playbook_over_real_mcp_servers():
    """End to end through MCP: start the real servers as subprocesses over stdio."""

    class ListRecorder:
        def __init__(self):
            self.outcomes = []

        def status(self, message):
            pass

        def tool_call(self, outcome):
            self.outcomes.append(outcome)

    recorder = ListRecorder()
    spec = investigations.InvestigationSpec(1, "playbook", "", ATTACKER_IP, None)
    report = asyncio.run(investigations.run_playbook(spec, recorder, toolbox_factory=open_toolbox))
    assert all(o.success for o in recorder.outcomes), [o.error for o in recorder.outcomes]
    assert {o.server for o in recorder.outcomes} >= {"sentinelx-siem", "sentinelx-threat-intel"}
    assert any(ATTACKER_IP in fact for fact in report["facts"])
