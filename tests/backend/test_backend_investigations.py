"""Investigations: background runs of the engine, live progress, evidence and reports."""

import asyncio
import json

import pytest

from sentinelx.backend import investigations
from sentinelx.investigation.case import open_case
from sentinelx.investigation.engine import Investigator
from sentinelx.investigation.runner import lab_host_map, local_caller

API = "/api/v1"
ATTACKER_IP = "203.0.113.45"


def local_investigate(unavailable=None):
    """Same contract as investigate_live, but in-process: fast and no subprocesses."""

    async def investigate(seeds, *, create_case=False, progress=None):
        call = local_caller(unavailable=unavailable)
        result = await Investigator(call, host_map=lab_host_map(), progress=progress).investigate(
            seeds
        )
        if create_case:
            result.incident_id = (await open_case(result, call)).get("incident_id")
        return result

    return investigate


def engine_with(investigate):
    async def runner(spec, recorder):
        return await investigations.run_engine(spec, recorder, investigate=investigate)

    return runner


async def failing_agent(spec, recorder):
    recorder.status("About to fail.")
    raise RuntimeError("Ollama is not running")


def make_client(database_url, runners):
    from fastapi.testclient import TestClient

    from sentinelx.backend.app import create_app
    from sentinelx.backend.config import get_settings

    settings = get_settings()
    app = create_app(
        type(settings)(database_url=database_url, siem_dir=settings.siem_dir, cors_origins=()),
        runners=runners,
    )
    return TestClient(app)


@pytest.fixture
def client(database_url):
    runners = {"engine": engine_with(local_investigate()), "agent": failing_agent}
    with make_client(database_url, runners) as test_client:
        yield test_client


def start(client, **body):
    response = client.post(f"{API}/investigations", json=body)
    assert response.status_code == 202, response.text
    return response.json()


def finished(client, **body):
    return client.get(f"{API}/investigations/{start(client, **body)['id']}").json()


def parse_sse(text):
    events = []
    for block in text.strip().split("\n\n"):
        lines = [line for line in block.splitlines() if not line.startswith(":")]
        if lines:
            events.append(
                (lines[0].removeprefix("event: "), json.loads(lines[1].removeprefix("data: ")))
            )
    return events


def test_engine_investigation_stores_verdict_evidence_and_report(client):
    result = finished(client, target_ip=ATTACKER_IP)
    assert result["status"] == "completed", result["error"]
    assert result["mode"] == "engine"
    assert result["verdict"] in ("suspicious", "malicious")
    assert result["severity"] in ("high", "critical")
    assert result["score"] > 0

    seqs = [step["seq"] for step in result["steps"]]
    assert seqs == list(range(1, len(seqs) + 1))
    assert any(step["kind"] == "tool_call" for step in result["steps"])

    events = next(e for e in result["evidence"] if e["tool"] == "get_events_by_ip")
    assert events["entity"] == ATTACKER_IP
    assert events["confidence"] == "observed"
    assert events["references"]  # SIEM event IDs, so the claim can be re-checked
    assert events["observed_at"] is not None
    assert events["raw"]["ip"] == ATTACKER_IP  # original tool result kept
    reputation = [e for e in result["evidence"] if e["tool"] == "lookup_ip_reputation"]
    assert reputation and reputation[0]["confidence"] == "external"

    report = result["report"]
    assert report["verdict"] == result["verdict"]
    assert report["severity_rationale"]
    assert any(t["id"].startswith("T1110") for t in report["techniques"])
    assert report["timeline"] and report["findings"]
    assert report["facts"] and report["recommended_actions"]
    assert any("synthetic" in item for item in report["limitations"])

    listing = client.get(f"{API}/investigations").json()["items"][0]
    assert listing["verdict"] == result["verdict"]


def test_event_stream_replays_progress_and_ends(client):
    investigation = start(client, target_ip=ATTACKER_IP)
    response = client.get(f"{API}/investigations/{investigation['id']}/events")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/event-stream")
    events = parse_sse(response.text)
    names = [name for name, _ in events]
    assert "step" in names and "evidence" in names
    assert names[-1] == "end"
    assert [d["status"] for n, d in events if n == "status"][-1] == "completed"
    messages = [d["message"] for n, d in events if n == "step"]
    assert any(m.startswith("Verdict") for m in messages)


def test_unavailable_server_is_a_limitation_not_a_crash(database_url):
    runners = {"engine": engine_with(local_investigate(unavailable={"sentinelx-threat-intel"}))}
    with make_client(database_url, runners) as client:
        result = finished(client, target_ip=ATTACKER_IP)
    assert result["status"] == "completed"
    assert "sentinelx-threat-intel" in result["report"]["unavailable_servers"]
    failed = [s for s in result["steps"] if s["server"] == "sentinelx-threat-intel"]
    assert failed and all(s["success"] is False for s in failed)
    assert "sentinelx-threat-intel" not in {e["source_server"] for e in result["evidence"]}


def test_runner_error_marks_investigation_failed(client):
    body = finished(client, mode="agent", request="Investigate jsmith")
    assert body["status"] == "failed"
    assert "Ollama is not running" in body["error"]
    assert body["steps"][-1]["kind"] == "error"
    assert body["report"] is None


def test_validation_and_request_indicators(client):
    post = client.post
    assert post(f"{API}/investigations", json={}).status_code == 422
    assert post(f"{API}/investigations", json={"request": "hello there"}).status_code == 422
    assert post(f"{API}/investigations", json={"mode": "agent"}).status_code == 422
    assert post(f"{API}/investigations", json={"target_ip": "nope"}).status_code == 422
    missing = post(f"{API}/investigations", json={"target_ip": ATTACKER_IP, "incident_id": 999})
    assert missing.status_code == 404
    assert client.get(f"{API}/investigations/999").status_code == 404
    assert client.get(f"{API}/investigations/999/events").status_code == 404

    from_text = finished(client, request=f"What happened with {ATTACKER_IP} last week?")
    assert from_text["status"] == "completed"
    assert any(e["value"] == ATTACKER_IP for e in from_text["report"]["entities"])
    old_name = start(client, mode="playbook", target_user="jsmith")
    assert old_name["mode"] == "engine"


def test_linked_incident_gets_verdict_note_attack_timeline_and_case(client):
    incident = client.post(f"{API}/incidents", json={"title": "Brute force"}).json()
    investigation = finished(
        client, target_ip=ATTACKER_IP, incident_id=incident["id"], open_case=True
    )
    assert investigation["case_ref"], investigation["report"]["limitations"]

    detail = client.get(f"{API}/incidents/{incident['id']}").json()
    assert detail["case_ref"] == investigation["case_ref"]
    assert detail["severity"] == "medium"  # the engine's view is a note, a person decides
    messages = " ".join(n["message"] for n in detail["notes"])
    assert f"concluded {investigation['verdict']}" in messages

    timeline = client.get(f"{API}/incidents/{incident['id']}/timeline").json()
    kinds = {entry["kind"] for entry in timeline["entries"]}
    assert {"note", "evidence", "investigation", "event"} <= kinds
    assert timeline["entries"][0]["kind"] in ("event", "evidence")  # the attack came first
    timestamps = [entry["timestamp"] for entry in timeline["entries"]]
    assert timestamps == sorted(timestamps)


def test_interrupted_investigations_are_failed_on_startup(database_url):
    from sentinelx.backend.db import make_engine, make_session_factory
    from sentinelx.backend.models import Investigation

    engine = make_engine(database_url)
    factory = make_session_factory(engine)
    with factory() as session:
        session.add(Investigation(mode="engine", status="running", request="", target_ip="1.2.3.4"))
        session.commit()
    assert investigations.mark_interrupted(factory) == 1
    with factory() as session:
        assert session.query(Investigation).one().status == "failed"
    engine.dispose()


def test_engine_over_real_mcp_servers():
    """End to end through MCP: the engine starts the real servers over stdio."""

    class ListRecorder:
        def __init__(self):
            self.results = []
            self.completed = []

        def status(self, message):
            pass

        def tool_result(self, item):
            self.results.append(item)

        def complete_evidence(self, items):
            self.completed = items

    recorder = ListRecorder()
    spec = investigations.InvestigationSpec(1, "engine", "", ATTACKER_IP, None)
    report = asyncio.run(investigations.run_engine(spec, recorder))
    assert report["verdict"] in ("suspicious", "malicious")
    assert recorder.results and recorder.completed
    assert {i.source_server for i in recorder.completed} >= {"sentinelx-siem", "sentinelx-network"}
