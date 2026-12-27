"""Hostile or broken requests: each test covers one gap found in a security review."""

import asyncio
import logging
import threading
import time

import pytest
from local_mcp import LocalGateway
from sqlalchemy import func, select

from sentinelx.backend import investigations, schemas
from sentinelx.backend.auth import create_api_key
from sentinelx.backend.db import make_engine, make_session_factory
from sentinelx.backend.models import ApiKey, Investigation, InvestigationStep
from sentinelx.backend.validation import MAX_INTEGER

API = "/api/v1"
JSON = {"Content-Type": "application/json"}
ALERT = {
    "rule": "hardening_test",
    "severity": "low",
    "first_seen": "2026-10-06T10:00:00Z",
    "last_seen": "2026-10-06T10:01:00Z",
    "summary": "test alert",
}
TOO_BIG = 10**30  # does not fit any database integer


def make_client(database_url, base_url="http://localhost", runners=None, **overrides):
    from fastapi.testclient import TestClient

    from sentinelx.backend.app import create_app
    from sentinelx.backend.config import get_settings

    settings = get_settings()
    app = create_app(
        type(settings)(
            database_url=database_url,
            siem_dir=settings.siem_dir,
            cors_origins=("http://localhost:3000",),
            **overrides,
        ),
        runners=runners,
        gateway=LocalGateway(),
    )
    # Report a crash as a 500, like a real server, instead of raising it here.
    return TestClient(app, base_url=base_url, raise_server_exceptions=False)


@pytest.fixture
def client(database_url):
    with make_client(database_url) as test_client:
        yield test_client


# --- 1. Broken text is refused before it is saved ---------------------------


@pytest.mark.parametrize(
    "details",
    [
        r'{"note": "\ud83d"}',  # half an emoji
        r'{"\ud83d": "in a key"}',
        r'{"deep": [{"er": ["\udc00"]}]}',
        r'{"note": "nul \u0000 character"}',  # PostgreSQL cannot store it
        '{"score": NaN}',
        '{"score": 1e999}',  # becomes Infinity
        '{"a":' * 300 + "1" + "}" * 300,  # too deep to write out again
    ],
)
def test_unstorable_details_are_refused_and_the_list_still_works(client, details):
    body = (
        '{"rule": "r", "severity": "low", "summary": "s", "first_seen": "2026-10-06T10:00:00Z",'
        ' "last_seen": "2026-10-06T10:00:00Z", "details": ' + details + "}"
    )
    response = client.post(f"{API}/alerts", content=body, headers=JSON)
    assert response.status_code == 422, response.text
    assert "details" in response.json()["detail"][0]["msg"]
    listing = client.get(f"{API}/alerts")
    assert listing.status_code == 200
    assert listing.json()["total"] == 0


def test_whole_emoji_and_other_languages_are_still_accepted(client):
    body = dict(ALERT, summary="Connexion échouée 🔐", details={"note": "ログイン 🚨"})
    created = client.post(f"{API}/alerts", json=body)
    assert created.status_code == 201, created.text
    stored = client.get(f"{API}/alerts").json()["items"][0]
    assert stored["summary"] == body["summary"]
    assert stored["details"] == body["details"]


# --- 2. The investigation limit holds under concurrent requests -------------


def test_simultaneous_starts_cannot_beat_the_limit(database_url, monkeypatch):
    count_active = investigations.count_active

    def slow_count(session):
        active = count_active(session)
        time.sleep(0.05)  # hold the gap between counting and adding open
        return active

    monkeypatch.setattr(investigations, "count_active", slow_count)
    engine = make_engine(database_url)
    factory = make_session_factory(engine)
    data = schemas.InvestigationCreate(target_ip="203.0.113.45")
    together = threading.Barrier(10)
    outcomes = []

    def start():
        together.wait()
        with factory() as session:
            try:
                investigations.create_investigation(session, data, max_active=3)
                outcomes.append("started")
            except investigations.LimitReachedError:
                outcomes.append("refused")

    threads = [threading.Thread(target=start) for _ in range(10)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    with factory() as session:
        stored = session.scalar(select(func.count(Investigation.id)))
    engine.dispose()
    assert sorted(outcomes) == ["refused"] * 7 + ["started"] * 3
    assert stored == 3


def test_a_burst_of_starts_gets_clear_answers(database_url):
    """More requests than database connections: 3 start, the rest get a 429, none crash."""
    release = threading.Event()

    async def wait_for_release(spec, recorder):
        while not release.is_set():
            await asyncio.sleep(0.02)
        raise investigations.InvestigationError("Done waiting.")

    statuses = []
    together = threading.Barrier(25)
    with make_client(database_url, runners={"engine": wait_for_release}) as client:

        def start():
            together.wait()
            response = client.post(f"{API}/investigations", json={"target_ip": "203.0.113.45"})
            statuses.append(response.status_code)

        threads = [threading.Thread(target=start) for _ in range(25)]
        for thread in threads:
            thread.start()
        try:
            wait_for(lambda: len(statuses) >= 22)
        finally:
            release.set()  # the test client answers a 202 only once the run has ended
            for thread in threads:
                thread.join()
    assert sorted(statuses) == [202] * 3 + [429] * 22


# --- 3. Only known host names are answered ----------------------------------


@pytest.mark.parametrize(
    "host", ["localhost", "localhost:8000", "127.0.0.1:8000", "[::1]:8000", "backend:8000"]
)
def test_own_names_are_answered(client, host):
    assert client.get(f"{API}/alerts", headers={"Host": host}).status_code == 200


@pytest.mark.parametrize(
    "host", ["evil.example", "evil.example:8000", "localhost.evil.example", "evil@localhost", ""]
)
def test_other_names_are_refused(client, host):
    assert client.get(f"{API}/alerts", headers={"Host": host}).status_code == 400
    assert client.post(f"{API}/alerts/import", headers={"Host": host}).status_code == 400


def test_allowed_hosts_come_from_the_environment(monkeypatch):
    from sentinelx.backend.config import DEFAULT_ALLOWED_HOSTS, get_settings

    # Docker Compose passes an empty value when the variable is not set.
    monkeypatch.setenv("SENTINELX_ALLOWED_HOSTS", "")
    assert get_settings().allowed_hosts == DEFAULT_ALLOWED_HOSTS
    monkeypatch.setenv("SENTINELX_ALLOWED_HOSTS", "soc.lan, localhost")
    assert get_settings().allowed_hosts == ("soc.lan", "localhost")


# --- 4. Strange input is a 422, never a 500 ---------------------------------


@pytest.mark.parametrize("bad_id", [TOO_BIG, MAX_INTEGER + 1, 0, -TOO_BIG])
def test_ids_and_offsets_out_of_range(client, bad_id):
    admin = new_key(client, "admin")
    link = {"alert_ids": [bad_id]}
    investigation = {"target_ip": "203.0.113.45", "incident_id": bad_id}
    answers = [
        client.get(f"{API}/alerts/{bad_id}"),
        client.patch(f"{API}/alerts/{bad_id}", json={"status": "closed"}),
        client.get(f"{API}/alerts", params={"incident_id": bad_id}),
        client.get(f"{API}/incidents/{bad_id}"),
        client.patch(f"{API}/incidents/{bad_id}", json={"status": "closed"}),
        client.get(f"{API}/incidents/{bad_id}/timeline"),
        client.post(f"{API}/incidents/{bad_id}/notes", json={"message": "x"}),
        client.post(f"{API}/incidents/{bad_id}/alerts", json={"alert_ids": [1]}),
        client.post(f"{API}/incidents/1/alerts", json=link),
        client.post(f"{API}/incidents", json={"title": "x", **link}),
        client.post(f"{API}/investigations", json=investigation),
        client.get(f"{API}/investigations", params={"incident_id": bad_id}),
        client.get(f"{API}/investigations/{bad_id}"),
        client.get(f"{API}/investigations/{bad_id}/evidence"),
        client.get(f"{API}/investigations/{bad_id}/events"),
        client.delete(f"{API}/api-keys/{bad_id}", headers=admin),
    ]
    if bad_id != 0:
        for path in ("alerts", "incidents", "investigations", "audit"):
            answers.append(
                client.get(f"{API}/{path}", params={"offset": bad_id}, headers=admin),
            )
    assert {(str(r.request.url), r.status_code) for r in answers if r.status_code != 422} == set()


def test_largest_id_is_simply_not_found(client):
    assert client.get(f"{API}/alerts/{MAX_INTEGER}").status_code == 404
    assert client.get(f"{API}/alerts", params={"offset": MAX_INTEGER}).json()["items"] == []


@pytest.mark.parametrize("title", ["NaN", "Infinity", r'"\ud83d"', r'"a\u0000b"', "[" * 500])
def test_bad_titles_and_text(client, title):
    # The last one is not valid JSON at all.
    for path, body in (
        ("incidents", f'{{"title": {title}}}'),
        ("investigations", f'{{"mode": "agent", "request": {title}}}'),
    ):
        response = client.post(f"{API}/{path}", content=body, headers=JSON)
        assert response.status_code == 422, response.text
        assert response.json()["detail"][0]["msg"]
        assert client.get(f"{API}/{path}").json()["total"] == 0


def test_nul_characters_in_filters(client):
    admin = new_key(client, "admin")
    bad = "a\x00b"
    assert client.get(f"{API}/alerts", params={"src_ip": bad}).status_code == 422
    audit = client.get(f"{API}/audit", params={"action": bad}, headers=admin)
    assert audit.status_code == 422


@pytest.mark.parametrize(
    "when",
    [
        "0001-01-01T00:00:00+14:00",  # year 0 in UTC
        "0001-01-01T00:00:00Z",
        "9999-12-31T23:59:59-12:00",  # year 10000 in UTC
        "9999-12-31T23:59:59Z",
    ],
)
def test_extreme_dates(client, when):
    body = dict(ALERT, first_seen=when, last_seen=when)
    response = client.post(f"{API}/alerts", json=body)
    assert response.status_code == 422, response.text
    assert "1970" in response.json()["detail"][0]["msg"]


def test_ip_zone_text_is_refused(client):
    body = dict(ALERT, src_ip="fe80::1%" + "a" * 100)  # longer than the column
    assert client.post(f"{API}/alerts", json=body).status_code == 422
    assert client.post(f"{API}/alerts", json=dict(ALERT, src_ip="fe80::1")).status_code == 201


# --- 5. Size limits ---------------------------------------------------------


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("summary", "x" * 2001),
        ("details", {"note": "x" * 70_000}),
        ("details", {str(n): n for n in range(10_000)}),
        ("users", ["x" * 257]),
        ("users", ["x"] * 201),
        ("event_ids", ["x" * 129]),
        ("event_ids", ["x"] * 1001),
        ("techniques", [{"id": "T1", "name": "x" * 201}]),
        ("techniques", [{"id": "T1", "name": "x"}] * 51),
    ],
)
def test_oversized_alert_fields_are_refused(client, field, value):
    response = client.post(f"{API}/alerts", json={**ALERT, field: value})
    assert response.status_code == 422, response.text[:200]
    assert response.json()["detail"][0]["loc"][:2] == ["body", field]
    assert len(response.text) < 1000  # the answer does not repeat the oversized value


def test_values_at_the_limit_are_accepted(client):
    body = {
        **ALERT,
        "summary": "x" * 2000,
        "details": {"note": "x" * 65_000},
        "users": ["u" * 256] * 200,
        "event_ids": ["e" * 128] * 1000,
    }
    assert client.post(f"{API}/alerts", json=body).status_code == 201


def test_incident_description_has_a_limit(client):
    longest = {"title": "x", "description": "x" * 10_000}
    created = client.post(f"{API}/incidents", json=longest)
    assert created.status_code == 201
    too_long = {"title": "x", "description": "x" * 10_001}
    assert client.post(f"{API}/incidents", json=too_long).status_code == 422
    url = f"{API}/incidents/{created.json()['id']}"
    assert client.patch(url, json=too_long).status_code == 422


# --- 6. Other websites cannot change data -----------------------------------


@pytest.mark.parametrize(
    "origin", ["https://evil.example", "http://localhost:9999", "null", "http://[broken"]
)
def test_changes_from_other_websites_are_refused(client, origin):
    headers = {"Origin": origin}
    assert client.post(f"{API}/alerts/import", headers=headers).status_code == 403
    assert client.post(f"{API}/alerts", json=ALERT, headers=headers).status_code == 403
    assert client.get(f"{API}/alerts").json()["total"] == 0
    # Reading stays possible, but without the header that lets the page see it.
    read = client.get(f"{API}/alerts", headers=headers)
    assert "access-control-allow-origin" not in read.headers


@pytest.mark.parametrize(
    "headers",
    [
        {},  # curl, scripts, the dashboard's server
        {"Origin": "http://localhost:3000"},  # the dashboard
        {"Host": "127.0.0.1:8000", "Origin": "http://127.0.0.1:8000"},  # the docs at /docs
    ],
)
def test_changes_from_known_callers_still_work(client, headers):
    assert client.post(f"{API}/alerts/import", headers=headers).status_code == 200


# --- 7. A live stream ends when its key is revoked --------------------------


def new_key(client, role):
    with client.app.state.session_factory() as session:
        _, secret = create_api_key(session, role, role)
    return {"X-API-Key": secret}


def wait_for(condition, seconds=10):
    deadline = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < deadline, "timed out"
        time.sleep(0.02)


def test_stream_closes_soon_after_its_key_is_revoked(database_url):
    with make_client(database_url, auth_required=True) as client:
        factory = client.app.state.session_factory
        viewer = new_key(client, "viewer")
        with factory() as session:
            investigation = Investigation(mode="engine", status="running", request="")
            session.add(investigation)
            session.commit()
            investigation_id = investigation.id

        def add_step(seq, message):
            with factory() as session:
                session.add(
                    InvestigationStep(
                        investigation_id=investigation_id, seq=seq, kind="status", message=message
                    )
                )
                session.commit()

        add_step(1, "before revocation")
        answers = []
        url = f"{API}/investigations/{investigation_id}/events"
        # A daemon thread, so a stream that never closes cannot hang the test run.
        reader = threading.Thread(
            target=lambda: answers.append(client.get(url, headers=viewer)), daemon=True
        )
        reader.start()

        def key_was_used():
            with factory() as session:
                return session.scalar(select(ApiKey.last_used_at)) is not None

        wait_for(key_was_used)
        time.sleep(1.25)  # between two polls, so the revocation does not land on one
        assert reader.is_alive()

        with factory() as session:
            session.scalar(select(ApiKey)).revoked_at = investigations.utcnow()
            session.commit()
        add_step(2, "after revocation")
        reader.join(timeout=5)
        still_open = reader.is_alive()
        with factory() as session:  # lets a stream that ignored the revocation end
            session.get(Investigation, investigation_id).status = "failed"
            session.commit()
        reader.join(timeout=5)

        assert not still_open
        assert "before revocation" in answers[0].text
        assert "after revocation" not in answers[0].text
        assert "event: end" not in answers[0].text
        # A browser that reconnects is turned away.
        assert client.get(url, headers=viewer).status_code == 401


# --- 8. Internal errors stay in the server log ------------------------------


def test_failed_investigation_hides_the_error_but_logs_it(database_url, caplog):
    secret = "could not open /srv/private/config.toml"

    async def broken(spec, recorder):
        raise RuntimeError(secret)

    logger = logging.getLogger("sentinelx.backend.investigations")
    logger.disabled = False  # an earlier migration may have reconfigured logging
    with (
        make_client(database_url, runners={"engine": broken}) as client,
        caplog.at_level(logging.ERROR, logger=logger.name),
    ):
        incident_id = client.post(f"{API}/incidents", json={"title": "x"}).json()["id"]
        body = {"target_ip": "203.0.113.45", "incident_id": incident_id}
        started = client.post(f"{API}/investigations", json=body).json()
        url = f"{API}/investigations/{started['id']}"
        result = client.get(url).json()
        public = [
            client.get(path).text
            for path in (url, f"{url}/events", f"{API}/incidents/{incident_id}/timeline")
        ]

    assert result["status"] == "failed"
    message, reference = result["error"].rsplit("Reference: ", 1)
    assert "internal error" in message
    assert result["steps"][-1]["message"] == result["error"]
    assert all(secret not in text and "RuntimeError" not in text for text in public)
    # The reference leads to the full error in the server log.
    assert reference in caplog.text
    assert secret in caplog.text
