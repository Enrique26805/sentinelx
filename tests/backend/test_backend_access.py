"""API keys, roles, the audit log, case files and approval decisions."""

import re

import pytest

from sentinelx.backend.auth import create_api_key
from sentinelx.incidents.store import IncidentStore

API = "/api/v1"
ALERT = {
    "rule": "access_test",
    "severity": "low",
    "first_seen": "2026-10-06T10:00:00Z",
    "last_seen": "2026-10-06T10:01:00Z",
    "summary": "test alert",
}


def make_client(database_url, **overrides):
    from fastapi.testclient import TestClient

    from sentinelx.backend.app import create_app
    from sentinelx.backend.config import get_settings

    settings = get_settings()
    app = create_app(
        type(settings)(
            database_url=database_url, siem_dir=settings.siem_dir, cors_origins=(), **overrides
        )
    )
    return TestClient(app, base_url="http://localhost")


def new_key(client, name, role):
    with client.app.state.session_factory() as session:
        _, secret = create_api_key(session, name, role)
    return {"X-API-Key": secret}


@pytest.fixture
def client(database_url):
    with make_client(database_url) as test_client:
        yield test_client


def test_anonymous_is_an_analyst_when_auth_is_optional(client):
    me = client.get(f"{API}/me").json()
    assert me == {
        "name": "anonymous",
        "role": "analyst",
        "authenticated": False,
        "auth_required": False,
    }
    assert client.post(f"{API}/alerts", json=ALERT).status_code == 201
    # Admin actions always need a real admin key.
    assert client.get(f"{API}/api-keys").status_code == 401
    assert client.get(f"{API}/audit").status_code == 401


def test_roles_are_enforced(client):
    admin = new_key(client, "enrique", "admin")
    created = client.post(
        f"{API}/api-keys", json={"name": "intern", "role": "viewer"}, headers=admin
    )
    assert created.status_code == 201
    viewer = {"X-API-Key": created.json()["key"]}
    assert created.json()["key"].startswith("sx_")

    assert client.get(f"{API}/alerts", headers=viewer).status_code == 200
    assert client.post(f"{API}/alerts", json=ALERT, headers=viewer).status_code == 403
    assert client.get(f"{API}/api-keys", headers=viewer).status_code == 403
    assert client.get(f"{API}/alerts", headers={"X-API-Key": "sx_wrong"}).status_code == 401

    listed = client.get(f"{API}/api-keys", headers=admin).json()
    assert {k["name"] for k in listed} == {"enrique", "intern"}
    assert all("key" not in k and "key_hash" not in k for k in listed)

    revoked = client.delete(f"{API}/api-keys/{created.json()['id']}", headers=admin)
    assert revoked.json()["revoked_at"] is not None
    assert client.get(f"{API}/alerts", headers=viewer).status_code == 401


def test_audit_log_records_who_did_what(client):
    analyst = new_key(client, "sam", "analyst")
    admin = new_key(client, "enrique", "admin")
    alert_id = client.post(f"{API}/alerts", json=ALERT, headers=analyst).json()["id"]
    client.patch(f"{API}/alerts/{alert_id}", json={"status": "closed"}, headers=analyst)
    client.post(f"{API}/incidents", json={"title": "x"})  # anonymous

    events = client.get(f"{API}/audit", headers=admin).json()["items"]
    actions = [(e["actor"], e["action"]) for e in events]
    assert ("sam", "alert.create") in actions
    assert ("sam", "alert.update") in actions
    assert ("anonymous", "incident.create") in actions
    only = client.get(f"{API}/audit", params={"action": "alert.update"}, headers=admin).json()
    assert only["total"] == 1


def test_required_auth_blocks_anonymous_requests(database_url):
    with make_client(database_url, auth_required=True) as client:
        health = client.get(f"{API}/health").json()
        assert health["auth_required"] is True  # health stays open for monitoring
        assert client.get(f"{API}/alerts").status_code == 401
        viewer = new_key(client, "watcher", "viewer")
        assert client.get(f"{API}/alerts", headers=viewer).status_code == 200
        # EventSource cannot send headers, so the stream also takes ?api_key=.
        assert client.get(f"{API}/investigations/1/events").status_code == 401
        key = viewer["X-API-Key"]
        stream = client.get(f"{API}/investigations/1/events", params={"api_key": key})
        assert stream.status_code == 404  # authenticated; the investigation just doesn't exist
        # ...but only there: other routes ignore the query parameter.
        assert client.get(f"{API}/alerts", params={"api_key": key}).status_code == 401
        # A path that merely ends in /events is not the stream (here a case ID).
        lookalike = f"{API}/cases/events"
        assert client.get(lookalike, params={"api_key": key}).status_code == 401
        assert client.get(lookalike, headers=viewer).status_code == 404


def test_every_route_except_health_needs_a_key(database_url):
    """Walk the API contract, so a new route that forgets its role check fails here."""
    with make_client(database_url, auth_required=True) as client:
        unprotected = []
        checked = 0
        for path, operations in client.app.openapi()["paths"].items():
            url = re.sub(r"{[^}]+}", "1", path)
            for method in operations:
                if path == f"{API}/health":
                    continue
                checked += 1
                if client.request(method, url).status_code != 401:
                    unprotected.append(f"{method.upper()} {path}")
        assert checked > 20  # guards against the loop silently checking nothing
        assert unprotected == []


def test_updating_an_incident_needs_an_analyst_and_is_audited(client):
    admin = new_key(client, "enrique", "admin")
    analyst = new_key(client, "sam", "analyst")
    viewer = new_key(client, "watcher", "viewer")
    incident = client.post(f"{API}/incidents", json={"title": "x"}, headers=analyst).json()
    url = f"{API}/incidents/{incident['id']}"
    close = {"status": "closed"}

    assert client.patch(url, json=close, headers=viewer).status_code == 403
    assert client.patch(url, json=close, headers={"X-API-Key": "sx_wrong"}).status_code == 401
    assert client.get(url, headers=viewer).json()["status"] == "open"

    assert client.patch(url, json=close, headers=analyst).json()["status"] == "closed"
    events = client.get(f"{API}/audit", params={"action": "incident.update"}, headers=admin).json()
    assert events["total"] == 1  # the refused attempts changed nothing
    event = events["items"][0]
    assert (event["actor"], event["role"]) == ("sam", "analyst")
    assert event["target"] == f"incident {incident['id']}"
    assert event["detail"] == {"status": "closed"}


def test_too_many_active_investigations_is_429(database_url):
    from sentinelx.backend.models import Investigation

    with make_client(database_url, max_active_investigations=1) as client:
        with client.app.state.session_factory() as session:
            session.add(Investigation(mode="engine", status="running", request=""))
            session.commit()
        response = client.post(f"{API}/investigations", json={"target_ip": "203.0.113.45"})
        assert response.status_code == 429
        assert response.headers["retry-after"] == "10"


def test_cases_and_approval_decisions(client):
    store = IncidentStore()
    case = store.create_incident("Brute force on jsmith", "Test case", severity="high")
    approval = store.request_approval(
        case["id"], "disable_account", "jsmith", "Password likely compromised"
    )
    incident = client.post(f"{API}/incidents", json={"title": "Brute force"}).json()
    with client.app.state.session_factory() as session:
        from sentinelx.backend.models import Incident

        session.get(Incident, incident["id"]).case_ref = case["id"]
        session.commit()

    assert any(c["id"] == case["id"] for c in client.get(f"{API}/cases").json())
    detail = client.get(f"{API}/cases/{case['id']}").json()
    assert detail["approvals"][0]["id"] == approval["id"]
    assert client.get(f"{API}/cases/INC-9999").status_code == 404
    pending = client.get(f"{API}/approvals", params={"status": "pending"}).json()
    assert approval["id"] in {a["id"] for a in pending}

    url = f"{API}/approvals/{approval['id']}/decision"
    decision = {"decision": "approved", "note": "Confirmed with the user's manager"}
    assert client.post(url, json=decision).status_code == 401  # anonymous
    analyst = new_key(client, "sam", "analyst")
    assert client.post(url, json=decision, headers=analyst).status_code == 403
    admin = new_key(client, "enrique", "admin")
    decided = client.post(url, json=decision, headers=admin)
    assert decided.status_code == 200, decided.text
    assert decided.json()["status"] == "approved"
    assert decided.json()["decided_by"] == "enrique"
    assert client.post(url, json=decision, headers=admin).status_code == 409
    missing = client.post(f"{API}/approvals/APR-9999/decision", json=decision, headers=admin)
    assert missing.status_code == 404
    bad = client.post(url, json={"decision": "maybe"}, headers=admin)
    assert bad.status_code == 422

    notes = client.get(f"{API}/incidents/{incident['id']}").json()["notes"]
    assert any("No action was executed" in n["message"] for n in notes)
    audit = client.get(f"{API}/audit", params={"action": "approval.decide"}, headers=admin)
    assert audit.json()["items"][0]["target"] == approval["id"]
