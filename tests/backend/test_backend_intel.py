"""Anomaly, threat-intel, knowledge and MCP-health endpoints (through the gateway)."""

import pytest
from local_mcp import LocalGateway

API = "/api/v1"


def make_client(database_url, gateway):
    from fastapi.testclient import TestClient

    from sentinelx.backend.app import create_app
    from sentinelx.backend.config import get_settings

    settings = get_settings()
    app = create_app(
        type(settings)(database_url=database_url, siem_dir=settings.siem_dir, cors_origins=()),
        gateway=gateway,
    )
    return TestClient(app, base_url="http://localhost")


@pytest.fixture
def client(database_url):
    with make_client(database_url, LocalGateway()) as test_client:
        yield test_client


def test_anomalies_with_model_card(client):
    body = client.get(f"{API}/anomalies", params={"limit": 3}).json()
    assert body["simulated"] is True
    assert 0 < len(body["windows"]) <= 3
    assert all(w["is_anomaly"] for w in body["windows"])
    assert body["model_card"]["threshold"] == pytest.approx(body["threshold"], abs=1e-3)
    first = body["windows"][0]
    assert first["top_features"] and first["event_ids"]

    everything = client.get(f"{API}/anomalies", params={"limit": 50, "include_normal": True})
    assert len(everything.json()["windows"]) == 50
    assert client.get(f"{API}/anomalies", params={"limit": 0}).status_code == 422


def test_anomalies_for_one_ip(client):
    body = client.get(f"{API}/anomalies/ip/203.0.113.45").json()
    assert body["found"] is True and body["windows"]
    assert client.get(f"{API}/anomalies/ip/not-an-ip").status_code == 422


@pytest.mark.parametrize(
    ("kind", "value", "label"),
    [
        ("ip", "203.0.113.45", "suspicious"),
        ("ip", "198.51.100.200", "unknown"),
        ("cve", "CVE-2021-44228", "known_exploited"),
    ],
)
def test_threat_intel_has_one_shape_for_every_type(client, kind, value, label):
    body = client.get(f"{API}/threat-intel", params={"type": kind, "value": value}).json()
    assert body["type"] == kind
    assert body["label"] == label
    assert body["simulated"] is True
    assert body["details"]  # the tool's full answer is kept


def test_threat_intel_rejects_bad_input(client):
    bad = client.get(f"{API}/threat-intel", params={"type": "sha256", "value": "abc"})
    assert bad.status_code == 422
    assert "SHA-256" in bad.json()["detail"]
    assert (
        client.get(f"{API}/threat-intel", params={"type": "url", "value": "x"}).status_code == 422
    )


def test_knowledge_search_returns_cited_passages(client):
    body = client.get(
        f"{API}/knowledge/search", params={"q": "password spraying", "limit": 3}
    ).json()
    assert 0 < body["count"] <= 3
    assert all(p["kind"] == "retrieved_knowledge" for p in body["results"])
    assert body["results"][0]["citation"]["doc_id"]
    doc_id = body["results"][0]["citation"]["doc_id"]
    assert client.get(f"{API}/knowledge/documents/{doc_id}").status_code == 200
    assert client.get(f"{API}/knowledge/documents/no-such-doc").status_code == 422


def test_unavailable_server_is_503(database_url):
    with make_client(database_url, LocalGateway(unavailable={"sentinelx-anomaly"})) as client:
        assert client.get(f"{API}/anomalies").status_code == 503


def test_mcp_health_and_tools(client):
    servers = client.get(f"{API}/mcp/servers").json()
    assert servers[0]["healthy"] is True
    tools = client.get(f"{API}/mcp/tools").json()
    assert tools[0]["permission_class"] == "read"
