"""HTTP-level tests for the SentinelX backend (alerts, incidents, timeline)."""

API = "/api/v1"

ALERT = {
    "rule": "anomaly_test",
    "source": "ml",
    "severity": "medium",
    "src_ip": "198.51.100.77",
    "users": ["kchen"],
    "first_seen": "2026-10-06T10:00:00Z",
    "last_seen": "2026-10-06T10:05:00Z",
    "techniques": [],
    "summary": "Unusual login pattern for kchen",
}


def import_alerts(client):
    response = client.post(f"{API}/alerts/import")
    assert response.status_code == 200, response.text
    return response.json()


def test_health_reports_database(client):
    body = client.get(f"{API}/health").json()
    assert body["status"] == "ok"
    assert body["database"] == "ok"


def test_import_creates_detection_alerts_once(client):
    first = import_alerts(client)
    assert first["events_scanned"] > 0
    assert first["created"] >= 2
    assert first["skipped_duplicates"] == 0

    second = import_alerts(client)
    assert second["created"] == 0
    assert second["skipped_duplicates"] == first["created"]

    page = client.get(f"{API}/alerts").json()
    assert page["total"] == first["created"]
    rules = {alert["rule"] for alert in page["items"]}
    assert {"brute_force", "password_spray"} <= rules
    brute = next(a for a in page["items"] if a["rule"] == "brute_force")
    assert brute["src_ip"] == "203.0.113.45"
    assert brute["first_seen"].endswith("+00:00") or brute["first_seen"].endswith("Z")
    assert any(t["id"] == "T1110.001" for t in brute["techniques"])


def test_alert_filters_and_pagination(client):
    import_alerts(client)
    spray = client.get(f"{API}/alerts", params={"src_ip": "192.0.2.77"}).json()
    assert all(a["src_ip"] == "192.0.2.77" for a in spray["items"])
    page = client.get(f"{API}/alerts", params={"limit": 1}).json()
    assert len(page["items"]) == 1
    assert page["total"] >= 2
    assert client.get(f"{API}/alerts", params={"severity": "bogus"}).status_code == 422


def test_create_alert_validates_and_rejects_duplicates(client):
    created = client.post(f"{API}/alerts", json=ALERT)
    assert created.status_code == 201, created.text
    assert created.json()["status"] == "new"
    assert client.post(f"{API}/alerts", json=ALERT).status_code == 409

    naive = dict(ALERT, first_seen="2026-10-06T10:00:00", rule="other")
    assert client.post(f"{API}/alerts", json=naive).status_code == 422
    bad_ip = dict(ALERT, src_ip="not-an-ip", rule="other")
    assert client.post(f"{API}/alerts", json=bad_ip).status_code == 422
    backwards = dict(ALERT, rule="other", last_seen="2026-10-06T09:00:00Z")
    assert client.post(f"{API}/alerts", json=backwards).status_code == 409


def test_update_and_missing_alert(client):
    alert_id = client.post(f"{API}/alerts", json=ALERT).json()["id"]
    updated = client.patch(f"{API}/alerts/{alert_id}", json={"status": "closed"})
    assert updated.json()["status"] == "closed"
    assert client.get(f"{API}/alerts/99999").status_code == 404


def test_incident_lifecycle_and_timeline(client):
    import_alerts(client)
    alerts = client.get(f"{API}/alerts").json()["items"]
    brute = next(a for a in alerts if a["rule"] == "brute_force")

    response = client.post(
        f"{API}/incidents",
        json={"title": "Brute force on jsmith", "alert_ids": [brute["id"]]},
    )
    assert response.status_code == 201, response.text
    incident = response.json()
    assert incident["severity"] == brute["severity"]
    assert incident["status"] == "open"
    assert [a["id"] for a in incident["alerts"]] == [brute["id"]]
    assert incident["alerts"][0]["status"] == "triaged"

    updated = client.patch(
        f"{API}/incidents/{incident['id']}", json={"status": "investigating"}
    ).json()
    assert updated["status"] == "investigating"
    assert any(n["kind"] == "status_change" for n in updated["notes"])

    note = client.post(f"{API}/incidents/{incident['id']}/notes", json={"message": "Called jsmith"})
    assert note.status_code == 201

    timeline = client.get(f"{API}/incidents/{incident['id']}/timeline").json()
    kinds = [entry["kind"] for entry in timeline["entries"]]
    assert kinds[0] == "alert"  # the attack happened before anyone opened the case
    assert "note" in kinds
    timestamps = [entry["timestamp"] for entry in timeline["entries"]]
    assert timestamps == sorted(timestamps)

    listing = client.get(f"{API}/incidents").json()
    assert listing["total"] == 1
    assert listing["items"][0]["alert_count"] == 1


def test_alert_cannot_join_two_incidents(client):
    alert_id = client.post(f"{API}/alerts", json=ALERT).json()["id"]
    first = client.post(f"{API}/incidents", json={"title": "A", "alert_ids": [alert_id]}).json()
    second = client.post(f"{API}/incidents", json={"title": "B"}).json()
    assert second["severity"] == "medium"
    response = client.post(f"{API}/incidents/{second['id']}/alerts", json={"alert_ids": [alert_id]})
    assert response.status_code == 409
    again = client.post(f"{API}/incidents/{first['id']}/alerts", json={"alert_ids": [alert_id]})
    assert again.status_code == 200
    assert (
        client.post(f"{API}/incidents", json={"title": "C", "alert_ids": [12345]}).status_code
        == 404
    )


def test_cors_allows_dashboard_origin(client):
    response = client.options(
        f"{API}/alerts",
        headers={"Origin": "http://localhost:3000", "Access-Control-Request-Method": "GET"},
    )
    assert response.headers.get("access-control-allow-origin") == "http://localhost:3000"


def test_import_survives_a_damaged_log_record(client, tmp_path, caplog):
    from sentinelx.backend import services
    from sentinelx.synthetic.generate import write_lab

    write_lab(tmp_path)
    log = tmp_path / "siem" / "auth_events.jsonl"
    log.write_text('{"outcome": "failure"}\n' + log.read_text(encoding="utf-8"), encoding="utf-8")
    with client.app.state.session_factory() as session:
        result = services.import_detection_alerts(session, tmp_path / "siem")
    assert result.events_scanned == 92
    assert result.created + result.skipped_duplicates == 2
    assert "skipped 1 damaged record" in caplog.text
