"""Tracing in the API: request spans, and one linked trace per investigation."""

from fastapi.testclient import TestClient
from local_mcp import LocalGateway, engine_tools
from opentelemetry.trace import SpanKind

from sentinelx.backend import investigations
from sentinelx.backend.app import create_app
from sentinelx.backend.config import get_settings

API = "/api/v1"


def traced_client(database_url):
    async def engine(spec, recorder):
        return await investigations.run_engine(spec, recorder, tools=engine_tools())

    settings = get_settings()
    app = create_app(
        type(settings)(
            database_url=database_url,
            siem_dir=settings.siem_dir,
            cors_origins=(),
            otel_enabled=True,
        ),
        runners={"engine": engine},
        gateway=LocalGateway(),
    )
    return TestClient(app, base_url="http://localhost")


def server_spans(otel):
    return [s for s in otel.spans() if s.kind is SpanKind.SERVER]


def test_requests_get_server_spans_but_health_checks_do_not(otel, database_url):
    with traced_client(database_url) as client:
        assert client.get(f"{API}/health").status_code == 200
        assert client.get(f"{API}/alerts").status_code == 200

    spans = server_spans(otel)
    assert [s.attributes["http.route"] for s in spans] == [f"{API}/alerts"]
    # Older and newer HTTP semantic conventions name the status code differently.
    attributes = spans[0].attributes
    assert attributes.get("http.status_code", attributes.get("http.response.status_code")) == 200


def test_an_investigation_is_its_own_trace_linked_to_the_request(otel, database_url):
    with traced_client(database_url) as client:
        response = client.post(
            f"{API}/investigations", json={"mode": "engine", "target_ip": "203.0.113.45"}
        )
        assert response.status_code == 202
        body = client.get(f"{API}/investigations/{response.json()['id']}").json()
    assert body["status"] == "completed", body["error"]

    (post,) = [s for s in server_spans(otel) if s.name.startswith("POST")]
    (run,) = otel.spans("investigation engine")
    assert run.parent is None
    assert run.context.trace_id != post.context.trace_id
    # The link points into the request's trace (at the span FastAPI opens for
    # the background task, a child of the POST span).
    assert [link.context.trace_id for link in run.links] == [post.context.trace_id]
    assert run.attributes["sentinelx.investigation.id"] == body["id"]
    assert run.attributes["sentinelx.investigation.status"] == "completed"
    assert run.attributes["sentinelx.verdict"] == body["verdict"]

    points = otel.metric_points("sentinelx.investigations")
    assert any(p.attributes["sentinelx.investigation.status"] == "completed" for p in points)
