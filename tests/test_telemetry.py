"""OpenTelemetry: off by default, and when on, one trace per investigation.

The `otel` fixture (tests/conftest.py) keeps finished spans in memory.
"""

import asyncio
import dataclasses
import json
import os
import subprocess
import sys
import tempfile

from opentelemetry.trace import StatusCode

from sentinelx import telemetry
from sentinelx.agentic.runner import run_agent_local
from sentinelx.mcp_client import MCPConnectionManager
from sentinelx.mcp_client.registry import DEFAULT_SERVERS, ServerSpec

ATTACKER_IP = "203.0.113.45"


def test_off_unless_enabled():
    assert not telemetry.is_enabled({})
    assert not telemetry.is_enabled({"SENTINELX_OTEL_ENABLED": "no"})
    assert telemetry.is_enabled({"SENTINELX_OTEL_ENABLED": "true"})
    assert telemetry.is_enabled({"SENTINELX_OTEL_ENABLED": " 1 "})


def test_a_fresh_process_installs_no_provider_by_default():
    """With the variable unset, instrumented code runs against the no-op API."""
    script = (
        "from opentelemetry import trace\n"
        "from sentinelx import telemetry\n"
        "import sentinelx.agentic.graph, sentinelx.backend.app\n"
        "print(telemetry.configure_telemetry('x'), type(trace.get_tracer_provider()).__name__)\n"
    )
    env = {k: v for k, v in os.environ.items() if not k.startswith(("SENTINELX_OTEL", "OTEL_"))}
    out = subprocess.run(
        [sys.executable, "-c", script], env=env, capture_output=True, text=True, check=True
    )
    assert out.stdout.split() == ["False", "ProxyTracerProvider"]


def test_tool_call_span_records_outcome_but_not_argument_values(otel):
    async def scenario():
        manager = MCPConnectionManager(servers=())
        return await manager.call("no_such_tool", {"ip": "10.9.8.7"}, "agent")

    result = asyncio.run(scenario())
    assert result.denied
    (span,) = otel.spans("mcp.tool_call no_such_tool")
    assert span.attributes["gen_ai.tool.name"] == "no_such_tool"
    assert span.attributes["sentinelx.role"] == "agent"
    assert span.attributes["sentinelx.tool.outcome"] == "denied"
    assert tuple(span.attributes["sentinelx.tool.argument_names"]) == ("ip",)
    assert span.status.status_code is StatusCode.ERROR
    assert "10.9.8.7" not in json.dumps(dict(span.attributes), default=str)

    points = otel.metric_points("sentinelx.mcp.tool_calls")
    mine = [p for p in points if p.attributes.get("gen_ai.tool.name") == "no_such_tool"]
    assert mine and mine[0].value >= 1
    assert mine[0].attributes["sentinelx.tool.outcome"] == "denied"


def test_agent_run_is_one_tree_of_node_spans(otel):
    run = asyncio.run(run_agent_local(f"Investigate logins from {ATTACKER_IP}"))
    assert run.status == "completed"

    (root,) = otel.spans("agent.run")
    assert root.parent is None
    assert root.attributes["sentinelx.agent.status"] == "completed"
    assert root.attributes["sentinelx.verdict"] == "malicious"
    assert root.attributes["sentinelx.agent.tool_calls"] > 0

    nodes = [s for s in otel.spans() if s.name.startswith("agent.") and s is not root]
    names = {s.name for s in nodes}
    assert {"agent.intake", "agent.plan", "agent.act", "agent.assess", "agent.report"} <= names
    # Every node is a child of the run, in the same trace.
    assert all(s.parent.span_id == root.context.span_id for s in nodes)
    assert all(s.context.trace_id == root.context.trace_id for s in nodes)

    acts = otel.spans("agent.act")
    assert len(acts) == root.attributes["sentinelx.agent.tool_calls"]
    assert all(s.attributes["gen_ai.tool.name"] for s in acts)
    (assess,) = otel.spans("agent.assess")
    assert assess.attributes["sentinelx.verdict"] == "malicious"


def test_pausing_for_approval_is_an_event_not_an_error(otel):
    run = asyncio.run(
        run_agent_local(f"Investigate logins from {ATTACKER_IP}", approval_mode="interrupt")
    )
    assert run.status == "awaiting_approval"
    (approve,) = otel.spans("agent.approve")
    assert [e.name for e in approve.events] == ["agent.paused_for_approval"]
    assert approve.status.status_code is not StatusCode.ERROR


def test_child_servers_get_the_hosts_telemetry_settings(monkeypatch):
    monkeypatch.setenv("SENTINELX_OTEL_ENABLED", "true")
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://collector:4318")
    monkeypatch.setenv("OTEL_SERVICE_NAME", "sentinelx-api")
    env = DEFAULT_SERVERS[0].child_env()
    assert env["SENTINELX_OTEL_ENABLED"] == "true"
    assert env["OTEL_EXPORTER_OTLP_ENDPOINT"] == "http://collector:4318"
    assert "OTEL_SERVICE_NAME" not in env  # each server names itself


def _console_spans(text: str) -> list[dict]:
    """Pull the JSON span objects the console exporter wrote out of a log."""
    decoder, spans, i = json.JSONDecoder(), [], 0
    while (i := text.find("{", i)) != -1:
        try:
            obj, end = decoder.raw_decode(text, i)
        except json.JSONDecodeError:
            i += 1
            continue
        if isinstance(obj, dict) and "context" in obj and "name" in obj:
            spans.append(obj)
        i = end
    return spans


def test_one_trace_continues_inside_the_mcp_server_process(otel):
    """The host's trace id travels in the request's _meta; the server continues it."""
    siem: ServerSpec = dataclasses.replace(
        DEFAULT_SERVERS[0],
        env={"SENTINELX_OTEL_ENABLED": "true", "SENTINELX_OTEL_EXPORTER": "console"},
    )

    with tempfile.TemporaryFile("w+") as errlog:

        async def scenario():
            async with MCPConnectionManager(servers=(siem,), errlog=errlog) as manager:
                return await manager.call("correlate_ip_activity", {"ip": ATTACKER_IP}, "agent")

        result = asyncio.run(scenario())
        assert result.success, result.error
        errlog.seek(0)
        server_spans = _console_spans(errlog.read())

    (call,) = otel.spans("mcp.tool_call correlate_ip_activity")
    assert call.attributes["sentinelx.mcp.server"] == "sentinelx-siem"
    # The MCP SDK's client span sits inside ours ...
    (send,) = otel.spans("MCP send tools/call correlate_ip_activity")
    assert send.parent.span_id == call.context.span_id
    # ... and the server's span, recorded in another process, is its child.
    handled = [s for s in server_spans if s["name"] == "tools/call correlate_ip_activity"]
    assert handled, server_spans
    assert handled[0]["context"]["trace_id"] == f"0x{call.context.trace_id:032x}"
    assert handled[0]["parent_id"] == f"0x{send.context.span_id:016x}"
    assert handled[0]["resource"]["attributes"]["service.name"] == "sentinelx-siem"


def test_api_database_queries_become_spans():
    """Run in a fresh process: library instrumentation patches SQLAlchemy globally."""
    script = (
        "from opentelemetry.sdk.trace.export.in_memory_span_exporter import"
        " InMemorySpanExporter\n"
        "from sqlalchemy import text\n"
        "from sentinelx import telemetry\n"
        "from sentinelx.backend.db import make_engine\n"
        "spans = InMemorySpanExporter()\n"
        "telemetry.configure_telemetry('t', span_exporter=spans, instrument_libraries=True)\n"
        "with make_engine('sqlite://').connect() as c:\n"
        "    c.execute(text('SELECT 1'))\n"
        "print([s.name for s in spans.get_finished_spans()])\n"
    )
    out = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    assert "SELECT" in out.stdout, out.stdout
