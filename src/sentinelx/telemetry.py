"""OpenTelemetry tracing and metrics for SentinelX, off unless you turn it on.

How it fits together:

  * Code all over SentinelX asks for `tracer` and the instruments below and
    records spans and measurements. These come from the OpenTelemetry *API*,
    which does nothing until a provider is installed, so with telemetry off
    every call is a cheap no-op and nothing leaves the process.
  * `configure_telemetry()` installs the *SDK* providers (the parts that keep
    spans and send them somewhere). Each process calls it once at startup: the
    API, the CLI host, and every MCP server child process.
  * Spans cross process boundaries through W3C trace context: the MCP Python
    SDK writes a `traceparent` into each request's `_meta`, and the server
    continues the same trace. So one investigation becomes one trace that runs
    through the API, the agent, the MCP client and each MCP server.

Turn it on with environment variables:

  SENTINELX_OTEL_ENABLED=true          install the providers (default: off)
  SENTINELX_OTEL_EXPORTER=otlp         otlp (default) or console
  OTEL_EXPORTER_OTLP_ENDPOINT=...      where to send OTLP/HTTP, e.g. http://localhost:4318
  OTEL_SERVICE_NAME=...                override the service name

Every standard OTEL_* variable the SDK understands still works.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Mapping
from typing import Any

from opentelemetry import metrics, trace

TRUTHY = ("1", "true", "yes", "on")
INSTRUMENTATION_NAME = "sentinelx"

# Proxy objects: they forward to whatever provider is installed later, and do
# nothing while none is. Safe to import and use from anywhere.
tracer = trace.get_tracer(INSTRUMENTATION_NAME)
meter = metrics.get_meter(INSTRUMENTATION_NAME)

tool_calls = meter.create_counter(
    "sentinelx.mcp.tool_calls",
    unit="{call}",
    description="MCP tool calls made by SentinelX, by server, tool, role and outcome.",
)
tool_call_duration = meter.create_histogram(
    "sentinelx.mcp.tool_call.duration",
    unit="ms",
    description="How long MCP tool calls took, including policy checks and retries.",
)
investigations = meter.create_counter(
    "sentinelx.investigations",
    unit="{investigation}",
    description="Investigations finished by the API, by mode and status.",
)
investigation_duration = meter.create_histogram(
    "sentinelx.investigation.duration",
    unit="s",
    description="How long investigations took from start to finish.",
)

_configured = False


def is_enabled(environ: Mapping[str, str] | None = None) -> bool:
    env = os.environ if environ is None else environ
    return env.get("SENTINELX_OTEL_ENABLED", "").strip().lower() in TRUTHY


def is_configured() -> bool:
    """True once this process has installed real providers."""
    return _configured


def configure_telemetry(
    service_name: str,
    *,
    environ: Mapping[str, str] | None = None,
    span_exporter: Any = None,
    metric_reader: Any = None,
    instrument_libraries: bool = False,
    batch_delay_ms: int | None = None,
) -> bool:
    """Install tracing and metrics providers for this process, once.

    Returns True when telemetry is on (now or from an earlier call). With
    SENTINELX_OTEL_ENABLED unset this does nothing and returns False, unless
    a test passes its own `span_exporter`.

    `instrument_libraries` also traces database queries (the API turns it on).
    `batch_delay_ms` shortens how long finished spans wait before being sent.
    MCP servers use it because they are stopped when the host closes them and
    could otherwise lose their last few spans.
    """
    global _configured
    if _configured:
        return True
    env = os.environ if environ is None else environ
    if span_exporter is None and not is_enabled(env):
        return False

    # Imported here: with telemetry off, none of this setup code runs.
    from opentelemetry.sdk.metrics import MeterProvider
    from opentelemetry.sdk.metrics.export import PeriodicExportingMetricReader
    from opentelemetry.sdk.resources import SERVICE_NAME, Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor, SimpleSpanProcessor

    resource = Resource.create({SERVICE_NAME: env.get("OTEL_SERVICE_NAME") or service_name})
    exporter_kind = env.get("SENTINELX_OTEL_EXPORTER", "otlp").strip().lower()

    tracer_provider = TracerProvider(resource=resource)
    if span_exporter is not None:
        # Tests: export each span as soon as it ends, so assertions see it.
        tracer_provider.add_span_processor(SimpleSpanProcessor(span_exporter))
    else:
        options = {"schedule_delay_millis": batch_delay_ms} if batch_delay_ms else {}
        tracer_provider.add_span_processor(
            BatchSpanProcessor(_span_exporter(exporter_kind), **options)
        )
    trace.set_tracer_provider(tracer_provider)

    if metric_reader is None and span_exporter is None:
        metric_reader = PeriodicExportingMetricReader(_metric_exporter(exporter_kind))
    if metric_reader is not None:
        metrics.set_meter_provider(MeterProvider(resource=resource, metric_readers=[metric_reader]))

    if instrument_libraries:
        # Database spans for every SQLAlchemy engine created from now on.
        # Telemetry must never stop SentinelX from starting, so a library that
        # cannot be instrumented is reported and skipped.
        try:
            from opentelemetry.instrumentation.sqlalchemy import SQLAlchemyInstrumentor

            SQLAlchemyInstrumentor().instrument()
        except Exception as error:  # noqa: BLE001
            print(f"SentinelX telemetry: SQLAlchemy not traced ({error})", file=sys.stderr)

    _configured = True
    return True


def _span_exporter(kind: str):
    if kind == "console":
        from opentelemetry.sdk.trace.export import ConsoleSpanExporter

        # stderr, never stdout: an MCP server's stdout *is* the protocol channel,
        # and one stray line there breaks the connection to the host.
        return ConsoleSpanExporter(out=sys.stderr)
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

    return OTLPSpanExporter()  # reads OTEL_EXPORTER_OTLP_ENDPOINT itself


def _metric_exporter(kind: str):
    if kind == "console":
        from opentelemetry.sdk.metrics.export import ConsoleMetricExporter

        return ConsoleMetricExporter(out=sys.stderr)
    from opentelemetry.exporter.otlp.proto.http.metric_exporter import OTLPMetricExporter

    return OTLPMetricExporter()


def shutdown_telemetry() -> None:
    """Send any spans and metrics still waiting in memory, then stop."""
    for provider in (trace.get_tracer_provider(), metrics.get_meter_provider()):
        shutdown = getattr(provider, "shutdown", None)
        if shutdown is not None and _configured:
            shutdown()


def instrument_fastapi(app: Any) -> None:
    """Add a server span (and HTTP metrics) for every API request."""
    from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor

    FastAPIInstrumentor.instrument_app(
        app,
        # The health check runs every few seconds; tracing it is only noise.
        excluded_urls="/api/v1/health",
        # Skip the per-chunk receive/send spans, which make SSE streams unreadable.
        exclude_spans=["receive", "send"],
    )


def mark_error(span: trace.Span, message: str | None) -> None:
    """Flag a span as failed so trace viewers show it in red."""
    span.set_status(trace.Status(trace.StatusCode.ERROR, message))


__all__ = [
    "configure_telemetry",
    "instrument_fastapi",
    "investigation_duration",
    "investigations",
    "is_configured",
    "is_enabled",
    "mark_error",
    "shutdown_telemetry",
    "meter",
    "tool_call_duration",
    "tool_calls",
    "tracer",
]
