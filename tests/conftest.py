"""Test setup: every test run gets its own freshly generated synthetic lab.

The lab is written to a temporary folder and SENTINELX_DATA_DIR points there,
so tests never depend on (or overwrite) the developer's own data/ folder.
"""

import os
import tempfile
from pathlib import Path

import pytest

from sentinelx.synthetic.generate import write_lab

_LAB_DIR = tempfile.TemporaryDirectory(prefix="sentinelx-test-lab-")
os.environ["SENTINELX_DATA_DIR"] = _LAB_DIR.name
write_lab(Path(_LAB_DIR.name))


# ----- OpenTelemetry --------------------------------------------------------
# A tracer provider can be installed only once per process, so the first test
# that asks for `otel` installs one that keeps spans in memory, and every later
# test reuses it after clearing what earlier tests recorded.

_OTEL: tuple | None = None


@pytest.fixture
def otel():
    from opentelemetry.sdk.metrics.export import InMemoryMetricReader
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

    from sentinelx import telemetry

    global _OTEL
    if _OTEL is None:
        exporter, reader = InMemorySpanExporter(), InMemoryMetricReader()
        assert telemetry.configure_telemetry(
            "sentinelx-test",
            span_exporter=exporter,
            metric_reader=reader,
            instrument_libraries=False,
        )
        _OTEL = (exporter, reader)
    exporter, reader = _OTEL
    exporter.clear()
    return _Recorded(exporter, reader)


class _Recorded:
    def __init__(self, exporter, reader):
        self._exporter, self._reader = exporter, reader

    def spans(self, name: str | None = None) -> list:
        spans = list(self._exporter.get_finished_spans())
        return [s for s in spans if name is None or s.name == name]

    def metric_points(self, metric: str) -> list:
        """Every data point recorded so far for one metric (cumulative)."""
        data = self._reader.get_metrics_data()
        points = []
        for resource in data.resource_metrics if data else []:
            for scope in resource.scope_metrics:
                for m in scope.metrics:
                    if m.name == metric:
                        points.extend(m.data.data_points)
        return points
