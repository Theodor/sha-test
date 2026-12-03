from __future__ import annotations

import logging
import subprocess
import sys

import pytest
from opentelemetry.sdk._logs import LoggingHandler
from opentelemetry.sdk._logs.export import InMemoryLogRecordExporter
from opentelemetry.sdk.metrics.export import InMemoryMetricReader
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import NoOpTracer

import aij.core.telemetry as tel
from aij.core.logging import LOGGER_NAME, StdoutHandler
from aij.core.telemetry import Telemetry, get_telemetry, init_telemetry


class _ShutdownSpy(InMemorySpanExporter):
    def __init__(self) -> None:
        super().__init__()
        self.shutdown_called = False

    def shutdown(self) -> None:
        self.shutdown_called = True
        super().shutdown()


def test_returns_bound_handles() -> None:
    t = init_telemetry(
        "test",
        span_exporter=InMemorySpanExporter(),
        log_exporter=InMemoryLogRecordExporter(),
        metric_reader=InMemoryMetricReader(),
    )
    assert isinstance(t, Telemetry)
    assert t.tracer is not None
    assert t.meter is not None
    assert t.logger is logging.getLogger(LOGGER_NAME)
    assert t.resource is not None
    assert dict(t.resource.attributes).get("service.name") == "test"
    t.shutdown()


def test_span_is_exported() -> None:
    se = InMemorySpanExporter()
    t = init_telemetry("test", span_exporter=se)
    with t.tracer.start_as_current_span("work") as span:
        span.set_attribute("k", 1)
    spans = se.get_finished_spans()
    assert len(spans) == 1
    assert spans[0].name == "work"
    assert spans[0].attributes == {"k": 1}
    t.shutdown()


def test_log_is_bridged_to_otel() -> None:
    le = InMemoryLogRecordExporter()
    t = init_telemetry("test", log_exporter=le)
    t.logger.error("boom")
    recs = le.get_finished_logs()
    assert len(recs) == 1
    rec = recs[0].log_record
    assert rec.body == "boom"
    assert rec.severity_text == "ERROR"
    t.shutdown()


def test_log_correlated_with_active_span() -> None:
    se = InMemorySpanExporter()
    le = InMemoryLogRecordExporter()
    t = init_telemetry("test", span_exporter=se, log_exporter=le)
    with t.tracer.start_as_current_span("work") as span:
        t.logger.error("inside")
        trace_id = span.get_span_context().trace_id
    spans = se.get_finished_spans()
    recs = le.get_finished_logs()
    assert len(spans) == 1
    assert len(recs) == 1
    assert trace_id != 0
    log_record = recs[0].log_record
    span_context = spans[0].context
    assert span_context is not None
    assert log_record.trace_id is not None
    assert log_record.trace_id == span_context.trace_id == trace_id
    t.shutdown()


def test_metric_is_recorded() -> None:
    mr = InMemoryMetricReader()
    t = init_telemetry("test", metric_reader=mr)
    t.meter.create_counter("ticks").add(3)
    data = mr.get_metrics_data()
    assert data is not None
    metrics = [
        mt
        for rm in data.resource_metrics
        for sm in rm.scope_metrics
        for mt in sm.metrics
    ]
    assert len(metrics) == 1
    assert metrics[0].name == "ticks"
    t.shutdown()


def test_no_endpoint_no_exporter_is_noop() -> None:
    t = init_telemetry("test")
    assert t.resource is None
    assert isinstance(t.tracer, NoOpTracer)
    with t.tracer.start_as_current_span("noop"):
        t.logger.info("hi")
    stdout_handlers = [h for h in t.logger.handlers if isinstance(h, StdoutHandler)]
    otel_handlers = [h for h in t.logger.handlers if isinstance(h, LoggingHandler)]
    assert len(stdout_handlers) == 1
    assert otel_handlers == []
    t.shutdown()


def test_get_telemetry_returns_installed() -> None:
    t = init_telemetry("test", span_exporter=InMemorySpanExporter())
    assert get_telemetry() is t
    t.shutdown()


def test_get_telemetry_returns_noop_default_when_uninstalled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(tel, "_installed", None)
    monkeypatch.setattr(tel, "_default", None)
    t = get_telemetry()
    assert isinstance(t.tracer, NoOpTracer)
    assert t.resource is None
    assert get_telemetry() is t


def test_noop_path_does_not_import_sdk() -> None:
    script = (
        "import sys; "
        "from aij.core.telemetry import init_telemetry, get_telemetry; "
        "init_telemetry('t'); get_telemetry(); "
        "assert not any("
        "  k.startswith(('opentelemetry.sdk', 'opentelemetry.exporter')) "
        "  for k in sys.modules"
        ")"
    )
    subprocess.run([sys.executable, "-c", script], check=True)  # noqa: S603


def test_idempotent_reinit_shuts_down_previous() -> None:
    se1 = _ShutdownSpy()
    t1 = init_telemetry(
        "test",
        span_exporter=se1,
        log_exporter=InMemoryLogRecordExporter(),
    )
    with t1.tracer.start_as_current_span("first"):
        pass
    assert se1.shutdown_called is False

    init_telemetry(
        "test",
        span_exporter=InMemorySpanExporter(),
        log_exporter=InMemoryLogRecordExporter(),
    )

    assert se1.shutdown_called is True
    logger = logging.getLogger(LOGGER_NAME)
    otel_handlers = [h for h in logger.handlers if isinstance(h, LoggingHandler)]
    assert len(otel_handlers) == 1
