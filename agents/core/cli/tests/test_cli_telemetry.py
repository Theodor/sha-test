from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
import typer
from opentelemetry.sdk._logs.export import InMemoryLogRecordExporter
from opentelemetry.sdk.metrics.export import InMemoryMetricReader
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import StatusCode

from aij.cli import checkout, down, opencode, sync, up
from aij.core.telemetry import init_telemetry, shutdown_telemetry

if TYPE_CHECKING:
    from collections.abc import Generator
    from pathlib import Path


@pytest.fixture
def span_exporter(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Generator[InMemorySpanExporter]:
    """Install telemetry with an in-memory span exporter and tear down after."""
    monkeypatch.setenv("AIJ_HOME", str(tmp_path / "aij"))
    monkeypatch.setenv("PROJ_HOME", str(tmp_path / "missing-workspace"))
    se = InMemorySpanExporter()
    init_telemetry(
        "test",
        span_exporter=se,
        log_exporter=InMemoryLogRecordExporter(),
        metric_reader=InMemoryMetricReader(),
    )
    yield se
    shutdown_telemetry()


def test_up_span_has_profile_and_error(
    span_exporter: InMemorySpanExporter,
) -> None:
    with pytest.raises(typer.Exit):
        up(profile="jcomp")
    spans = span_exporter.get_finished_spans()
    assert [s.name for s in spans] == ["up"]
    assert spans[0].status.status_code == StatusCode.ERROR
    assert spans[0].attributes is not None
    assert spans[0].attributes["aij.profile"] == "jcomp"


def test_up_records_empty_profile(span_exporter: InMemorySpanExporter) -> None:
    with pytest.raises(typer.Exit):
        up(profile=None)
    spans = span_exporter.get_finished_spans()
    assert len(spans) == 1
    assert spans[0].attributes is not None
    assert spans[0].attributes["aij.profile"] == ""


def test_down_records_span_with_error(span_exporter: InMemorySpanExporter) -> None:
    with pytest.raises(typer.Exit):
        down()
    spans = span_exporter.get_finished_spans()
    assert [s.name for s in spans] == ["down"]
    assert spans[0].status.status_code == StatusCode.ERROR


def test_sync_records_span_with_error(span_exporter: InMemorySpanExporter) -> None:
    with pytest.raises(typer.Exit):
        sync()
    spans = span_exporter.get_finished_spans()
    assert [s.name for s in spans] == ["sync"]
    assert spans[0].status.status_code == StatusCode.ERROR


def test_opencode_records_args_count(
    span_exporter: InMemorySpanExporter, monkeypatch: pytest.MonkeyPatch
) -> None:
    def unavailable(_self: object) -> None:
        raise FileNotFoundError

    monkeypatch.setattr("aij.podman.env.Podman.ensure", unavailable)
    with pytest.raises(typer.Exit):
        opencode(args=["tui", "--port", "8080"])
    spans = span_exporter.get_finished_spans()
    assert [s.name for s in spans] == ["opencode"]
    assert spans[0].status.status_code == StatusCode.ERROR
    assert spans[0].attributes is not None
    assert spans[0].attributes["aij.args_count"] == 3


def test_stub_command_works_without_endpoint() -> None:
    """Commands work on the no-op path (no SDK, no exporter)."""
    init_telemetry("test")
    try:
        with pytest.raises(typer.Exit):
            checkout()
    finally:
        shutdown_telemetry()
