"""OpenTelemetry setup for aij: traces, metrics, and logs.

A single :func:`init_telemetry` call builds the three OpenTelemetry providers
(trace, metric, log) over a shared :class:`~opentelemetry.sdk.resources.Resource`
and bridges the Python ``aij`` logger to the OTel ``LoggerProvider`` so every
log record is also emitted as an OTel log signal, correlated with the active
trace context.

Providers are held locally (not registered on the global API) so the call is
fully idempotent: re-running it shuts down the previous providers and clears
the previous OTel logging handler. This keeps the CLI ``main``, the MCP
server, and repeated test calls safe.

Export is strictly OTLP/HTTP and only when an endpoint is configured via the
standard ``OTEL_EXPORTER_OTLP_ENDPOINT`` (or per-signal) environment variable.
With no endpoint and no explicit exporter/reader, the SDK is **not imported**:
:func:`init_telemetry` returns a :class:`Telemetry` whose ``tracer``/``meter``
are API-level no-ops and whose ``resource`` is ``None``. Spans and metrics
recorded through them are discarded at near-zero cost, so instrumentation can
be wired unconditionally and "turned on" by pointing at a collector. Callers
may pass explicit exporters/readers (e.g. the OTel in-memory test helpers)
to capture signals directly; doing so also forces a synchronous processor so
tests are deterministic.

Use :func:`get_telemetry` to obtain the installed handles from anywhere; it
returns the live :class:`Telemetry` when one is installed (real handles when
an endpoint is configured) and a cached no-op default otherwise.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final

from opentelemetry.metrics import get_meter as _get_api_meter
from opentelemetry.trace import NoOpTracer

from aij.core.logging import configure_logging, get_logger

if TYPE_CHECKING:
    from collections.abc import Callable

    from opentelemetry.metrics import Meter as APIMeter
    from opentelemetry.sdk._logs.export import LogRecordExporter
    from opentelemetry.sdk.metrics.export import MetricReader
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace.export import SpanExporter
    from opentelemetry.trace import Tracer as APITracer

DEFAULT_SERVICE_NAME: Final = "aij"
INSTRUMENTATION_NAME: Final = "aij"
INSTRUMENTATION_VERSION: Final = "0.1.0"


def _endpoint_for(signal: str) -> str | None:
    """Resolve an OTLP/HTTP endpoint for a signal from the environment.

    A per-signal var (``OTEL_EXPORTER_OTLP_TRACES_ENDPOINT``) wins over the
    generic ``OTEL_EXPORTER_OTLP_ENDPOINT`` base (the signal path is appended).
    Returns ``None`` when no endpoint is configured.
    """
    per_signal = os.getenv(f"OTEL_EXPORTER_OTLP_{signal.upper()}_ENDPOINT")
    if per_signal:
        return per_signal
    base = os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT")
    if base:
        return f"{base.rstrip('/')}/v1/{signal}"
    return None


class Telemetry:
    """Handles returned by :func:`init_telemetry`.

    ``tracer``/``meter`` are bound to the local providers (or API no-ops when no
    endpoint is configured); ``logger`` is the human-facing Python ``aij``
    logger (also bridged to OTel logs when a log exporter is configured).
    ``resource`` is ``None`` on the no-endpoint path. Call :meth:`shutdown` to
    flush and release all providers (a no-op on the no-endpoint path).
    """

    __slots__ = ("_shutdown", "logger", "meter", "resource", "tracer")

    def __init__(
        self,
        *,
        tracer: APITracer,
        meter: APIMeter,
        logger: logging.Logger,
        resource: Resource | None,
        shutdown: Callable[[], None],
    ) -> None:
        """Bind the OTel handles and a shutdown callable."""
        self.tracer = tracer
        self.meter = meter
        self.logger = logger
        self.resource = resource
        self._shutdown = shutdown

    def shutdown(self) -> None:
        """Flush and shut down all providers and remove the OTel handler."""
        self._shutdown()


def _noop() -> None:
    """No-op shutdown for the no-endpoint path."""


_installed: Telemetry | None = None
_default: Telemetry | None = None


def get_telemetry() -> Telemetry:
    """Return the installed telemetry, or a cached no-op default.

    Call this from anywhere that emits spans/metrics. When an endpoint is
    configured the returned handles are real (bound to local providers); when
    not, they are API-level no-ops, so instrumentation is safe to wire
    unconditionally.
    """
    global _default
    if _installed is not None:
        return _installed
    if _default is None:
        _default = Telemetry(
            tracer=NoOpTracer(),
            meter=_get_api_meter(INSTRUMENTATION_NAME, INSTRUMENTATION_VERSION),
            logger=get_logger(),
            resource=None,
            shutdown=_noop,
        )
    return _default


@dataclass(frozen=True)
class _SdkParams:
    """Grouped parameters for SDK-backed telemetry construction."""

    service_name: str
    logger: logging.Logger
    span_endpoint: str | None
    log_endpoint: str | None
    metric_endpoint: str | None
    span_exporter: SpanExporter | None
    log_exporter: LogRecordExporter | None
    metric_reader: MetricReader | None


def init_telemetry(  # noqa: PLR0913 (independent signal and logging options)
    service_name: str = DEFAULT_SERVICE_NAME,
    *,
    log_level: int | str | None = None,
    application_logger: logging.Logger | None = None,
    span_exporter: SpanExporter | None = None,
    log_exporter: LogRecordExporter | None = None,
    metric_reader: MetricReader | None = None,
) -> Telemetry:
    """Initialize OTel traces, metrics, and logs for aij.

    Parameters mirror the three OTel signals. For each, ``None`` (the default)
    means *auto*: build an OTLP/HTTP exporter/reader iff an endpoint is set in
    the environment, otherwise run with no exporter (in-process only). Pass an
    explicit exporter/reader (e.g. an OTel in-memory test helper) to capture
    signals directly; passing one also forces a synchronous processor so tests
    are deterministic.

    With no endpoint and no explicit exporter/reader, the SDK is not imported:
    a :class:`Telemetry` with API no-op handles is returned. The Python ``aij``
    logger defaults to stdout. Protocol servers can supply their stderr logger.
    Repeated calls shut down the
    previous telemetry and replace the OTel handler, so this is safe to call
    from CLI ``main``, the MCP server, and repeated test cases.
    """
    global _installed

    if _installed is not None:
        _installed.shutdown()
        _installed = None

    logger = application_logger or configure_logging(
        log_level if log_level is not None else logging.INFO
    )

    span_endpoint = _endpoint_for("traces")
    log_endpoint = _endpoint_for("logs")
    metric_endpoint = _endpoint_for("metrics")
    need_sdk = (
        span_exporter is not None
        or log_exporter is not None
        or metric_reader is not None
        or span_endpoint is not None
        or log_endpoint is not None
        or metric_endpoint is not None
    )

    if need_sdk:
        params = _SdkParams(
            service_name=service_name,
            logger=logger,
            span_endpoint=span_endpoint,
            log_endpoint=log_endpoint,
            metric_endpoint=metric_endpoint,
            span_exporter=span_exporter,
            log_exporter=log_exporter,
            metric_reader=metric_reader,
        )
        telemetry = _build_sdk_telemetry(params)
    else:
        telemetry = Telemetry(
            tracer=NoOpTracer(),
            meter=_get_api_meter(INSTRUMENTATION_NAME, INSTRUMENTATION_VERSION),
            logger=logger,
            resource=None,
            shutdown=_noop,
        )
    _installed = telemetry
    return telemetry


def _build_sdk_telemetry(p: _SdkParams) -> Telemetry:
    """Build a SDK-backed :class:`Telemetry` (lazy-imports the SDK)."""
    from opentelemetry.exporter.otlp.proto.http._log_exporter import OTLPLogExporter
    from opentelemetry.exporter.otlp.proto.http.metric_exporter import (
        OTLPMetricExporter,
    )
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
    from opentelemetry.sdk._logs import LoggerProvider, LoggingHandler
    from opentelemetry.sdk._logs.export import (
        BatchLogRecordProcessor,
        SimpleLogRecordProcessor,
    )
    from opentelemetry.sdk.metrics import MeterProvider
    from opentelemetry.sdk.metrics.export import PeriodicExportingMetricReader
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor, SimpleSpanProcessor

    resource = Resource.create({"service.name": p.service_name})

    def _remove_otel_handler() -> None:
        for handler in list(p.logger.handlers):
            if isinstance(handler, LoggingHandler):
                p.logger.removeHandler(handler)
                handler.close()

    def _build_tracer() -> tuple[APITracer, TracerProvider]:
        provider = TracerProvider(resource=resource)
        if p.span_exporter is not None:
            provider.add_span_processor(SimpleSpanProcessor(p.span_exporter))
        elif p.span_endpoint is not None:
            provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter()))
        return (
            provider.get_tracer(INSTRUMENTATION_NAME, INSTRUMENTATION_VERSION),
            provider,
        )

    def _build_logger() -> LoggerProvider:
        provider = LoggerProvider(resource=resource)
        if p.log_exporter is not None:
            provider.add_log_record_processor(SimpleLogRecordProcessor(p.log_exporter))
        elif p.log_endpoint is not None:
            provider.add_log_record_processor(
                BatchLogRecordProcessor(OTLPLogExporter())
            )
        _remove_otel_handler()
        if p.log_endpoint is not None or p.log_exporter is not None:
            p.logger.addHandler(LoggingHandler(level=0, logger_provider=provider))
        return provider

    def _build_meter() -> tuple[APIMeter, MeterProvider]:
        if p.metric_reader is not None:
            readers = [p.metric_reader]
        elif p.metric_endpoint is not None:
            readers = [PeriodicExportingMetricReader(OTLPMetricExporter())]
        else:
            readers = []
        provider = MeterProvider(resource=resource, metric_readers=readers)
        return (
            provider.get_meter(INSTRUMENTATION_NAME, INSTRUMENTATION_VERSION),
            provider,
        )

    tracer, tracer_provider = _build_tracer()
    logger_provider = _build_logger()
    meter, meter_provider = _build_meter()

    def shutdown() -> None:
        _remove_otel_handler()
        tracer_provider.shutdown()
        logger_provider.shutdown()
        meter_provider.shutdown()

    return Telemetry(
        tracer=tracer,
        meter=meter,
        logger=p.logger,
        resource=resource,
        shutdown=shutdown,
    )


def shutdown_telemetry() -> None:
    """Shut down and clear the currently installed telemetry, if any."""
    global _installed
    if _installed is not None:
        _installed.shutdown()
        _installed = None
