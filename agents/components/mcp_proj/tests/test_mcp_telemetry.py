"""MCP tools use the shared tracer while stdout stays available for JSON-RPC."""

import asyncio
import logging

from aij.core.telemetry import init_telemetry, shutdown_telemetry
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from projtools.mcp_server import ProjectServer


def test_tool_call_emits_a_span() -> None:
    spans = InMemorySpanExporter()
    init_telemetry(
        "test-mcp", application_logger=logging.getLogger("projtools"), span_exporter=spans
    )
    try:
        server = ProjectServer("test")

        def example() -> str:
            return "ok"

        server.add_tool(example)
        asyncio.run(server.call_tool("example", {}))
        exported = spans.get_finished_spans()
        assert len(exported) == 1
        assert exported[0].attributes == {"mcp.tool": "example"}
    finally:
        shutdown_telemetry()
