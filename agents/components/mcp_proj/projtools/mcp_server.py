"""Shared FastMCP server instance."""

from collections.abc import Sequence
from typing import Any

from aij.core.telemetry import get_telemetry
from mcp.server.fastmcp import Context, FastMCP
from mcp.types import ContentBlock

__all__ = ["ToolCtx", "mcp"]


class ProjectServer(FastMCP[Any]):
    async def call_tool(
        self, name: str, arguments: dict[str, Any]
    ) -> Sequence[ContentBlock] | dict[str, Any]:
        with get_telemetry().tracer.start_as_current_span(
            "mcp.call_tool", attributes={"mcp.tool": name}
        ):
            return await super().call_tool(name, arguments)


mcp = ProjectServer("proj")
ToolCtx = Context[Any, Any, Any]
