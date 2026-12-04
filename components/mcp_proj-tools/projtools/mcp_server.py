"""Shared FastMCP server instance."""

from typing import Any

from mcp.server.fastmcp import Context, FastMCP

__all__ = ["ToolCtx", "mcp"]

mcp = FastMCP("proj")
ToolCtx = Context[Any, Any, Any]
