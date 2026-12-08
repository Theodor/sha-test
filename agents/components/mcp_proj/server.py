#!/usr/bin/env python3.14
"""proj MCP server entry point.

Imports projtools.tools to trigger @mcp.tool() registration, then runs
the FastMCP server on stdio.
"""

import logging
import os
import sys

from aij.core.telemetry import init_telemetry, shutdown_telemetry

import projtools.tools  # noqa: F401 — registers all tools  # pyright: ignore[reportUnusedImport]
from projtools.mcp_server import mcp

# stdout is the MCP transport — logs must go to stderr so they don't
# corrupt the protocol stream. PROJ_MCP_LOG_LEVEL overrides the default
# WARNING level (e.g. DEBUG for subprocess/cancellation tracing).
logging.basicConfig(
    level=os.environ.get("PROJ_MCP_LOG_LEVEL", "WARNING").upper(),
    stream=sys.stderr,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)

if __name__ == "__main__":
    init_telemetry("aij-mcp-proj", application_logger=logging.getLogger("projtools"))
    try:
        mcp.run()
    finally:
        shutdown_telemetry()
