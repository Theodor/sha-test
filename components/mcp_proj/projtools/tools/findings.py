"""proj_findings — search the shared findings log before new research."""

import os
from pathlib import Path

from projtools import findings
from projtools.mcp_server import mcp

__all__ = ["proj_findings"]


@mcp.tool()
def proj_findings(query: str = "") -> str:
    """Search PROJ_HOME/findings.md, the findings log shared across tasks.

    Every research result has a row there — confirmed, refuted and
    inconclusive alike: the question, the result, the key number or
    evidence, the setup, its state (in force, in question, withdrawn: why,
    replaced by F-NNNN, obsolete: why) and the record (task folder and file).
    Search it before an investigation, a perf campaign or a design, so known
    results are not measured again and withdrawn ones are not relied on.
    Rows matching every word of `query` are listed, withdrawn or replaced
    ones first (marked !). The last line gives the next free ID.

    Examples:
    - proj_findings(query="fold shift")
    - proj_findings(query="renaissance gc")
    - proj_findings()  — count and next ID
    """
    home = os.environ.get("PROJ_HOME", "") or os.path.join(os.environ.get("HOME", ""), "work")
    return findings.render(Path(home), query)
