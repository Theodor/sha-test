"""proj_findings — search the shared findings log before new research."""

import os
from datetime import date
from pathlib import Path

from projtools import findings
from projtools.mcp_server import mcp

__all__ = ["proj_add_finding", "proj_findings", "proj_set_finding_state"]


@mcp.tool()
def proj_findings(query: str = "") -> str:
    """Search PROJ_HOME/findings.md, the findings log shared across tasks.

    Every research result has a row there — confirmed, refuted and
    inconclusive alike: the question, the result, the key number or
    evidence, the setup, its state (in force, in question, withdrawn: why,
    replaced by F-NNNN, obsolete: why) and the record (task folder and file).
    Search it before an investigation, a perf campaign or a design, to start
    from what is known and not rely on withdrawn results. A finding holds for
    its setup: measure again where this task's conditions differ.
    Rows matching every word of `query` are listed, withdrawn or replaced
    ones first (marked !). The last line gives the next free ID.

    Examples:
    - proj_findings(query="fold shift")
    - proj_findings(query="renaissance gc")
    - proj_findings()  — count and next ID
    """
    return findings.render(_home(), query)


@mcp.tool()
def proj_add_finding(
    area: str,
    question: str,
    result: str,
    evidence: str,
    setup: str,
    record: str,
    state: str = "in force",
) -> str:
    """Add one research result to PROJ_HOME/findings.md; the tool picks the ID.

    @taskmaster adds a row for every research result — confirmed, refuted and
    inconclusive alike — when the investigation or perf analysis is done. The
    log is written only through this tool and proj_set_finding_state.

    - area: the component or subject (e.g. "jcomp fold.c")
    - question: the question or hypothesis
    - result: what was found, starting with the Result value
      ("confirmed: …", "refuted: …")
    - evidence: the key number or evidence
    - setup: build, host, commit — what a rerun needs
    - record: the file holding the result, relative to PROJ_HOME/tasks
      (e.g. "FOLD-1/001_Investigate/investigation.md"); it must exist

    Example:
    - proj_add_finding(area="jcomp fold.c", question="Is the long shift count
      masked?", result="confirmed: unmasked in fold_shl", evidence="UBSan
      'shift exponent 65'", setup="jcomp 8017ea4, cc -O0 -fsanitize=undefined",
      record="FOLD-1/001_Investigate/investigation.md")
    """
    try:
        row = findings.add(
            _home(), date.today(), area, question, result, evidence, setup, record, state
        )
    except ValueError as e:
        return f"not added: {e}"
    return f"added {row.id} at findings.md:{row.line}\n  {row.render()}"


@mcp.tool()
def proj_set_finding_state(id: str, state: str) -> str:
    """Change the state of a row in PROJ_HOME/findings.md.

    States: "in force", "in question: <why>", "withdrawn: <why>",
    "replaced by F-NNNN" (that row must exist), "obsolete: <why>".
    Use it when a later result or a fixed setup error changes what a row
    is worth; the row itself stays.

    Example: proj_set_finding_state(id="F-0002", state="withdrawn: wrong build")
    """
    try:
        row = findings.set_state(_home(), id, state)
    except ValueError as e:
        return f"not changed: {e}"
    return f"{row.id} is now: {row.state}"


def _home() -> Path:
    home = os.environ.get("PROJ_HOME", "") or os.path.join(os.environ.get("HOME", ""), "work")
    return Path(home)
