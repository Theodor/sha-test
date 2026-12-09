"""proj_check_task — task records check before a step."""

import os
from datetime import date
from pathlib import Path

from projtools import records
from projtools.mcp_server import mcp

__all__ = ["proj_check_task"]


@mcp.tool()
def proj_check_task(task: str, step: str = "status", subtask: str | None = None) -> str:
    """Check that a task folder holds the records its next step needs.

    @taskmaster runs it before each step it is about to take, and does not take
    the step while the answer is BLOCKED. It reads PROJ_HOME/tasks/<task>:
    the route, approval (with who approved: the user's words, a standing
    decision in PROJ_HOME/standing_decisions.md, or an assignment),
    criterion, verdict and STOP lines in worklog.md and the subtasks'
    subtask_worklog.md, the acceptance criteria (AC<n>) in plan.md, and the
    files each step leaves.

    Steps (the transition about to happen):
    - status: where the task stands; never blocks
    - approval: before presenting the plan (mini-brief or design) to the user;
      the criteria need IDs
    - code: before dispatching @developer on `subtask`
    - review: before dispatching @reviewer and @censor on `subtask`
    - test: before dispatching @tester on `subtask` (both reviews PASS)
    - done: before marking `subtask` complete (tester PASS)
    - integration: strict only, before the final combined run. Returns the
      Integration revision and final commits of all reviewed worktrees.
    - release: strict only, before asking for the release decision. Requires
      integrated test evidence and returns its Release revision.
    - report: before the final report (every implementation subtask done,
      every criterion has a status; strict: release approval for the tested
      candidate, recorded after the integrated PASS). When it
      passes, the receipt (route, approvals, criteria, rules, findings,
      follow-ups, gaps) is appended to the task's worklog.md under a
      `Receipt: <date>` line, and the answer shows it for the final report

    Examples:
    - proj_check_task(task="FOLD-1")
    - proj_check_task(task="FOLD-1", step="code", subtask="002_Fix_Shift_Mask")
    - proj_check_task(task="FOLD-1", step="report")
    """
    home = os.environ.get("PROJ_HOME", "") or os.path.join(os.environ.get("HOME", ""), "work")
    r = records.check(Path(home), task, step, subtask)
    out = r.render()
    if step == "report" and r.ok and r.receipt:
        out += "\n  " + records.append_receipt(Path(home) / "tasks" / task, r, date.today())
    return out
