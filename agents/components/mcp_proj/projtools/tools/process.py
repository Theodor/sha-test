"""proj_process_review — signals across tasks for a process review."""

import os
from datetime import date
from pathlib import Path

from projtools import config, process
from projtools.mcp_server import mcp

__all__ = ["proj_process_review"]


def _setting(name: str, default: int) -> int:
    try:
        value = (config.section("process") or {}).get(name, default)
        return int(value)
    except Exception:
        return default


@mcp.tool()
def proj_process_review(brief: bool = False, since: str | None = None) -> str:
    """Collect the signals for a process review across all tasks.

    Reads every folder under PROJ_HOME/tasks — friction notes
    ([FRICTION-NOTE] with cause:/want:), routes, approvals and who approved,
    criterion statuses and waivers, FAIL verdicts, stops, the task's
    lessons_learned.md — and the project's PROJ_HOME/lessons_learned.md (the
    last review, changes due for an effect check). The first line says whether
    a review is due and why: every `review_every_tasks` closed tasks (closed =
    worklog.md has the `Receipt:` the report step appends), every
    `review_every_days` days with activity (proj_env.yaml `process:`), a place
    named by friction notes in two tasks, the same stop in two tasks, or an
    earlier change due for its check.

    @taskmaster runs it with brief=True after each final report and offers
    the user a review when it is due; /process-review runs it in full.

    Examples:
    - proj_process_review(brief=True)
    - proj_process_review()
    - proj_process_review(since="2026-11-01")
    """
    home = os.environ.get("PROJ_HOME", "") or os.path.join(os.environ.get("HOME", ""), "work")
    start = date.fromisoformat(since) if since else None
    result = process.review(
        Path(home),
        date.today(),
        _setting("review_every_tasks", 10),
        _setting("review_every_days", 14),
        start,
    )
    return result.render(brief)
