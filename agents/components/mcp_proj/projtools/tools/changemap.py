"""proj_change_map — the change map of a subtask, generated from git."""

import os
from datetime import date
from pathlib import Path
from typing import Any

from projtools import changemap, config
from projtools.mcp_server import mcp

__all__ = ["proj_change_map"]


@mcp.tool()
def proj_change_map(ranges: list[str], task: str = "", subtask: str = "") -> str:
    """Generate the change map of a subtask from its commit ranges.

    `ranges`: one `<repo>[@<branch>]:<base>..<head>` per touched repository,
    the same commit range the reviewers get (repo names as in proj_env).
    The map lists the changed files and lines, the lines outside tests
    against `quick_max_lines`, the path floor the files hit
    (`standard_paths` / `strict_paths`), whether the change crosses
    repositories, and the rules of PROJ_HOME/invariants.md it touches.

    With `task` and `subtask`, it is written to
    PROJ_HOME/tasks/<task>/<subtask>/change_map.md — @taskmaster runs it
    before dispatching @reviewer and @censor, and again after an amend; the
    records check reads it. Never write or edit change_map.md by hand.

    Examples:
    - proj_change_map(ranges=["jcomp:e564af4..HEAD"], task="FOLD-1",
      subtask="002_Fix_Shift_Mask")
    - proj_change_map(ranges=["llvm:abc123..def456", "jcomp@feature/x:1a2b..3c4d"])
    """
    home = Path(os.environ.get("PROJ_HOME", "") or os.path.join(os.environ.get("HOME", ""), "work"))
    try:
        parsed = [changemap.parse_range(r) for r in ranges]
        if len({r.repo for r in parsed}) != len(parsed):
            raise ValueError("provide one range per touched repository")
        homes = {r.repo: Path(config.repo_home(r.repo, r.branch)) for r in parsed}
        settings = config.load_config()
        process: dict[str, Any] = settings.get("process") or {}
        built = changemap.build(home, homes, parsed, process, set(settings["repos"]))
    except (ValueError, OSError, KeyError) as e:
        return f"change map not generated: {e}"
    title = f"{task}/{subtask}" if task and subtask else ", ".join(r.repo for r in parsed)
    text = built.render(title, date.today())
    if task and subtask:
        target = home / "tasks" / task / subtask
        if not target.is_dir() or "/" in task or "/" in subtask:
            return f"no subtask folder {target}; the map was not written\n\n{text}"
        (target / "change_map.md").write_text(text, encoding="utf-8")
        return f"written to {target / 'change_map.md'}\n\n{text}"
    return text
