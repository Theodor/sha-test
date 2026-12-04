"""Git worktree detection and branch resolution.

This is a leaf module: it imports nothing from ``projtools.config``, avoiding a
cycle; callers pass the maindir ``home`` in.

Deliberate deviation from the "all command execution goes through
``process.run`` / ``run_captured``" convention: ``list_worktrees`` runs a
synchronous, low-level ``git worktree list --porcelain`` read directly via
``subprocess.run``.  It is not a build and stays a fast, non-user-facing read.
It is reached when a ``branch`` selector is present on the path-resolution
functions, and by the explicit ``env(kind="worktrees")`` discovery API, which
invokes it without a branch selector.  The default maindir path never invokes
git.  There is no cross-call memoization: each
branch-aware call re-reads ``git worktree list`` so a long-running server never
selects a stale checkout.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass

__all__: list[str] = []


@dataclass(frozen=True)
class Worktree:
    path: str
    head: str
    branch: str | None  # None for a detached worktree


def _parse_porcelain(text: str) -> list[Worktree]:
    """Parse ``git worktree list --porcelain`` output into Worktree entries.

    Blocks are blank-line separated; a block starts with ``worktree <path>``, has
    a ``HEAD <sha>`` line, and is followed by either ``branch refs/heads/<name>``
    or ``detached``.  ``bare``/``locked``/``prunable`` continuation lines are
    ignored.
    """
    worktrees: list[Worktree] = []
    for block in text.split("\n\n"):
        path = ""
        head = ""
        branch: str | None = None
        for line in block.splitlines():
            if line.startswith("worktree "):
                path = line[len("worktree ") :]
            elif line.startswith("HEAD "):
                head = line[len("HEAD ") :]
            elif line.startswith("branch "):
                branch = line[len("branch ") :]
                if branch.startswith("refs/heads/"):
                    branch = branch[len("refs/heads/") :]
        if path:
            worktrees.append(Worktree(path=path, head=head, branch=branch))
    return worktrees


def list_worktrees(home: str) -> list[Worktree]:
    """Return the worktrees of the repo whose maindir is ``home``.

    On a non-zero git exit (e.g. ``home`` is not a git repo) returns ``[]`` so
    the caller can turn "no match" into a clear error.
    """
    proc = subprocess.run(
        ["git", "-C", home, "worktree", "list", "--porcelain"],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        return []
    return _parse_porcelain(proc.stdout)


def resolve_worktree(home: str, branch: str) -> str | None:
    """Return the checkout path for ``branch``, or None if no match.

    The maindir is a matchable entry; a detached worktree (``branch`` None) is
    unmatchable by branch.  Branch names are unique across worktrees (git
    enforces one worktree per branch), so this is a well-defined lookup.
    """
    for wt in list_worktrees(home):
        if wt.branch == branch:
            return wt.path
    return None
