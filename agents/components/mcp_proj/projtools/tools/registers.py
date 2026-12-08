"""proj_add_standing_decision, proj_add_rule — the user's registers in PROJ_HOME."""

import os
from datetime import date
from pathlib import Path

from projtools import changemap, config, registers
from projtools.mcp_server import mcp

__all__ = ["proj_add_rule", "proj_add_standing_decision"]


@mcp.tool()
def proj_add_standing_decision(
    words: str, gates: str, routes: str = "", conditions: str = "", revisit: str = ""
) -> str:
    """Record a standing decision of the user in PROJ_HOME/standing_decisions.md.

    Only after the user said, in this conversation, that a gate may be
    passed without asking each time for a kind of work. Pass their words
    verbatim; the tool picks the ID (SD-n) and writes the line. Approval
    lines may then end with `\u2014 standing decision SD-n`; tell the user each
    time one is used. The file is written only through this tool.

    - words: the user's words, verbatim
    - gates: which gates it covers: mini-brief, design, release, hotfix
    - routes: which routes (research, hotfix, quick, standard, strict);
      empty = every route
    - conditions: when it holds (e.g. "one file in jcomp/src, no rule touched")
    - revisit: YYYY-MM-DD when to ask again (default: in 90 days)

    Example: proj_add_standing_decision(words="quick fixes in jcomp tests
    don't need my ok", gates="mini-brief", routes="quick",
    conditions="only files under jcomp/test")
    """
    try:
        sd, line = registers.add_decision(
            _home(), date.today(), words, gates, routes, conditions, revisit
        )
    except ValueError as e:
        return f"not recorded: {e}"
    return f"recorded {sd} at standing_decisions.md:{line}"


@mcp.tool()
def proj_add_rule(
    words: str,
    rule: str,
    level: str,
    paths: str,
    check: str,
    why: str,
    owner: str,
    unprotected: str = "none",
    origin: str = "",
    replaces: str = "",
) -> str:
    """Add a rule to the registry PROJ_HOME/invariants.md on the user's decision.

    A rule adds a required check to every change that touches its paths, so
    it is the user's to decide (a postmortem may propose one). Pass the
    user's words verbatim; the tool picks the ID (INV-n). To change a rule,
    add the new version with `replaces="INV-n"`: the old one is marked
    replaced and no longer counts. The file is written only through this tool.

    - rule: the rule in one line, in the owner's words
    - level: critical (touching it raises the floor to standard) | important
    - paths: comma-separated globs prefixed with the configured repository key (jcomp/src/fold.c,
      llvm/lib/Target/X86/**)
    - check: the test or check that fails when the rule is broken
    - why: what it costs when broken
    - owner: who agrees to changing it
    - unprotected: what the check does not cover
    - origin: where it came from (e.g. "FOLD-2 postmortem")

    Example: proj_add_rule(words="yes, add that rule", rule="Long shifts
    mask the count to 6 bits", level="critical", paths="jcomp/src/fold.c",
    check="make test (test_fold)", why="miscompiles Java shifts",
    owner="jcomp lead", origin="FOLD-1 postmortem")
    """
    try:
        patterns = [p.strip() for p in paths.split(",")]
        changemap.validate_paths("Paths", patterns, set(config.load_config()["repos"]))
        inv, line = registers.add_rule(
            _home(),
            date.today(),
            words,
            rule,
            level,
            paths,
            check,
            why,
            owner,
            unprotected,
            origin,
            replaces,
        )
    except (ValueError, KeyError, OSError) as e:
        return f"not added: {e}"
    return f"added {inv} at invariants.md:{line}"


def _home() -> Path:
    home = os.environ.get("PROJ_HOME", "") or os.path.join(os.environ.get("HOME", ""), "work")
    return Path(home)
