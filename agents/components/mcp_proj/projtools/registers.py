"""The user's registers in PROJ_HOME, written only through tools.

``standing_decisions.md``: one line per decision the user made once for a kind
of work, ``- SD-<n> \u2014 gates: …; routes: …; words: "…"; conditions: …;
since: …; revisit: …``. ``invariants.md``: one section per rule,
``## INV-<n>: <rule>`` with ``- Level/Paths/Check/Why/Owner/Unprotected/Since``.
Both carry the user's words; the tools pick the IDs and the format, and never
edit an entry except to mark a rule replaced.
"""

import re
from datetime import date, timedelta
from pathlib import Path

from projtools import changemap, records

__all__: list[str] = []

GATES = tuple(records.GATES)
ROUTES = ("research", "hotfix", "quick", "standard", "strict")
LEVELS = ("critical", "important")
_SD_ID = re.compile(r"\bSD-(\d+)\b")
_INV_ID = re.compile(r"^##\s+INV-(\d+)\b", re.MULTILINE)
SD_HEADER = (
    "# Standing decisions\n\n"
    "Written by proj_add_standing_decision from the user's words; do not edit by hand.\n\n"
)
INV_HEADER = "# Rules\n\nWritten by proj_add_rule from the user's decision; do not edit by hand.\n"


def _words(words: str) -> str:
    text = " ".join(words.split()).replace('"', "'")
    if not text:
        raise ValueError("the user's words are required, verbatim")
    return text


def _names(text: str, allowed: tuple[str, ...], what: str) -> list[str]:
    names = [x.strip().lower() for x in re.split(r"[,;\s]+", text) if x.strip()]
    bad = [x for x in names if x not in allowed]
    if bad:
        raise ValueError(f"unknown {what}: {', '.join(bad)}; one of: {', '.join(allowed)}")
    return names


def _append(file: Path, header: str, block: str) -> int:
    text = records.read(file) or header
    if not text.endswith("\n"):
        text += "\n"
    if not text.endswith("\n\n") and block.startswith("##"):
        text += "\n"
    file.write_text(text + block, encoding="utf-8")
    return len(text.splitlines()) + 1


def add_decision(
    proj_home: Path,
    today: date,
    words: str,
    gates: str,
    routes: str = "",
    conditions: str = "",
    revisit: str = "",
) -> tuple[str, int]:
    """Append ``SD-<n>``; returns its ID and line."""
    said = _words(words)
    gate_list = _names(gates, GATES, "gate")
    if not gate_list:
        raise ValueError(f"name the gates it covers: {', '.join(GATES)}")
    route_list = _names(routes, ROUTES, "route")
    when = records.date_of(revisit) if revisit.strip() else today + timedelta(days=90)
    if when is None:
        raise ValueError(f"revisit {revisit!r} is not a date (YYYY-MM-DD)")
    file = proj_home / "standing_decisions.md"
    used = [int(m.group(1)) for m in _SD_ID.finditer(records.read(file))]
    sd = f"SD-{max(used, default=0) + 1}"
    parts = [f"gates: {', '.join(gate_list)}"]
    if route_list:
        parts.append(f"routes: {', '.join(route_list)}")
    parts.append(f'words: "{said}"')
    if conditions.strip():
        parts.append(f"conditions: {' '.join(conditions.split())}")
    parts += [f"since: {today}", f"revisit: {when}"]
    line = _append(file, SD_HEADER, f"- {sd} \u2014 {'; '.join(parts)}\n")
    return sd, line


def add_rule(
    proj_home: Path,
    today: date,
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
) -> tuple[str, int]:
    """Append ``INV-<n>``; with ``replaces`` mark that rule replaced by the new one."""
    said = _words(words)
    lvl = level.strip().lower()
    if lvl not in LEVELS:
        raise ValueError(f"level {level!r}: one of {', '.join(LEVELS)}")
    empty = [
        k
        for k, v in {
            "rule": rule,
            "paths": paths,
            "check": check,
            "why": why,
            "owner": owner,
        }.items()
        if not v.strip()
    ]
    if empty:
        raise ValueError("empty: " + ", ".join(empty))
    file = proj_home / "invariants.md"
    text = records.read(file)
    old = replaces.strip().upper()
    if old and not any(r.id == old for r in changemap.rules(proj_home)):
        raise ValueError(f"{replaces} is not an active rule in {file}")
    inv = f"INV-{max((int(m.group(1)) for m in _INV_ID.finditer(text)), default=0) + 1}"
    since = f'{today} \u2014 {origin.strip() + "; " if origin.strip() else ""}user: "{said}"'
    if old:
        since += f"; replaces {old}"
    block = "\n".join(
        [
            f"## {inv}: {' '.join(rule.split())}",
            f"- Level: {lvl}",
            f"- Paths: {', '.join(p.strip() for p in paths.split(',') if p.strip())}",
            f"- Check: {' '.join(check.split())}",
            f"- Why: {' '.join(why.split())}",
            f"- Owner: {' '.join(owner.split())}",
            f"- Unprotected: {' '.join(unprotected.split()) or 'none'}",
            f"- Since: {since}",
            "",
        ]
    )
    line = _append(file, INV_HEADER, block)
    if old:
        _mark_replaced(file, old, inv, today)
    return inv, line


def _mark_replaced(file: Path, old: str, new: str, today: date) -> None:
    lines = records.read(file).splitlines()
    start = next(i for i, t in enumerate(lines) if re.match(rf"^##\s+{old}\b", t))
    end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith("## ")), len(lines))
    while end > start + 1 and not lines[end - 1].strip():
        end -= 1
    lines.insert(end, f"- Status: replaced by {new} ({today})")
    file.write_text("\n".join(lines) + "\n", encoding="utf-8")
