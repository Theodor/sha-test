"""The shared findings log PROJ_HOME/findings.md: one row per research result.

Rows of its table start with an ID ``F-<n>``:
``| F-0001 | date | area | question or hypothesis | result | key number or evidence |
setup | state | record |``. A pipe inside a cell is written ``\\|``.
Rows are added with :func:`add` and their state changed with
:func:`set_state` (MCP tools ``proj_add_finding`` and
``proj_set_finding_state``), never by hand.
"""

import re
from dataclasses import dataclass
from datetime import date
from pathlib import Path

__all__: list[str] = []

COLUMNS = (
    "id",
    "date",
    "area",
    "question",
    "result",
    "evidence",
    "setup",
    "state",
    "record",
)
_ID = re.compile(r"^F-(\d+)$")
_SPLIT = re.compile(r"(?<!\\)\|")
_WARN = ("withdrawn", "replaced", "in question", "obsolete")


@dataclass(frozen=True)
class Finding:
    """One row of the findings log."""

    id: str
    date: str
    area: str
    question: str
    result: str
    evidence: str
    setup: str
    state: str
    record: str
    line: int

    @property
    def warning(self) -> bool:
        return self.state.strip().lower().startswith(_WARN)

    def render(self) -> str:
        return (
            f"{self.id} ({self.date}, {self.area}) {self.question} → {self.result};"
            f" {self.evidence} · setup: {self.setup} · state: {self.state} · {self.record}"
        )


def _read(file: Path) -> str:
    return file.read_text(encoding="utf-8", errors="replace") if file.is_file() else ""


def path(proj_home: Path) -> Path:
    return proj_home / "findings.md"


def load(proj_home: Path) -> tuple[list[Finding], list[str]]:
    """Rows of the log, and problems with them (bad cell count, a repeated ID)."""
    rows: list[Finding] = []
    problems: list[str] = []
    seen: set[str] = set()
    for n, text in enumerate(_read(path(proj_home)).splitlines(), 1):
        if not text.lstrip().startswith("|"):
            continue
        cells = [c.strip().replace("\\|", "|") for c in _SPLIT.split(text.strip())[1:-1]]
        if not cells or not _ID.match(cells[0]):
            continue
        if len(cells) != len(COLUMNS):
            problems.append(f"findings.md:{n}: {len(cells)} cells, the table has {len(COLUMNS)}")
            continue
        if cells[0] in seen:
            problems.append(f"findings.md:{n}: {cells[0]} is used twice")
        seen.add(cells[0])
        rows.append(Finding(*cells, line=n))
    return rows, problems


def next_id(rows: list[Finding]) -> str:
    numbers = [int(m.group(1)) for r in rows if (m := _ID.match(r.id))]
    return f"F-{max(numbers, default=0) + 1:04d}"


def search(rows: list[Finding], query: str) -> list[Finding]:
    """Rows holding every word of ``query``; withdrawn and replaced ones first."""
    words = query.lower().split()
    hits = [
        r for r in rows if all(w in " ".join(getattr(r, c) for c in COLUMNS).lower() for w in words)
    ]
    return sorted(hits, key=lambda r: not r.warning)


def for_task(rows: list[Finding], task: str) -> list[Finding]:
    return [r for r in rows if re.search(rf"(?<![\w-]){re.escape(task)}(?![\w-])", r.record)]


def render(proj_home: Path, query: str = "") -> str:
    rows, problems = load(proj_home)
    lines: list[str] = []
    if not path(proj_home).is_file():
        lines.append(f"no findings log yet ({path(proj_home)}); the first row is F-0001")
    elif not query:
        lines.append(f"{len(rows)} finding(s) in {path(proj_home)}")
    else:
        hits = search(rows, query)
        lines.append(f"{len(hits)} finding(s) for {query!r}")
        for r in hits:
            mark = "  ! " if r.warning else "  - "
            lines.append(mark + r.render())
        if any(r.warning for r in hits):
            lines.append("  (! = withdrawn, replaced, obsolete or in question: do not rely on it)")
    lines += [f"  problem: {p}" for p in problems]
    lines.append(f"Next ID: {next_id(rows)}")
    return "\n".join(lines)


HEADER = (
    "# Findings log\n\n"
    "Written by proj_add_finding and proj_set_finding_state; do not edit by hand.\n\n"
    "| No. | Date | Area | Question or hypothesis | Result | Key number or evidence |"
    " Setup | State | Record |\n"
    "|---|---|---|---|---|---|---|---|---|\n"
)


def _cell(text: str) -> str:
    return " ".join(text.split()).replace("|", "\\|")


def add(
    proj_home: Path,
    today: date,
    area: str,
    question: str,
    result: str,
    evidence: str,
    setup: str,
    record: str,
    state: str = "in force",
) -> Finding:
    """Append a row with the next ID. ``record`` must name a file under PROJ_HOME/tasks."""
    values = {
        "area": area,
        "question": question,
        "result": result,
        "evidence": evidence,
        "setup": setup,
        "record": record,
    }
    empty = [k for k, v in values.items() if not v.strip()]
    if empty:
        raise ValueError("empty: " + ", ".join(empty))
    rel = record.strip().strip("`").removeprefix("tasks/")
    if not (proj_home / "tasks" / rel).is_file():
        raise ValueError(f"record {record!r}: no file PROJ_HOME/tasks/{rel}")
    rows, problems = load(proj_home)
    if problems:
        raise ValueError("fix the log first: " + "; ".join(problems))
    fid = next_id(rows)
    log = path(proj_home)
    text = _read(log) or HEADER
    if not text.endswith("\n"):
        text += "\n"
    cells = [fid, str(today), area, question, result, evidence, setup, state, rel]
    log.write_text(text + "| " + " | ".join(_cell(c) for c in cells) + " |\n", encoding="utf-8")
    return load(proj_home)[0][-1]


def set_state(proj_home: Path, fid: str, state: str) -> Finding:
    """Change the State cell of one row (withdrawn: why, replaced by F-n, …)."""
    if not state.strip():
        raise ValueError("empty state")
    rows, _ = load(proj_home)
    row = next((r for r in rows if r.id == fid.strip().upper()), None)
    if row is None:
        raise ValueError(f"no row {fid} in {path(proj_home)}")
    m = re.search(r"replaced by (F-\d+)", state, re.IGNORECASE)
    if m and not any(r.id == m.group(1).upper() for r in rows):
        raise ValueError(f"{m.group(1)} is not in the log")
    lines = _read(path(proj_home)).splitlines()
    cells = [_cell(getattr(row, c)) for c in COLUMNS]
    cells[COLUMNS.index("state")] = _cell(state)
    lines[row.line - 1] = "| " + " | ".join(cells) + " |"
    path(proj_home).write_text("\n".join(lines) + "\n", encoding="utf-8")
    return next(r for r in load(proj_home)[0] if r.id == row.id)
