"""Process review across tasks: friction notes, routes, gates, criteria and stops.

Reads every task folder under PROJ_HOME/tasks and the project's lessons
PROJ_HOME/lessons_learned.md (its review and change tables), says whether a
review is due, and lists the
signals a review turns into proposals for the user.
"""

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path

from projtools import records

__all__: list[str] = []

AGENTS = (
    "taskmaster",
    "architect",
    "censor",
    "developer",
    "investigator",
    "perf-analyst",
    "reviewer",
    "tester",
)
_NOTE = re.compile(
    r"^\s*(?:[-*]\s+)?(?:[\w:.\-]+(?:\s+[\w:.\-]+)?\s+[\u2014\u2013-]\s+)?\[FRICTION-NOTE\]\s*(.*)$"
)
_CAUSE = re.compile(r"^\s*(?:[-*]\s+)?cause:\s*(.*)$", re.IGNORECASE)
_WANT = re.compile(r"^\s*(?:[-*]\s+)?want:\s*(.*)$", re.IGNORECASE)
_PLACE = re.compile(
    r"@?\b(" + "|".join(re.escape(a) for a in AGENTS) + r")\b|\b(proj[-_][a-z][\w-]*[a-z])\b",
    re.IGNORECASE,
)
_END = re.compile(r"^\s*(?:[-*#|>]|\d+[.)]\s|[A-Z][\w -]{0,40}:\s)")
_BY = re.compile(r"\bby:\s*([^;]+)", re.IGNORECASE)
_DATE = re.compile(r"\b(\d{4}-\d{2}-\d{2})\b")
_LOGS = ("worklog.md", "subtask_worklog.md", "investigation_log.md")


@dataclass(frozen=True)
class Note:
    """One friction note with its cause and want lines."""

    task: str
    where: str
    text: str
    cause: str
    want: str

    def places(self) -> list[str]:
        """Agents and skills the cause names; the note's text when the cause names none."""
        for source in (self.cause, self.text):
            found: list[str] = []
            for m in _PLACE.finditer(source):
                name = (m.group(1) or m.group(2)).lower()
                if name not in found:
                    found.append(name)
            if found:
                return found
        return ["other"]


@dataclass
class Task:
    """What one task folder says about the process."""

    name: str
    closed: bool
    changed: date
    routes: list[str] = field(default_factory=lambda: list[str]())
    approvals: list[str] = field(default_factory=lambda: list[str]())
    criteria: dict[str, str] = field(default_factory=lambda: dict[str, str]())
    waivers: list[str] = field(default_factory=lambda: list[str]())
    fails: Counter[str] = field(default_factory=lambda: Counter[str]())
    stops: list[records.Record] = field(default_factory=lambda: list[records.Record]())
    notes: list[Note] = field(default_factory=lambda: list[Note]())
    debts: list[str] = field(default_factory=lambda: list[str]())
    overdue: list[str] = field(default_factory=lambda: list[str]())
    lessons: bool = False


@dataclass(frozen=True)
class Change:
    """A row of the Changes table in PROJ_HOME/lessons_learned.md."""

    when: str
    what: str
    check_by: str
    result: str


def _mtime(path: Path) -> date:
    return datetime.fromtimestamp(path.stat().st_mtime).date()


def notes(path: Path, task: str, rel: str) -> list[Note]:
    """Friction notes in one worklog: the tag line, then cause: and want: lines.

    A wrapped line continues the part above it; a blank line, a list item, a
    heading, a table row or another ``Key: value`` line ends the note.
    """
    lines = records.read(path).splitlines()
    found: list[Note] = []
    for i, text in enumerate(lines):
        m = _NOTE.match(text)
        if not m:
            continue
        parts = {"text": m.group(1).strip(), "cause": "", "want": ""}
        part = "text"
        for nxt in lines[i + 1 : i + 12]:
            if c := _CAUSE.match(nxt):
                part, value = "cause", c.group(1)
            elif w := _WANT.match(nxt):
                part, value = "want", w.group(1)
            elif not nxt.strip() or _NOTE.match(nxt) or _END.match(nxt):
                break
            else:
                value = parts[part] + " " + nxt
            parts[part] = " ".join(value.split())
        found.append(Note(task, f"{rel}:{i + 1}", parts["text"], parts["cause"], parts["want"]))
    return found


def authority(rest: str) -> str:
    text = records.dash_strip(rest).lower()
    if text.startswith("user:"):
        return "your words"
    if m := re.match(r"standing decision\s+(sd-\d+)", text):
        return m.group(1).upper()
    if text.startswith("assignment"):
        return "assignment"
    return "no authority"


def task(task_dir: Path, today: date) -> Task:
    """Read one task folder."""
    logs = [p for p in task_dir.rglob("*.md") if p.name in _LOGS]
    newest = max([_mtime(p) for p in logs] + [_mtime(task_dir)])
    t = Task(task_dir.name, bool(records.receipts(task_dir / "worklog.md")), newest)
    t.lessons = (task_dir / "lessons_learned.md").is_file()
    worklog = records.scan(task_dir / "worklog.md")
    for r in worklog:
        if r.kind == "route":
            t.routes.append(r.value)
        elif r.kind == "approval":
            t.approvals.append(f"{r.value}: {authority(r.rest)}")
        elif r.kind == "stop":
            t.stops.append(r)
        elif r.kind == "censor" and r.value == "FAIL":
            t.fails["design review"] += 1
    sub_recs: list[records.Record] = []
    for sub in records.subtask_dirs(task_dir):
        recs = records.scan(sub / "subtask_worklog.md", f"{sub.name}/subtask_worklog.md")
        sub_recs += recs
        for r in recs:
            if r.kind in ("reviewer", "censor", "tester") and r.value == "FAIL":
                t.fails[r.kind] += 1
    for r in sub_recs + worklog:
        if r.kind == "criterion":
            t.criteria[r.value] = r.status
            if r.status == "not applicable" and "waiv" in r.rest.lower():
                t.waivers.append(f"{r.value} ({r.where()})")
            elif r.status != "not applicable":
                t.waivers = [w for w in t.waivers if not w.startswith(f"{r.value} ")]
    for p in sorted(logs):
        t.notes += notes(p, task_dir.name, str(p.relative_to(task_dir)))
    done = {r.value for r in worklog if r.kind == "debt done"}
    for r in worklog:
        if r.kind == "debt" and r.value not in done:
            t.debts.append(f"{r.rest} ({r.where()})")
            by = _BY.search(r.rest)
            if by and (when := _parse(by.group(1))) and when < today:
                t.overdue.append(f"{r.rest} ({r.where()})")
    return t


def changes(proj_home: Path) -> tuple[date | None, list[Change]]:
    """The last review date and the change rows of PROJ_HOME/lessons_learned.md."""
    section = ""
    last: date | None = None
    rows: list[Change] = []
    for text in records.read(proj_home / "lessons_learned.md").splitlines():
        if text.startswith("## "):
            section = text[3:].strip().lower()
            continue
        if not text.startswith("|") or set(text) <= set("|-: "):
            continue
        cells = [c.strip() for c in text.strip().strip("|").split("|")]
        when = _parse(cells[0])
        if when is None:
            continue
        if section.startswith("process review"):
            last = max(last, when) if last else when
        elif section.startswith("changes") and len(cells) >= 7:
            rows.append(Change(cells[0], cells[1], cells[5], cells[6]))
    return last, rows


def _parse(text: str) -> date | None:
    m = _DATE.search(text)
    if not m:
        return None
    try:
        return date.fromisoformat(m.group(1))
    except ValueError:
        return None


@dataclass
class Review:
    """The review answer: due or not, why, and the signals."""

    due: bool
    reasons: list[str]
    lines: list[str]

    def render(self, brief: bool = False) -> str:
        head = ("Process review: DUE — " if self.due else "Process review: not due — ") + (
            "; ".join(self.reasons)
        )
        return head if brief else "\n".join([head, *self.lines])


def review(
    proj_home: Path,
    today: date,
    every_tasks: int = 10,
    every_days: int = 14,
    since: date | None = None,
) -> Review:
    """Signals across the tasks changed since the last review (or ``since``)."""
    last, rows = changes(proj_home)
    start = since or last
    tasks_dir = proj_home / "tasks"
    all_tasks = (
        [task(p, today) for p in sorted(tasks_dir.iterdir()) if p.is_dir()]
        if tasks_dir.is_dir()
        else []
    )
    period = [t for t in all_tasks if start is None or t.changed >= start]
    closed = [t for t in period if t.closed]

    by_place: dict[str, list[Note]] = defaultdict(list)
    primary: dict[str, list[Note]] = defaultdict(list)
    for t in period:
        for n in t.notes:
            primary[n.places()[0]].append(n)
            for place in n.places():
                by_place[place].append(n)
    repeated = {
        p: ns for p, ns in by_place.items() if len({n.task for n in ns}) >= 2 and p != "other"
    }
    stop_rules: dict[str, set[str]] = defaultdict(set)
    for t in period:
        for s in t.stops:
            stop_rules[s.value.split(" \u2014 ")[0].split(" - ")[0].strip().lower()].add(t.name)
    repeated_stops = {k: v for k, v in stop_rules.items() if len(v) >= 2}
    due_checks = [
        c
        for c in rows
        if c.result.strip().lower() in ("", "pending", "-")
        and (d := _parse(c.check_by)) is not None
        and d <= today
    ]

    reasons: list[str] = []
    if last is None and closed:
        reasons.append(f"no review recorded yet; {len(closed)} closed task(s)")
    if len(closed) >= every_tasks:
        reasons.append(f"{len(closed)} tasks closed since the last review (every {every_tasks})")
    if last is not None and (today - last).days >= every_days and period:
        reasons.append(f"{(today - last).days} days since the last review (every {every_days})")
    if repeated:
        reasons.append("friction notes name the same place in 2+ tasks: " + ", ".join(repeated))
    if repeated_stops:
        reasons.append("the same stop in 2+ tasks: " + ", ".join(repeated_stops))
    if due_checks:
        reasons.append(f"{len(due_checks)} earlier change(s) due for an effect check")
    overdue = [f"{t.name}: {d}" for t in all_tasks for d in t.overdue]
    if overdue:
        reasons.append(f"{len(overdue)} hotfix debt item(s) overdue — show them to the user")
    due = bool(reasons)
    if not due:
        reasons.append(
            f"{len(closed)} closed of {every_tasks}; "
            + (f"last review {last}" if last else "no review yet")
        )

    lines = [
        f"Period: {'since ' + str(start) if start else 'all tasks'}"
        f" · tasks: {len(period)} (closed {len(closed)}, open {len(period) - len(closed)})"
    ]
    lines += _numbers(period)
    debts = [f"{t.name}: {d}" for t in all_tasks for d in t.debts]
    if debts:
        lines.append("Open hotfix debt (all tasks):")
        lines += [f"  - {d}" + ("  ← overdue" if d in overdue else "") for d in debts]
    if due_checks:
        lines.append("Changes due for an effect check (retained / rolled back / not assessed):")
        lines += [f"  - {c.when}: {c.what} (check by {c.check_by})" for c in due_checks]
    lines.append(f"Friction notes: {sum(len(t.notes) for t in period)}")
    for place, ns in sorted(by_place.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        tasks = sorted({n.task for n in ns})
        mark = "  ← repeated" if place in repeated else ""
        lines.append(f"  {place}: {len(ns)} note(s) in {', '.join(tasks)}{mark}")
        for n in ns:
            if n not in primary[place]:
                lines.append(f"    - {n.task}/{n.where}: listed under {n.places()[0]}")
                continue
            lines.append(f"    - {n.task}/{n.where}: {n.text}")
            if n.cause:
                lines.append(f"      cause: {n.cause}")
            if n.want:
                lines.append(f"      want: {n.want}")
    lessons = [t.name for t in period if t.lessons]
    if lessons:
        lines.append("Distilled lessons: " + ", ".join(f"{x}/lessons_learned.md" for x in lessons))
    return Review(due, reasons, lines)


def _numbers(period: list[Task]) -> list[str]:
    routes = Counter(t.routes[-1] for t in period if t.routes)
    raised = [t.name for t in period if len({r for r in t.routes if r != "research"}) > 1]
    none = [t.name for t in period if not t.routes]
    auth = Counter(a.split(": ", 1)[1] for t in period for a in t.approvals)
    crit = Counter(s for t in period for s in t.criteria.values())
    waivers = [f"{t.name}: {w}" for t in period for w in t.waivers]
    fails = sum((t.fails for t in period), Counter[str]())
    out = [
        "Routes: "
        + (", ".join(f"{k} {v}" for k, v in sorted(routes.items())) or "none recorded")
        + (f" · raised mid-task: {', '.join(raised)}" if raised else "")
        + (f" · no route: {', '.join(none)}" if none else ""),
        "Approvals by: " + (", ".join(f"{k} {v}" for k, v in sorted(auth.items())) or "none"),
        "Criteria: " + (", ".join(f"{k} {v}" for k, v in sorted(crit.items())) or "none recorded"),
    ]
    if waivers:
        out.append("Waived by you: " + "; ".join(waivers))
    out.append(
        "FAIL verdicts: " + (", ".join(f"{k} {v}" for k, v in sorted(fails.items())) or "none")
    )
    stops = [(t.name, s) for t in period for s in t.stops]
    if stops:
        out.append("Stops:")
        out += [f"  - {name}: {s.value} ({s.where()})" for name, s in stops]
    return out
