"""Task records check: does a task folder hold the records its next step needs.

Reads the fixed record lines the team writes into its task records (route,
approvals, verdicts, stops) and the files each step leaves. Everything else in
the worklogs is free text and is ignored.
"""

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

__all__: list[str] = []

ROUTES = ("quick", "standard", "strict")
STEPS = ("status", "approval", "code", "review", "test", "done", "report")

_PREFIX = r"^\s*(?:[-*]\s+)?(?:\*\*)?(?:[\w:.\-]+(?:\s+[\w:.\-]+)?\s+[\u2014\u2013-]\s+)?(?:\*\*)?"
_ROUTE = re.compile(_PREFIX + r"Route:\s*(?:\*\*)?(quick|standard|strict)\b", re.IGNORECASE)
_APPROVAL = re.compile(
    _PREFIX + r"(Design|Mini-brief|Release)\s+status:\s*(?:\*\*)?USER-APPROVED\b", re.IGNORECASE
)
_VERDICT = re.compile(
    _PREFIX + r"(Reviewer|Censor|Tester)\s+verdict:\s*(?:\*\*)?(PASS|FAIL)\b", re.IGNORECASE
)
_STOP = re.compile(_PREFIX + r"STOP:\s*(.+)$")
_ARCHITECT_PLANNED = re.compile(r"^>\s*\*\*architect-planned\*\*", re.MULTILINE)
_MINI_BRIEF_FIELDS = ("Exact change", "Acceptance", "Tests")


@dataclass(frozen=True)
class Record:
    """One record line: what it says and where."""

    kind: str
    value: str
    file: str
    line: int

    def where(self) -> str:
        return f"{self.file}:{self.line}"


@dataclass
class Result:
    """Outcome of a check: blocking problems, warnings and plain facts."""

    task: str
    step: str
    subtask: str | None = None
    errors: list[str] = field(default_factory=lambda: list[str]())
    warnings: list[str] = field(default_factory=lambda: list[str]())
    facts: list[str] = field(default_factory=lambda: list[str]())

    @property
    def ok(self) -> bool:
        return not self.errors

    def render(self) -> str:
        head = f"{self.task} · step {self.step}"
        if self.subtask:
            head += f" · subtask {self.subtask}"
        verdict = "OK" if self.ok else f"BLOCKED ({len(self.errors)} missing)"
        lines = [f"{head}: {verdict}"]
        lines += [f"  {f}" for f in self.facts]
        lines += [f"  ✗ {e}" for e in self.errors]
        lines += [f"  ! {w}" for w in self.warnings]
        if not self.ok:
            lines.append(
                "  Do not take this step. Have the record written by whoever owns it"
                " (the user's approval only from the user's words); never write a record"
                " to satisfy this check."
            )
        return "\n".join(lines)


def scan(path: Path) -> list[Record]:
    """Record lines in one file, in order. A missing file has none."""
    if not path.is_file():
        return []
    found: list[Record] = []
    for n, text in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        if m := _ROUTE.match(text):
            found.append(Record("route", m.group(1).lower(), path.name, n))
        elif m := _APPROVAL.match(text):
            found.append(Record("approval", m.group(1).lower(), path.name, n))
        elif m := _VERDICT.match(text):
            found.append(Record(m.group(1).lower(), m.group(2).upper(), path.name, n))
        elif m := _STOP.match(text):
            found.append(Record("stop", m.group(1).strip(), path.name, n))
    return found


def last(records: Iterable[Record], kind: str) -> Record | None:
    hit: Record | None = None
    for r in records:
        if r.kind == kind:
            hit = r
    return hit


def after(records: list[Record], mark: Record | None) -> list[Record]:
    """Records of the same file that come after ``mark`` (all of them without a mark)."""
    if mark is None:
        return records
    return [r for r in records if r.file != mark.file or r.line > mark.line]


def subtask_dirs(task_dir: Path) -> list[Path]:
    return sorted(p for p in task_dir.iterdir() if p.is_dir() and (p / "subtask.md").is_file())


def is_investigation(sub: Path) -> bool:
    return (sub / "investigation.md").is_file() or (sub / "investigation_log.md").is_file()


class _Check:
    def __init__(self, task_dir: Path, result: Result) -> None:
        self.dir = task_dir
        self.r = result
        self.worklog = scan(task_dir / "worklog.md")
        self.route = last(self.worklog, "route")

    def plan(self) -> None:
        plan = self.dir / "plan.md"
        if not plan.is_file():
            self.r.errors.append(
                "no plan.md in the task folder (taskmaster writes the intake brief there)"
            )
            return
        if self.route is None:
            self.r.errors.append(
                "no route record in worklog.md: a line"
                " `Route: <quick|standard|strict> — <reason> (floor: …)`"
            )
            return
        self.r.facts.append(f"route: {self.route.value} ({self.route.where()})")
        plan_route = last(scan(plan), "route")
        if plan_route is None:
            self.r.warnings.append(
                "plan.md has no route line; proj-routes asks for it in both files"
            )
        elif plan_route.value != self.route.value:
            self.r.warnings.append(
                f"plan.md says route {plan_route.value} ({plan_route.where()}), worklog.md says"
                f" {self.route.value}; the worklog's latest record counts"
            )

    def design(self) -> None:
        if self.route is None:
            return
        text = (
            (self.dir / "plan.md").read_text(encoding="utf-8", errors="replace")
            if (self.dir / "plan.md").is_file()
            else ""
        )
        if self.route.value == "quick":
            missing = [f for f in _MINI_BRIEF_FIELDS if f.lower() not in text.lower()]
            if missing:
                self.r.errors.append(f"the mini-brief in plan.md lacks: {', '.join(missing)}")
            if "follow-up" not in text.lower():
                self.r.warnings.append(
                    "the mini-brief lists no follow-ups (write `none` if there are none)"
                )
            return
        arch = self.dir / "architecture.md"
        if not arch.is_file():
            self.r.errors.append(
                f"route {self.route.value}: no architecture.md (architect's design)"
            )
            return
        if self.route.value == "strict":
            low = arch.read_text(encoding="utf-8", errors="replace").lower()
            if "worst case" not in low or not any(
                w in low for w in ("way back", "rollback", "revert")
            ):
                self.r.errors.append("route strict: architecture.md has no worst case and way back")
        verdicts = [v for v in after(self.worklog, self.route) if v.kind == "censor"]
        if not verdicts:
            self.r.errors.append(
                "no design review after the route record: censor appends"
                " `Censor verdict: PASS|FAIL` to worklog.md"
            )
            return
        v = verdicts[-1]
        if v.value == "PASS":
            self.r.facts.append(f"design review: PASS ({v.where()})")
            return
        stops = [s for s in after(self.worklog, v) if s.kind == "stop"]
        if stops:
            self.r.facts.append(
                f"design review: FAIL ({v.where()}),"
                f" stopped: {stops[-1].value} ({stops[-1].where()})"
            )
            self.r.warnings.append(
                "the design review failed; present it to the user as a stop, with the open issues"
            )
        else:
            self.r.errors.append(
                f"the latest design review failed ({v.where()}):"
                " revise, or record a STOP per proj-routes"
            )

    def approved(self, sub: Path | None) -> None:
        if self.route is None:
            return
        want = "mini-brief" if self.route.value == "quick" else "design"
        hits = [
            a for a in after(self.worklog, self.route) if a.kind == "approval" and a.value == want
        ]
        if not hits and sub is not None and want == "mini-brief":
            hits = [
                a
                for a in scan(sub / "subtask_worklog.md")
                if a.kind == "approval" and a.value == want
            ]
        label = "Mini-brief" if want == "mini-brief" else "Design"
        if hits:
            self.r.facts.append(f"{label} status: USER-APPROVED ({hits[-1].where()})")
        else:
            self.r.errors.append(
                f"no `{label} status: USER-APPROVED` record after the route record"
                f" ({self.route.where()});"
                " implementation needs the user's approval of the plan"
            )

    def scaffold(self, sub: Path) -> None:
        for name in ("subtask.md", "subtask_worklog.md"):
            if not (sub / name).is_file():
                self.r.errors.append(f"{sub.name}: no {name} (delegation checklist)")
        planned = (sub / "subtask.md").is_file() and _ARCHITECT_PLANNED.search(
            (sub / "subtask.md").read_text(encoding="utf-8", errors="replace")
        )
        if planned and not (sub / "architecture.md").is_file():
            self.r.errors.append(
                f"{sub.name}: marked architect-planned, but has no architecture.md"
            )

    def reviewed(self, sub: Path) -> None:
        recs = scan(sub / "subtask_worklog.md")
        for who, files in (("reviewer", "review_*.md"), ("censor", "censor_*.md")):
            v = last(recs, who)
            if v is None:
                self.r.errors.append(
                    f"{sub.name}: no `{who.capitalize()} verdict:` line in subtask_worklog.md"
                )
            elif v.value != "PASS":
                self.r.errors.append(
                    f"{sub.name}: the latest {who} verdict is {v.value} ({v.where()})"
                )
            else:
                self.r.facts.append(f"{sub.name}: {who} PASS ({v.where()})")
            if not any(sub.glob(files)) and not any(self.dir.glob(files)):
                self.r.warnings.append(f"{sub.name}: no {files} file next to the {who} verdict")

    def tested(self, sub: Path) -> None:
        v = last(scan(sub / "subtask_worklog.md"), "tester")
        if v is None:
            self.r.errors.append(f"{sub.name}: no `Tester verdict:` line in subtask_worklog.md")
        elif v.value != "PASS":
            self.r.errors.append(
                f"{sub.name}: the latest tester verdict is {v.value} ({v.where()})"
            )
        else:
            self.r.facts.append(f"{sub.name}: tester PASS ({v.where()})")
        if not any(sub.glob("testing_*.md")):
            self.r.warnings.append(f"{sub.name}: no testing_*.md report")

    def released(self) -> None:
        if self.route is None or self.route.value != "strict":
            return
        hits = [
            a
            for a in after(self.worklog, self.route)
            if a.kind == "approval" and a.value == "release"
        ]
        if hits:
            self.r.facts.append(f"Release status: USER-APPROVED ({hits[-1].where()})")
        else:
            self.r.errors.append(
                "route strict: no `Release status: USER-APPROVED` record before the final report"
            )

    def stops(self) -> None:
        for s in (x for x in self.worklog if x.kind == "stop"):
            self.r.warnings.append(
                f"stop recorded: {s.value} ({s.where()}); report how it was decided"
            )


def check(proj_home: Path, task: str, step: str = "status", subtask: str | None = None) -> Result:
    """Check the records of ``PROJ_HOME/tasks/<task>`` for the step about to be taken."""
    r = Result(task, step, subtask)
    if step not in STEPS:
        r.errors.append(f"unknown step {step!r}; one of: {', '.join(STEPS)}")
        return r
    tasks = proj_home / "tasks"
    if not task or "/" in task or task.startswith("."):
        r.errors.append(f"bad task name {task!r}: give the folder name under {tasks}")
        return r
    task_dir = tasks / task
    if not task_dir.is_dir():
        known = sorted(p.name for p in tasks.iterdir() if p.is_dir()) if tasks.is_dir() else []
        r.errors.append(
            f"no task folder {task_dir}" + (f"; tasks: {', '.join(known)}" if known else "")
        )
        return r
    c = _Check(task_dir, r)
    sub: Path | None = None
    if subtask is not None:
        sub = task_dir / subtask
        if not sub.is_dir():
            r.errors.append(f"no subtask folder {sub}")
            return r
    elif step in ("code", "review", "test", "done"):
        r.errors.append(f"step {step} is about one subtask: give its folder name")
        return r

    if step == "status":
        _status(c, task_dir)
        return r
    c.plan()
    c.design()
    if step == "approval":
        return r
    c.approved(sub)
    if step in ("code", "review", "test", "done") and sub is not None:
        c.scaffold(sub)
        if step in ("test", "done"):
            c.reviewed(sub)
        if step == "done":
            c.tested(sub)
        return r
    impl = [s for s in subtask_dirs(task_dir) if not is_investigation(s)]
    if not impl:
        r.errors.append("no implementation subtask folder (NNN_Name/ with subtask.md)")
    for s in impl:
        c.scaffold(s)
        c.reviewed(s)
        c.tested(s)
    c.released()
    c.stops()
    return r


def _status(c: _Check, task_dir: Path) -> None:
    r = c.r
    r.facts.append(
        f"route: {c.route.value} ({c.route.where()})" if c.route else "route: not recorded yet"
    )
    for a in (x for x in c.worklog if x.kind == "approval"):
        r.facts.append(f"{a.value} approved ({a.where()})")
    for v in (x for x in c.worklog if x.kind == "censor"):
        r.facts.append(f"design review {v.value} ({v.where()})")
    for s in (x for x in c.worklog if x.kind == "stop"):
        r.facts.append(f"STOP: {s.value} ({s.where()})")
    for sub in subtask_dirs(task_dir):
        if is_investigation(sub):
            done = (
                "investigation.md written"
                if (sub / "investigation.md").is_file()
                else "investigation running"
            )
            r.facts.append(f"{sub.name}: {done}")
            continue
        recs = scan(sub / "subtask_worklog.md")
        parts = [
            f"{who} {v.value}" for who in ("reviewer", "censor", "tester") if (v := last(recs, who))
        ]
        r.facts.append(f"{sub.name}: " + (", ".join(parts) if parts else "no verdicts yet"))
