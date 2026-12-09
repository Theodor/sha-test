"""Task records check: does a task folder hold the records its next step needs.

Reads the fixed record lines the team writes into its task records (route,
approvals, verdicts, stops) and the files each step leaves. Everything else in
the worklogs is free text and is ignored.
"""

import hashlib
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

from projtools import findings

__all__: list[str] = []

ROUTES = ("research", "hotfix", "quick", "standard", "strict")
CODE_STEPS = ("approval", "code", "review", "test", "done")
STEPS = ("status", "approval", "code", "review", "test", "done", "report")

_PREFIX = r"^\s*(?:[-*]\s+)?(?:\*\*)?(?:[\w:.\-]+(?:\s+[\w:.\-]+)?\s+[\u2014\u2013-]\s+)?(?:\*\*)?"
_ROUTE = re.compile(
    _PREFIX + r"Route:\s*(?:\*\*)?\s*(research|hotfix|quick|standard|strict)\b", re.IGNORECASE
)
_APPROVAL = re.compile(
    _PREFIX
    + r"(Design|Mini-brief|Release|Hotfix)\s+status:\s*(?:\*\*)?\s*USER-APPROVED\b(?:\*\*)?(.*)$",
    re.IGNORECASE,
)
_ASSIGNMENT = re.compile(_PREFIX + r"Assignment:\s*(?:\*\*)?\s*(.+)$")
_CRITERION = re.compile(
    _PREFIX
    + r"Criterion\s+(AC\d+):\s*(?:\*\*)?\s*"
    + r"(passed|failed|waiting|not applicable)\b\s*(.*)$",
    re.IGNORECASE,
)
_AC = re.compile(r"^\s*(?:[-*]\s+)?(?:\*\*)?(AC\d+)(?:\*\*)?\s*[:.)]\s*(.+)$")
_SD = re.compile(r"^\s*(?:[-*]\s+)?(?:\*\*)?(SD-\d+)(?:\*\*)?\s*[\u2014\u2013:-]+\s*(.+)$")
_DASH = re.compile(r"^\s*[\u2014\u2013-]+\s*")
_WORDS = re.compile(r"[\"\u201c]([^\"\u201d]*)[\"\u201d]")
_USER = re.compile(r"^user:\s*" + _WORDS.pattern, re.IGNORECASE)
_USER_ANY = re.compile(r"user:\s*" + _WORDS.pattern, re.IGNORECASE)
_SD_REF = re.compile(r"^standing decision\s+(SD-\d+)\b", re.IGNORECASE)
_ASSIGNED = re.compile(r"^assignment\b", re.IGNORECASE)
_WAIVED = re.compile(r"waived by the user:\s*" + _WORDS.pattern, re.IGNORECASE)
_FOLLOW_UPS = re.compile(
    r"^\s*(?:[-*]\s+|#+\s*)?(?:\*\*)?Follow-ups?\b[^:]*:?(?:\*\*)?\s*(.*)$", re.I
)
_ITEM = re.compile(r"^(?:[-*]|\d+[.)])\s+(.+)$")
GATES = {
    "mini-brief": "Mini-brief",
    "design": "Design",
    "release": "Release",
    "hotfix": "Hotfix",
}
RESULTS = ("confirmed", "refuted", "strong indication", "inconclusive")
_RESULT = re.compile(
    _PREFIX + r"Result:\s*(?:\*\*)?\s*(" + "|".join(RESULTS) + r")\b(?:\*\*)?\s*(.*)$",
    re.IGNORECASE,
)
_DEBT_DONE = re.compile(_PREFIX + r"Debt done:\s*(?:\*\*)?\s*(.+)$", re.IGNORECASE)
_DEBT = re.compile(_PREFIX + r"Debt:\s*(?:\*\*)?\s*(.+)$", re.IGNORECASE)
_BY = re.compile(r"\bby:\s*([^;]+)", re.IGNORECASE)
_HOTFIX_FIELDS = ("What breaks:", "Way back:")
_FLOOR = re.compile(_PREFIX + r"Floor:\s*(none|standard|strict)\b", re.IGNORECASE)
_QUICK = re.compile(_PREFIX + r"Quick route:\s*(fits|exceeds)\b\s*(.*)$", re.IGNORECASE)
_CROSSES = re.compile(_PREFIX + r"Crosses repositories:\s*(yes|no)\b\s*(.*)$", re.IGNORECASE)
_TOUCHED = re.compile(_PREFIX + r"Rules touched:\s*(.*)$", re.IGNORECASE)
_RULE = re.compile(
    _PREFIX + r"Rule\s+(INV-\d+):\s*(?:\*\*)?\s*(kept|changed|broken)\b\s*(.*)$",
    re.IGNORECASE,
)
_UPSTREAM = re.compile(r"^\s*(?:[-*]\s+)?(?:\*\*)?Upstream:(?:\*\*)?\s*(.+)$", re.MULTILINE)
_INV = re.compile(r"\bINV-\d+\b")
_KEY = r"([A-Z][A-Z0-9_]+-\d+)"
_TICKET = re.compile(r"^\s*(?:[-*]\s+)?(?:\*\*)?Ticket:(?:\*\*)?\s*" + _KEY + r"\b", re.MULTILINE)
_JIRA = re.compile(
    _PREFIX
    + r"Jira comment:\s*(?:\*\*)?\s*"
    + _KEY
    + r"\s*[\u2014\u2013-]+\s*(approval|receipt)\b"
    + r"\s*(?:[\u2014\u2013-]+\s*)?(posted|not posted)?(.*)$",
    re.IGNORECASE,
)
JIRA_POINTS = ("approval", "receipt")
RANK = {"quick": 0, "standard": 1, "strict": 2}
PROVENANCE = ("origin", "license", "ai", "policy")
_RECEIPT = re.compile(r"^Receipt:\s*(\d{4}-\d{2}-\d{2})\b", re.MULTILINE)
_HEADING = re.compile(r"^(#+)\s*(.*?)\s*$")
RESEARCH_OUTPUTS = ("investigation.md", "perf_analysis.md")
_REVISION = re.compile(r"^Revision: ([0-9a-f]{64})$", re.MULTILINE)
_VERDICT_REVISION = re.compile(r"\brevision ([0-9a-f]{64})\s*$")
_VERDICT = re.compile(
    _PREFIX + r"(Reviewer|Censor|Tester)\s+verdict:\s*(?:\*\*)?\s*(PASS|FAIL)\b", re.IGNORECASE
)
_STOP_RESOLVED = re.compile(_PREFIX + r"STOP resolved:\s*(\d+)\s*—\s*(\S.*)$")
_STOP = re.compile(_PREFIX + r"STOP:\s*(?:\*\*)?\s*(.+)$")
_ARCHITECT_PLANNED = re.compile(r"^>\s*\*\*architect-planned\*\*", re.MULTILINE)
_MINI_BRIEF_FIELDS = ("Exact change", "Acceptance", "Tests")


@dataclass(frozen=True)
class Record:
    """One record line: what it says and where."""

    kind: str
    value: str
    file: str
    line: int
    rest: str = ""
    status: str = ""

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
    receipt: list[str] = field(default_factory=lambda: list[str]())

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
        elif self.receipt:
            lines.append("  Receipt (show it in the final report):")
            lines += [f"    {x}" for x in self.receipt]
        return "\n".join(lines)


def dash_strip(text: str) -> str:
    """Text after a leading dash: `` — user: "…"`` → ``user: "…"``."""
    return _DASH.sub("", text.strip(), count=1)


def section(text: str, title: str) -> list[str] | None:
    """Lines of the first heading section whose title starts with ``title``."""
    lines = text.splitlines()
    for i, t in enumerate(lines):
        h = _HEADING.match(t)
        if h and h.group(2).lower().strip("*").startswith(title):
            level = len(h.group(1))
            out: list[str] = []
            for u in lines[i + 1 :]:
                g = _HEADING.match(u)
                if g and len(g.group(1)) <= level:
                    break
                out.append(u)
            return out
    return None


def label(text: str) -> str:
    """The label of a heading, a bullet or a ``Key: value`` line, lower case."""
    t = re.sub(r"^\s*(?:#+|[-*])?\s*", "", text).replace("**", "")
    return (t if text.lstrip().startswith("#") else t.split(":", 1)[0] if ":" in t else "").lower()


def receipts(worklog: Path) -> list[tuple[int, str]]:
    """``Receipt: <date>`` record lines of a worklog: (line, date)."""
    return [
        (n, m.group(1))
        for n, t in enumerate(read(worklog).splitlines(), 1)
        if (m := _RECEIPT.match(t))
    ]


def append_receipt(task_dir: Path, result: Result, today: date) -> str:
    """Append the receipt to the task's worklog.md, unless the same one is already last."""
    worklog = task_dir / "worklog.md"
    body = [f"> {x}" for x in result.receipt]
    text = read(worklog)
    found = receipts(worklog)
    if found:
        tail = text.splitlines()[found[-1][0] :]
        if tail[: len(body)] == body:
            return f"the same receipt is already in worklog.md:{found[-1][0]}"
    block = [f'Receipt: {today} \u2014 proj_check_task(step="report")', *body]
    sep = "" if not text or text.endswith("\n\n") else ("\n" if text.endswith("\n") else "\n\n")
    with worklog.open("a", encoding="utf-8") as f:
        f.write(sep + "\n".join(block) + "\n")
    return f"receipt appended to worklog.md:{len((text + sep).splitlines()) + 1}"


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace") if path.is_file() else ""


def scan(path: Path, name: str | None = None) -> list[Record]:
    """Record lines in one file, in order. A missing file has none."""
    if not path.is_file():
        return []
    found: list[Record] = []
    file = name or path.name
    for n, text in enumerate(read(path).splitlines(), 1):
        if m := _ROUTE.match(text):
            found.append(Record("route", m.group(1).lower(), file, n))
        elif m := _APPROVAL.match(text):
            found.append(Record("approval", m.group(1).lower(), file, n, m.group(2).strip()))
        elif m := _ASSIGNMENT.match(text):
            found.append(Record("assignment", "", file, n, m.group(1).strip()))
        elif m := _CRITERION.match(text):
            rest = _DASH.sub("", m.group(3).strip(), count=1)
            found.append(Record("criterion", m.group(1).upper(), file, n, rest, m.group(2).lower()))
        elif m := _VERDICT.match(text):
            revision = _VERDICT_REVISION.search(text[m.end() :])
            found.append(
                Record(
                    m.group(1).lower(), m.group(2).upper(), file, n, revision[1] if revision else ""
                )
            )
        elif m := _JIRA.match(text):
            state = (m.group(3) or "").lower()
            found.append(Record("jira", m.group(2).lower(), file, n, m.group(1).upper(), state))
        elif m := _STOP_RESOLVED.match(text):
            found.append(Record("stop resolved", m[1], file, n, m[2]))
        elif m := _STOP.match(text):
            found.append(Record("stop", m.group(1).strip(), file, n))
        elif m := _FLOOR.match(text):
            found.append(Record("floor", m.group(1).lower(), file, n))
        elif m := _QUICK.match(text):
            found.append(Record("quick", m.group(1).lower(), file, n, dash_strip(m.group(2))))
        elif m := _CROSSES.match(text):
            found.append(Record("crosses", m.group(1).lower(), file, n, dash_strip(m.group(2))))
        elif m := _TOUCHED.match(text):
            found.append(Record("touched", " ".join(_INV.findall(m.group(1))), file, n))
        elif m := _RULE.match(text):
            found.append(
                Record(
                    "rule", m.group(1).upper(), file, n, dash_strip(m.group(3)), m.group(2).lower()
                )
            )
        elif m := _RESULT.match(text):
            found.append(Record("result", m.group(1).lower(), file, n, dash_strip(m.group(2))))
        elif m := _DEBT_DONE.match(text):
            found.append(Record("debt done", item(m.group(1)), file, n, m.group(1).strip()))
        elif m := _DEBT.match(text):
            found.append(Record("debt", item(m.group(1)), file, n, m.group(1).strip()))
    return found


def item(text: str) -> str:
    """The name of a debt item: the text before its first dash or semicolon."""
    return re.split(r"\s+[\u2014\u2013-]\s+|;", text.strip(), maxsplit=1)[0].strip().lower()


def research_outputs(task_dir: Path) -> list[Path]:
    """investigation.md and perf_analysis.md in the task folder and its subfolders."""
    found: list[Path] = []
    for d in [task_dir, *sorted(p for p in task_dir.iterdir() if p.is_dir())]:
        found += [d / name for name in RESEARCH_OUTPUTS if (d / name).is_file()]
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


def fields(text: str) -> dict[str, str]:
    """``key: value; key: value`` pairs of a standing decision line."""
    out: dict[str, str] = {}
    for part in text.split(";"):
        key, sep, value = part.partition(":")
        if sep:
            out[key.strip().lower()] = value.strip()
    return out


def standing_decisions(proj_home: Path) -> dict[str, dict[str, str]]:
    """``SD-<n> — gates: …; routes: …; words: "…"; since: …; revisit: …`` lines."""
    found: dict[str, dict[str, str]] = {}
    for text in read(proj_home / "standing_decisions.md").splitlines():
        if m := _SD.match(text):
            found.setdefault(m.group(1).upper(), fields(m.group(2)))
    return found


def criteria(plan_text: str) -> tuple[dict[str, str], list[str]]:
    """Acceptance criteria ``AC<n>: …`` of plan.md (first definition wins) and duplicate IDs."""
    found: dict[str, str] = {}
    dups: list[str] = []
    for text in plan_text.splitlines():
        if m := _AC.match(text):
            key = m.group(1).upper()
            if key in found:
                if m.group(2).strip() != found[key]:
                    dups.append(key)
            else:
                found[key] = m.group(2).strip()
    return found, dups


def follow_ups(plan_text: str) -> list[str]:
    """Follow-ups listed in plan.md: on the Follow-ups line and the list items under it."""
    lines = plan_text.splitlines()
    out: list[str] = []
    for i, text in enumerate(lines):
        m = _FOLLOW_UPS.match(text)
        if not m:
            continue
        if first := m.group(1).strip():
            out.append(first)
        indent = len(text) - len(text.lstrip())
        heading = text.lstrip().startswith("#")
        started = False
        for nxt in lines[i + 1 :]:
            body = nxt.strip()
            if not body:
                if heading and not started:
                    continue
                break
            depth = len(nxt) - len(nxt.lstrip())
            if not heading and depth <= indent:
                break
            if item := _ITEM.match(body):
                out.append(item.group(1).strip())
                started = True
            elif started and out:
                out[-1] += " " + body
            else:
                break
    return [x for x in out if x.strip(" .").lower() not in ("none", "-", "")]


def subtask_dirs(task_dir: Path) -> list[Path]:
    return sorted(p for p in task_dir.iterdir() if p.is_dir() and (p / "subtask.md").is_file())


def is_investigation(sub: Path) -> bool:
    return (sub / "investigation.md").is_file() or (sub / "investigation_log.md").is_file()


def plan_revision(task_dir: Path, route: str) -> str:
    """Identify the exact plan and, where required, the architecture it approves."""
    files = ("plan.md",) if route == "quick" else ("plan.md", "architecture.md")
    digest = hashlib.sha256()
    for name in files:
        path = task_dir / name
        if not path.is_file():
            return ""
        content = path.read_bytes()
        digest.update(len(content).to_bytes(8, "big"))
        digest.update(content)
    return digest.hexdigest()


class _Check:
    def __init__(self, proj_home: Path, task_dir: Path, result: Result, today: date) -> None:
        self.home = proj_home
        self.dir = task_dir
        self.r = result
        self.today = today
        self.worklog = scan(task_dir / "worklog.md")
        self.route = last(self.worklog, "route")
        self.approvals: list[str] = []

    def authority(self, a: Record) -> str | None:
        """Who approved and on what authority; errors for a missing or unfounded one."""
        label = f"`{GATES[a.value]} status: USER-APPROVED` ({a.where()})"
        rest = _DASH.sub("", a.rest, count=1)
        if m := _USER.match(rest):
            if not m.group(1).strip():
                self.r.errors.append(f"{label}: the user's words are empty")
                return None
            return f'user: "{m.group(1).strip()}"'
        if m := _SD_REF.match(rest):
            return self.standing(a, m.group(1).upper(), label)
        if _ASSIGNED.match(rest):
            given = [
                x
                for x in self.worklog
                if x.kind == "assignment" and (x.file != a.file or x.line < a.line)
            ]
            words = _USER_ANY.search(given[-1].rest) if given else None
            if not given:
                self.r.errors.append(
                    f"{label} cites an assignment, but worklog.md has no earlier"
                    ' `Assignment: <who decides what> — user: "<words>"` line'
                )
                return None
            if words is None or not words.group(1).strip():
                self.r.errors.append(
                    f"the assignment ({given[-1].where()}) has no user's words:"
                    ' `— user: "<words>"`'
                )
                return None
            return f"assignment ({given[-1].where()}): {given[-1].rest}"
        self.r.errors.append(
            f"{label} says nothing of who approved: end it with"
            ' `— user: "<the user\'s words>"`, `— standing decision SD-<n>` or `— assignment`'
        )
        return None

    def standing(self, a: Record, sd: str, label: str) -> str | None:
        found = standing_decisions(self.home).get(sd)
        if found is None:
            self.r.errors.append(
                f"{label} cites {sd}, which is not in {self.home / 'standing_decisions.md'}"
            )
            return None
        gates = [g.strip().lower() for g in found.get("gates", "").split(",") if g.strip()]
        routes = [x.strip().lower() for x in found.get("routes", "").split(",") if x.strip()]
        words = _WORDS.search(found.get("words", ""))
        ok = True
        if a.value not in gates:
            self.r.errors.append(
                f"{sd} does not cover the {a.value} approval (gates: {', '.join(gates) or 'none'})"
            )
            ok = False
        if routes and self.route is not None and self.route.value not in routes:
            self.r.errors.append(f"{sd} covers routes {', '.join(routes)}, not {self.route.value}")
            ok = False
        if words is None or not words.group(1).strip():
            self.r.errors.append(f'{sd} records no user\'s words (`words: "…"`)')
            ok = False
        if (revisit := found.get("revisit")) and (when := _date(revisit)) and when < self.today:
            self.r.warnings.append(
                f"{sd}: its revisit date {revisit} has passed; ask the user whether it still holds"
            )
        if found.get("conditions"):
            self.r.warnings.append(
                f"{sd} holds only if: {found['conditions']}; say so in the report"
            )
        if not ok:
            return None
        return f'standing decision {sd}: "{words.group(1).strip()}"' if words else None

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

    def unresolved_stops(self) -> None:
        for stop in (entry for entry in self.worklog if entry.kind == "stop"):
            if not any(
                entry.kind == "stop resolved" and entry.value == str(stop.line)
                for entry in after(self.worklog, stop)
            ):
                self.r.errors.append(f"unresolved STOP at {stop.where()}: {stop.value}")

    def design(self) -> None:
        if self.route is None:
            return
        text = (
            (self.dir / "plan.md").read_text(encoding="utf-8", errors="replace")
            if (self.dir / "plan.md").is_file()
            else ""
        )
        if self.route.value == "hotfix":
            both = (text + "\n" + read(self.dir / "worklog.md")).lower()
            missing = [f for f in _HOTFIX_FIELDS if f.lower() not in both]
            if missing:
                self.r.errors.append(
                    "route hotfix: plan.md has no "
                    + " and no ".join(f"`{f} …`" for f in missing)
                    + " line (what is failing now; how to undo the fix)"
                )
            return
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
            revision = plan_revision(self.dir, self.route.value)
            if not revision or v.rest != revision:
                self.r.errors.append(f"design review needs a PASS for plan revision {revision}")
                return
            self.r.facts.append(f"design review: PASS ({v.where()})")
            return
        stops = [s for s in after(self.worklog, v) if s.kind == "stop"]
        if stops and self.r.step == "approval":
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

    def approved(self) -> None:
        if self.route is None:
            return
        want = {"quick": "mini-brief", "hotfix": "hotfix"}.get(self.route.value, "design")
        hits = [
            a for a in after(self.worklog, self.route) if a.kind == "approval" and a.value == want
        ]
        label = GATES[want]
        if hits:
            approval = hits[-1]
            if want != "hotfix":
                revision = plan_revision(self.dir, self.route.value)
                recorded = _VERDICT_REVISION.search(approval.rest)
                if not revision or not recorded or recorded[1] != revision:
                    self.r.errors.append(f"{label} approval needs plan revision {revision}")
                current = after(self.worklog, self.route)
                prior_gate = last(current, "censor") if want == "design" else None
                stop = last(current, "stop")
                if any(x is not None and x.line > approval.line for x in (prior_gate, stop)):
                    self.r.errors.append(
                        f"{label} approval must follow the latest design review or STOP"
                    )
            if who := self.authority(hits[-1]):
                self.r.facts.append(f"{label} approved by {who} ({hits[-1].where()})")
                self.approvals.append(f"{label}: {who} ({hits[-1].where()})")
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

    def verdicts(self, sub: Path, roles: tuple[str, ...], revision: str) -> None:
        recs = scan(sub / "subtask_worklog.md")
        reports = {"reviewer": "review_*.md", "censor": "censor_*.md", "tester": "testing_*.md"}
        for who in roles:
            v = last(recs, who)
            if v is None:
                self.r.errors.append(
                    f"{sub.name}: no `{who.capitalize()} verdict:` line in subtask_worklog.md"
                )
            elif v.value != "PASS":
                self.r.errors.append(
                    f"{sub.name}: the latest {who} verdict is {v.value} ({v.where()})"
                )
            elif not revision or v.rest != revision:
                self.r.errors.append(
                    f"{sub.name}: the {who} PASS ({v.where()}) needs a verdict for the"
                    " current change map revision"
                )
            else:
                self.r.facts.append(f"{sub.name}: {who} PASS ({v.where()})")
            pattern = reports[who]
            if not any(sub.glob(pattern)) and (who == "tester" or not any(self.dir.glob(pattern))):
                self.r.warnings.append(f"{sub.name}: no {pattern} report")

    def released(self) -> None:
        if self.route is None or self.route.value != "strict":
            return
        hits = [
            a
            for a in after(self.worklog, self.route)
            if a.kind == "approval" and a.value == "release"
        ]
        if hits:
            if who := self.authority(hits[-1]):
                self.r.facts.append(f"Release approved by {who} ({hits[-1].where()})")
                self.approvals.append(f"Release: {who} ({hits[-1].where()})")
        else:
            self.r.errors.append(
                "route strict: no `Release status: USER-APPROVED` record before the final report"
            )

    def defined(self) -> None:
        """The plan names its acceptance criteria with IDs and a check for each."""
        acs, dups = criteria(read(self.dir / "plan.md"))
        if not acs:
            self.r.errors.append(
                "plan.md names no acceptance criteria with IDs: lines"
                " `- AC1: <criterion> — check: <test, measurement or review>`"
            )
            return
        self.r.facts.append(f"acceptance criteria: {', '.join(acs)}")
        for key in dups:
            self.r.errors.append(f"plan.md defines {key} twice, differently")
        for key, text in acs.items():
            if "check:" not in text.lower():
                self.r.warnings.append(
                    f"{key} names no check (`— check: <test, measurement or review>`)"
                )

    def statuses(self) -> dict[str, Record]:
        """Latest status per criterion: subtasks in order, then the task worklog."""
        latest: dict[str, Record] = {}
        recs = [
            x
            for sub in subtask_dirs(self.dir)
            for x in scan(sub / "subtask_worklog.md", f"{sub.name}/subtask_worklog.md")
        ]
        for x in recs + self.worklog:
            if x.kind == "criterion":
                latest[x.value] = x
        return latest

    def judged(self) -> list[str]:
        """Every criterion has a status the final report can stand on."""
        acs, _ = criteria(read(self.dir / "plan.md"))
        if not acs:
            self.r.errors.append("plan.md names no acceptance criteria with IDs (AC1, AC2, …)")
            return []
        latest = self.statuses()
        strict = self.route is not None and self.route.value == "strict"
        lines: list[str] = []
        for key in acs:
            x = latest.get(key)
            if x is None:
                self.r.errors.append(
                    f"{key}: no status. The tester writes `Criterion {key}: passed — <evidence>`"
                    " to subtask_worklog.md; the taskmaster, for what review or inspection shows,"
                    " to worklog.md (failed, waiting or not applicable — <reason> likewise)"
                )
                continue
            lines.append(
                f"{key} {x.status}" + (f" — {x.rest}" if x.rest else "") + f" ({x.where()})"
            )
            if x.status == "failed":
                self.r.errors.append(f"{key} failed ({x.where()}): fix it, or the user waives it")
            elif x.status == "waiting":
                msg = f"{key} is waiting ({x.where()}): {x.rest or 'no reason given'}"
                if not x.rest:
                    self.r.errors.append(f"{key} is waiting without a reason ({x.where()})")
                elif strict:
                    self.r.errors.append(
                        msg + "; route strict needs evidence for every criterion before release"
                    )
                else:
                    self.r.warnings.append(msg + "; list it as open in the final report")
            elif x.status == "not applicable":
                if not x.rest:
                    self.r.errors.append(f"{key} is not applicable without a reason ({x.where()})")
                elif "waiv" in x.rest.lower() and not (
                    (w := _WAIVED.search(x.rest)) and w.group(1).strip()
                ):
                    self.r.errors.append(
                        f"{key}: a waiver needs the user's words ({x.where()}):"
                        ' `not applicable — waived by the user: "<words>"`'
                    )
            elif not x.rest:
                self.r.errors.append(f"{key} passed without evidence ({x.where()})")
        for key, x in latest.items():
            if key not in acs:
                self.r.warnings.append(
                    f"a status for {key}, which plan.md does not define ({x.where()})"
                )
        return lines

    def researched(self) -> list[str]:
        """Research route: each output states its result; the findings log has the task."""
        outs = research_outputs(self.dir)
        lines: list[str] = []
        if not outs:
            self.r.errors.append(
                "route research: no investigation.md or perf_analysis.md in the task folder"
            )
        for out in outs:
            rel = str(out.relative_to(self.dir))
            res = last(scan(out, rel), "result")
            if res is None:
                self.r.errors.append(
                    f"{rel} states no result: a line `Result: confirmed | refuted |"
                    " strong indication | inconclusive — <one line>`"
                )
            else:
                lines.append(f"{rel}: {res.value}" + (f" — {res.rest}" if res.rest else ""))
        return lines

    def logged(self) -> list[str]:
        """Match findings to the exact research output recorded under tasks/."""
        rows, problems = findings.load(self.home)
        self.r.warnings += [f"findings log: {p}" for p in problems]
        mine = findings.for_task(rows, self.dir.name)
        records = {row.record.strip("`").removeprefix("tasks/") for row in mine}
        for output in research_outputs(self.dir):
            record = output.relative_to(self.dir.parent).as_posix()
            if record not in records:
                self.r.errors.append(
                    f"no findings row for {record}: log this result with proj_add_finding"
                )
        return [f"{f.id}: {f.question} → {f.result} ({f.state})" for f in mine]

    def debts(self) -> list[str]:
        """Hotfix debt: open items with owner and date, and items done."""
        recs = [x for x in self.worklog if x.kind in ("debt", "debt done")]
        done = {x.value for x in recs if x.kind == "debt done"}
        lines: list[str] = []
        for x in recs:
            if x.kind == "debt done":
                lines.append(f"done: {x.rest} ({x.where()})")
                continue
            if x.value in done:
                continue
            lines.append(f"open: {x.rest} ({x.where()})")
            if "owner:" not in x.rest.lower() or not _BY.search(x.rest):
                self.r.errors.append(
                    f"debt without owner or date ({x.where()}):"
                    " `Debt: <item> — owner: <who>; by: <date or event>`"
                )
            elif (m := _BY.search(x.rest)) and (when := _date(m.group(1))) and when < self.today:
                self.r.warnings.append(f"debt overdue since {when}: {x.rest} ({x.where()})")
            else:
                self.r.warnings.append(f"debt open: {x.rest} ({x.where()})")
        if not recs:
            self.r.warnings.append(
                "route hotfix: no `Debt:` lines; the full tests and the failure review"
                " (`postmortem.md`) are usually owed"
            )
        if not (self.dir / "postmortem.md").is_file() and not any(
            "postmortem" in re.sub(r"[\s-]", "", x.value.lower()) for x in recs
        ):
            self.r.warnings.append("route hotfix: no postmortem.md and no debt line for it")
        return lines

    def task_scope(self) -> None:
        """Count each implementation subtask's current map once across the task."""
        if self.route is None or self.route.value not in RANK:
            return
        total = 0
        limits: set[int] = set()
        repos: set[str] = set()
        for sub in subtask_dirs(self.dir):
            path = sub / "change_map.md"
            if is_investigation(sub) or not path.is_file():
                continue
            text = read(path)
            size = re.search(
                r"^Quick route: (?:fits|exceeds) — (\d+) lines outside tests, limit (\d+)$",
                text,
                re.MULTILINE,
            )
            source = re.search(
                r"^Generated by proj_change_map on [^\n]+ from: (.+)$", text, re.MULTILINE
            )
            ranges = source[1].split() if source else []
            repos.update(r.split(":", 1)[0] for r in ranges if ":" in r)
            if self.route.value != "quick":
                continue
            if not size or not ranges or any(":" not in r for r in ranges):
                self.r.errors.append(
                    f"{sub.name}: regenerate change_map.md for the task quick budget"
                )
                continue
            total += int(size[1])
            limits.add(int(size[2]))
        if len(limits) > 1:
            self.r.errors.append("quick limits differ: refresh the task's change maps")
        if limits and total > min(limits):
            self.r.errors.append(f"task has {total} lines outside tests, quick limit {min(limits)}")
        if len(repos) > 1:
            if self.route.value == "quick":
                self.r.errors.append(
                    f"task crosses repositories ({', '.join(sorted(repos))}): "
                    "not on the quick route"
                )
            else:
                self.contract()

    def contract(self) -> None:
        body = section(read(self.dir / "architecture.md"), "contract between repositories") or []
        # The design template contains a multiline prompt in angle brackets.
        content = re.sub(r"<!--.*?-->|<[^>]*>", "", "\n".join(body), flags=re.DOTALL)
        if not any(
            line.strip() and not line.lstrip().startswith("#") for line in content.splitlines()
        ):
            message = "architecture.md needs a completed section `Contract between repositories`"
            if message not in self.r.errors:
                self.r.errors.append(message)

    def mapped(self, sub: Path) -> tuple[list[str], str]:
        """The subtask's change map against the route; the rules it touches."""
        if self.route is None:
            return [], ""
        cm = sub / "change_map.md"
        if not cm.is_file():
            self.r.errors.append(
                f"{sub.name}: no change_map.md — run proj_change_map("
                f'ranges=["<repo>:<base>..<head>"], task="{self.dir.name}",'
                f' subtask="{sub.name}") before the reviews'
            )
            return [], ""
        version = _REVISION.search(read(cm))
        if version is None:
            self.r.errors.append(
                f"{sub.name}: regenerate change_map.md with proj_change_map for its revision"
            )
        recs = scan(cm, f"{sub.name}/change_map.md")
        route = self.route.value
        floor = last(recs, "floor")
        if floor is not None and route in RANK and floor.value in RANK:
            if RANK[floor.value] > RANK[route]:
                self.r.errors.append(
                    f"the change map puts {sub.name} on floor {floor.value} ({floor.where()}),"
                    f" above route {route}: record `Route: {floor.value} — …` and continue there"
                )
        elif floor is not None and route == "hotfix" and floor.value != "none":
            self.r.warnings.append(
                f"the hotfix touches a {floor.value} path ({floor.where()}); the lasting fix,"
                f" if any, goes on route {floor.value}"
            )
        quick = last(recs, "quick")
        if route == "quick" and quick is not None and quick.value == "exceeds":
            self.r.errors.append(
                f"{sub.name} is too big for the quick route ({quick.rest}; {quick.where()}):"
                " record `Route: standard — …`"
            )
        crosses = last(recs, "crosses")
        if crosses is not None and crosses.value == "yes":
            if route == "quick":
                self.r.errors.append(
                    f"{sub.name} crosses repositories ({crosses.rest}): not on the quick route"
                )
            elif route in ("standard", "strict"):
                self.contract()
        touched = last(recs, "touched")
        ids = touched.value.split() if touched is not None else []
        self.r.facts.append(
            f"{sub.name}: change map — floor {floor.value if floor else '?'},"
            f" quick {quick.value if quick else '?'},"
            f" crosses repositories {crosses.value if crosses else '?'},"
            f" rules touched {', '.join(ids) or 'none'}"
        )
        return ids, version[1] if version else ""

    def ruled(self, ids: list[str]) -> list[str]:
        """Each touched rule has a status: kept with evidence, or changed in the user's words."""
        recs = [
            x
            for sub in subtask_dirs(self.dir)
            for x in scan(sub / "subtask_worklog.md", f"{sub.name}/subtask_worklog.md")
        ] + self.worklog
        latest = {x.value: x for x in recs if x.kind == "rule"}
        lines: list[str] = []
        for key in dict.fromkeys(ids):
            x = latest.get(key)
            if x is None:
                self.r.errors.append(
                    f"{key} is touched (change map) but has no status: `Rule {key}: kept —"
                    " <the check run and its result>` (tester, or taskmaster from the censor's"
                    " review)"
                )
                continue
            lines.append(
                f"{key} {x.status}" + (f" — {x.rest}" if x.rest else "") + f" ({x.where()})"
            )
            if x.status == "broken":
                self.r.errors.append(f"{key} is broken ({x.where()}): fix it before the report")
            elif x.status == "changed" and not (
                (w := _USER_ANY.search(x.rest)) and w.group(1).strip()
            ):
                self.r.errors.append(
                    f"{key} changed without the user's words ({x.where()}):"
                    ' `Rule INV-n: changed — user: "<words>"`, and invariants.md updated'
                )
            elif x.status == "kept" and not x.rest:
                self.r.errors.append(f"{key} kept without evidence ({x.where()})")
        return lines

    def provenance(self) -> str | None:
        """Work meant for upstream needs a Provenance section in plan.md."""
        plan = read(self.dir / "plan.md")
        m = _UPSTREAM.search(plan)
        if m is None:
            return None
        body = section(plan, "provenance")
        if body is None:
            self.r.errors.append(
                f"plan.md says `Upstream: {m.group(1).strip()}`, but has no section"
                " `## Provenance` (proj-workflow → references/provenance.md)"
            )
            return None
        labels = [label(t) for t in body]
        missing = [k for k in PROVENANCE if not any(re.search(rf"\b{k}\b", x) for x in labels)]
        if missing:
            self.r.errors.append(
                "the Provenance section of plan.md lacks: "
                + ", ".join(missing)
                + " (origin, license, AI involvement, the upstream's policy)"
            )
        return f"upstream {m.group(1).strip()}: plan.md, section Provenance"

    def ticket(self) -> str | None:
        """The ticket ``plan.md`` names, and a warning per stray Jira comment.

        The taskmaster comments at two points at most (``JIRA_POINTS``), on
        the plan's ticket. The check cannot see Jira: it reads the
        ``Jira comment:`` lines, so a post left unrecorded goes unseen.
        """
        m = _TICKET.search(read(self.dir / "plan.md"))
        key = m.group(1) if m else None
        posted = [x for x in self.worklog if x.kind == "jira" and x.status == "posted"]
        for x in posted:
            if key is None:
                self.r.warnings.append(
                    f"Jira comment on {x.rest}, but plan.md names no `Ticket:` ({x.where()})"
                )
            elif x.rest != key:
                self.r.warnings.append(
                    f"Jira comment on {x.rest}, not on the plan's ticket {key} ({x.where()})"
                )
        for point in JIRA_POINTS:
            same = [x for x in posted if x.value == point]
            if len(same) > 1:
                self.r.warnings.append(
                    f"{len(same)} Jira comments at {point} ("
                    + ", ".join(x.where() for x in same)
                    + "); one per point"
                )
        return key

    def stops(self) -> None:
        for s in (x for x in self.worklog if x.kind == "stop"):
            self.r.warnings.append(
                f"stop recorded: {s.value} ({s.where()}); report how it was decided"
            )


def date_of(text: str) -> date | None:
    """``YYYY-MM-DD`` at the start of ``text``, or None."""
    return _date(text)


def _date(text: str) -> date | None:
    try:
        return date.fromisoformat(text.strip()[:10])
    except ValueError:
        return None


def check(
    proj_home: Path,
    task: str,
    step: str = "status",
    subtask: str | None = None,
    today: date | None = None,
) -> Result:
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
    c = _Check(proj_home, task_dir, r, today or date.today())
    sub: Path | None = None
    if subtask is not None:
        sub = task_dir / subtask
        if not sub.is_dir():
            r.errors.append(f"no subtask folder {sub}")
            return r
    elif step in ("code", "review", "test", "done"):
        r.errors.append(f"step {step} is about one subtask: give its folder name")
        return r

    if c.route is not None and c.route.value in RANK:
        revision = plan_revision(task_dir, c.route.value)
        if revision:
            r.facts.append(f"Plan revision: {revision}")
    if step == "status":
        _status(c, task_dir)
        return r
    c.plan()
    if c.route is not None and c.route.value == "research":
        if step in CODE_STEPS:
            r.errors.append(
                f"route research changes no product code ({c.route.where()}): record the"
                " code route first (`Route: quick|standard|strict|hotfix — …`), then this step"
            )
            return r
        results = c.researched()
        logged = c.logged()
        ticket = c.ticket()
        c.stops()
        if r.ok:
            _receipt(c, [], results=results, logged=logged, ticket=ticket)
        return r
    c.design()
    if step == "approval":
        if c.route is not None:
            c.defined()
        return r
    if step != "code":
        c.task_scope()
    c.unresolved_stops()
    c.approved()
    if step in ("code", "review", "test", "done") and sub is not None:
        c.scaffold(sub)
        if step != "code":
            _, revision = c.mapped(sub)
            if step in ("test", "done"):
                roles = (
                    ("reviewer", "censor", "tester") if step == "done" else ("reviewer", "censor")
                )
                c.verdicts(sub, roles, revision)
        return r
    impl = [s for s in subtask_dirs(task_dir) if not is_investigation(s)]
    if not impl:
        r.errors.append("no implementation subtask folder (NNN_Name/ with subtask.md)")
    touched: list[str] = []
    for s in impl:
        c.scaffold(s)
        ids, revision = c.mapped(s)
        touched.extend(ids)
        c.verdicts(s, ("reviewer", "censor", "tester"), revision)
    judged = c.judged()
    kept = c.ruled(touched)
    upstream = c.provenance()
    c.released()
    debts = c.debts() if c.route is not None and c.route.value == "hotfix" else None
    logged = c.logged()
    ticket = c.ticket()
    c.stops()
    if r.ok:
        _receipt(c, judged, debts=debts, logged=logged, kept=kept, upstream=upstream, ticket=ticket)
    return r


def _receipt(
    c: _Check,
    judged: list[str],
    results: list[str] | None = None,
    logged: list[str] | None = None,
    debts: list[str] | None = None,
    kept: list[str] | None = None,
    upstream: str | None = None,
    ticket: str | None = None,
) -> None:
    r = c.r
    if c.route is not None:
        r.receipt.append(f"Route: {c.route.value} ({c.route.where()})")
    if results is not None:
        r.receipt.append("Results:")
        r.receipt += [f"  - {x}" for x in results]
    else:
        r.receipt.append("Approved:")
        r.receipt += [f"  - {a}" for a in c.approvals] or ["  - none recorded"]
        r.receipt.append("Acceptance criteria:")
        r.receipt += [f"  - {j}" for j in judged]
    if kept:
        r.receipt.append("Rules touched (invariants.md):")
        r.receipt += [f"  - {x}" for x in kept]
    if upstream:
        r.receipt.append(f"Provenance: {upstream}")
    if ticket:
        r.receipt.append(f"Ticket: {ticket} (plan.md)")
    if logged:
        r.receipt.append("Findings log:")
        r.receipt += [f"  - {x}" for x in logged]
    if debts is not None:
        r.receipt.append("Hotfix debt (the task closes when none is open):")
        r.receipt += [f"  - {x}" for x in debts] or ["  - none recorded"]
    found = follow_ups(read(c.dir / "plan.md"))
    r.receipt.append("Follow-ups (the user decides):")
    r.receipt += [f"  - {f}" for f in found] or ["  - none"]
    r.receipt.append("Gaps and open items:")
    r.receipt += [f"  - {w}" for w in r.warnings] or ["  - none"]


def _status(c: _Check, task_dir: Path) -> None:
    r = c.r
    r.facts.append(
        f"route: {c.route.value} ({c.route.where()})" if c.route else "route: not recorded yet"
    )
    for a in (x for x in c.worklog if x.kind == "approval"):
        r.facts.append(f"{a.value} approved {a.rest or '(no authority recorded)'} ({a.where()})")
    for v in (x for x in c.worklog if x.kind == "censor"):
        r.facts.append(f"design review {v.value} ({v.where()})")
    for s in (x for x in c.worklog if x.kind == "stop"):
        r.facts.append(f"STOP: {s.value} ({s.where()})")
    if key := c.ticket():
        r.facts.append(f"ticket: {key} (plan.md)")
    for j in (x for x in c.worklog if x.kind == "jira"):
        r.facts.append(f"Jira comment on {j.rest} at {j.value}: {j.status or '?'} ({j.where()})")
    for d in (x for x in c.worklog if x.kind in ("debt", "debt done")):
        r.facts.append(f"{d.kind}: {d.rest} ({d.where()})")
    for out in research_outputs(task_dir):
        rel = str(out.relative_to(task_dir))
        res = last(scan(out, rel), "result")
        r.facts.append(f"{rel}: " + (f"Result: {res.value}" if res else "no Result line yet"))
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
    for key, x in c.statuses().items():
        r.facts.append(f"{key} {x.status} ({x.where()})")
