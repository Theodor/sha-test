# pyright: basic
import os
import sys
import time
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from projtools import process

TODAY = date(2026, 12, 6)


def task(home: Path, name: str, worklog: str = "", closed: bool = False, sub: str = "") -> Path:
    d = home / "tasks" / name
    d.mkdir(parents=True)
    (d / "plan.md").write_text("# plan\n")
    (d / "worklog.md").write_text("# log\n\n" + worklog)
    if closed:
        with (d / "worklog.md").open("a") as f:
            f.write('\nReceipt: 2026-12-01 \u2014 proj_check_task(step="report")\n> Route: quick\n')
    if sub:
        s = d / "002_Fix"
        s.mkdir()
        (s / "subtask.md").write_text("x\n")
        (s / "subtask_worklog.md").write_text(sub)
    return d


NOTE = (
    "- 10:02 — [FRICTION-NOTE] dispatched the tester before the censor verdict\n"
    "cause: @taskmaster card, Quality gates, item 4\n"
    "want: say the two verdicts are both required\n"
)


def run(home: Path, **kw) -> process.Review:
    return process.review(home, TODAY, **kw)


def test_no_tasks_is_not_due(tmp_path: Path) -> None:
    r = run(tmp_path)
    assert not r.due and "no review yet" in r.render(brief=True)


def test_first_closed_task_makes_the_first_review_due(tmp_path: Path) -> None:
    task(tmp_path, "A", "Route: quick — x\n", closed=True)
    r = run(tmp_path)
    assert r.due and "no review recorded yet; 1 closed" in r.render(brief=True)


def test_counts_routes_authority_criteria_fails_and_stops(tmp_path: Path) -> None:
    task(
        tmp_path,
        "A",
        "Route: quick — x\nRoute: standard — grew\nCensor verdict: FAIL\nCensor verdict: PASS\n"
        'Design status: USER-APPROVED — user: "go"\n'
        'Criterion AC2: not applicable — waived by the user: "old test covers it"\n'
        "STOP: same failure twice — flaky\n",
        closed=True,
        sub="Reviewer verdict: FAIL\nReviewer verdict: PASS\nCriterion AC1: passed — ok\n",
    )
    task(
        tmp_path,
        "B",
        "Route: quick — x\nMini-brief status: USER-APPROVED — standing decision SD-1\n",
    )
    out = run(tmp_path).render()
    assert "tasks: 2 (closed 1, open 1)" in out
    assert "Routes: quick 1, standard 1 · raised mid-task: A" in out
    assert "Approvals by: SD-1 1, your words 1" in out
    assert "Criteria: not applicable 1, passed 1" in out
    assert "Waived by you: A: AC2 (worklog.md:" in out
    assert "FAIL verdicts: design review 1, reviewer 1" in out
    assert "A: same failure twice — flaky (worklog.md:" in out


def test_friction_notes_grouped_by_place_and_repeated(tmp_path: Path) -> None:
    task(tmp_path, "A", NOTE)
    task(tmp_path, "B", sub="[FRICTION-NOTE] waited for the censor\ncause: taskmaster dispatch\n")
    task(tmp_path, "C", "[FRICTION-NOTE] build dir unclear\ncause: proj-build skill\nwant: x\n")
    r = run(tmp_path)
    out = r.render()
    assert r.due and "same place in 2+ tasks: taskmaster" in out
    assert "taskmaster: 2 note(s) in A, B  ← repeated" in out
    assert "proj-build: 1 note(s) in C" in out
    assert "cause: @taskmaster card, Quality gates, item 4" in out
    assert "B/002_Fix/subtask_worklog.md:1: waited for the censor" in out


def test_a_quoted_tag_is_not_a_note(tmp_path: Path) -> None:
    task(tmp_path, "A", "remember to append a `[FRICTION-NOTE]` when stuck\n")
    assert "Friction notes: 0" in run(tmp_path).render()


def test_the_same_stop_in_two_tasks_is_a_signal(tmp_path: Path) -> None:
    task(tmp_path, "A", "STOP: design review — 2 FAILs\n")
    task(tmp_path, "B", "STOP: design review — C2 disputed\n")
    assert "the same stop in 2+ tasks: design review" in run(tmp_path).render(brief=True)


def test_change_log_sets_the_period_and_effect_checks(tmp_path: Path) -> None:
    old = task(tmp_path, "OLD", "Route: quick — x\n", closed=True)
    (tmp_path / "lessons_learned.md").write_text(
        "# Process change log\n\n## Process reviews\n\n"
        "| When | Tasks closed | Friction notes | Proposals | Decided |\n|---|---|---|---|---|\n"
        '| 2026-12-01 | 1 | 0 | 1 | you: "yes" |\n\n## Changes\n\n'
        "| When | What changed | Kind | Signal | Expected effect | Check by | Result |\n"
        "|---|---|---|---|---|---|---|\n"
        "| 2026-12-01 | quick_max_lines 40 → 60 | rule | A, B | fewer raises | 2026-12-05 | |\n"
        "| 2026-12-01 | tester wording | wording | C | — | 2027-01-01 | |\n"
    )
    stamp = time.mktime(date(2026, 11, 20).timetuple())
    for p in [old, *old.rglob("*")]:
        os.utime(p, (stamp, stamp))
    r = run(tmp_path)
    out = r.render()
    assert "since 2026-12-01 · tasks: 0" in out
    assert "1 earlier change(s) due" in out and "quick_max_lines 40 → 60" in out
    assert "tester wording" not in out
    assert run(tmp_path, since=date(2026, 11, 1)).render().count("tasks: 1") == 1


def test_days_since_last_review_with_activity(tmp_path: Path) -> None:
    (tmp_path / "lessons_learned.md").write_text(
        "## Process reviews\n\n| When | a | b | c | d |\n|---|---|---|---|---|\n"
        "| 2026-11-01 | 0 | 0 | 0 | none |\n"
    )
    task(tmp_path, "A", "Route: quick — x\n")
    assert "35 days since the last review" in run(tmp_path).render(brief=True)


def test_ten_closed_tasks(tmp_path: Path) -> None:
    (tmp_path / "lessons_learned.md").write_text(
        "## Process reviews\n\n| When | a | b | c | d |\n|---|---|---|---|---|\n"
        "| 2026-12-06 | 0 | 0 | 0 | none |\n"
    )
    for i in range(3):
        task(tmp_path, f"T{i}", "Route: quick — x\n", closed=True)
    assert not run(tmp_path).due
    assert "3 tasks closed" in run(tmp_path, every_tasks=3).render(brief=True)


def test_wrapped_notes_and_one_listing_per_note(tmp_path: Path) -> None:
    task(
        tmp_path,
        "A",
        "[FRICTION-NOTE] deliverables list only the log and\n"
        "`investigation.md`, not the worklog.\n"
        "cause: `subtask.md` Deliverables omits the\n"
        "skill-mandated file; see proj-bug-investigation.\n"
        "want: say whether it is\n"
        "required.\n"
        "Censor verdict: PASS\n",
    )
    task(tmp_path, "B", "[FRICTION-NOTE] x\ncause: proj-workflow and @tester disagree\n")
    out = run(tmp_path).render()
    assert "A/worklog.md:3: deliverables list only the log and `investigation.md`, not the" in out
    assert "cause: `subtask.md` Deliverables omits the skill-mandated file; see" in out
    assert "want: say whether it is required." in out and "Censor verdict" not in out
    assert "B/worklog.md:3: listed under proj-workflow" in out


def test_overdue_hotfix_debt_makes_a_review_due(tmp_path: Path) -> None:
    task(
        tmp_path,
        "HF",
        "Route: hotfix — CI red\nDebt: full tests — owner: tester; by: 2026-12-01\n"
        "Debt: review — owner: censor; by: 2026-12-31\nDebt done: review — ok\n",
    )
    task(tmp_path, "R", "Route: research — why\nRoute: quick — fix\n")
    r = run(tmp_path)
    out = r.render()
    assert r.due and "1 hotfix debt item(s) overdue" in out
    assert "HF: full tests — owner: tester; by: 2026-12-01 (worklog.md:4)  ← overdue" in out
    assert "review — owner: censor" not in out
    assert "raised mid-task" not in out
