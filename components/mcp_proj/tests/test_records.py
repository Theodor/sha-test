# pyright: basic
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from projtools import records

DATA = Path(__file__).parent / "data"
HEADER = "# T — Task Worklog\n\n"
BRIEF = (
    "## Route\n"
    "\n"
    "Route: quick — one line\n"
    "\n"
    "- Exact change: x\n"
    "- Acceptance: y\n"
    "- Tests: z\n"
    "- Follow-ups: none\n"
)


def task(home: Path, name: str = "T", worklog: str = "", plan: str = BRIEF) -> Path:
    d = home / "tasks" / name
    d.mkdir(parents=True)
    (d / "plan.md").write_text(plan)
    (d / "worklog.md").write_text(HEADER + worklog)
    return d


def subtask(d: Path, name: str = "002_Fix", log: str = "", files: tuple[str, ...] = ()) -> Path:
    s = d / name
    s.mkdir()
    (s / "subtask.md").write_text("# fix\n")
    (s / "subtask_worklog.md").write_text("# log\n\n" + log)
    for f in files:
        (s / f).write_text("x\n")
    return s


def run(
    home: Path, step: str = "status", sub: str | None = None, name: str = "T"
) -> records.Result:
    return records.check(home, name, step, sub)


def test_fold1_records_stop_at_the_approval_gate(tmp_path: Path) -> None:
    d = tmp_path / "tasks" / "FOLD-1"
    d.mkdir(parents=True)
    (d / "worklog.md").write_text((DATA / "fold1-worklog.md").read_text())
    (d / "plan.md").write_text((DATA / "fold1-plan.md").read_text())
    subtask(d, "002_Fix_Shift_Mask")
    assert run(tmp_path, "approval", name="FOLD-1").ok
    r = run(tmp_path, "code", "002_Fix_Shift_Mask", name="FOLD-1")
    assert not r.ok
    assert any("Mini-brief status: USER-APPROVED" in e for e in r.errors)


def test_quick_route_with_approval_may_code(tmp_path: Path) -> None:
    d = task(
        tmp_path,
        worklog=(
            "- 08:30 — Route: quick — one line (floor: none)\n"
            '- Mini-brief status: USER-APPROVED — user: "go"\n'
        ),
    )
    subtask(d)
    r = run(tmp_path, "code", "002_Fix")
    assert r.ok, r.render()


def test_a_quoted_approval_is_not_a_record(tmp_path: Path) -> None:
    d = task(
        tmp_path,
        worklog=(
            "Route: quick — x\n"
            "Next: record `Mini-brief status: USER-APPROVED` and dispatch\n"
            "  `Mini-brief status: USER-APPROVED` (or switch route)\n"
        ),
    )
    subtask(d)
    assert not run(tmp_path, "code", "002_Fix").ok


def test_missing_mini_brief_fields_block_approval(tmp_path: Path) -> None:
    task(tmp_path, worklog="Route: quick — x\n", plan="Route: quick — x\n- Exact change: x\n")
    r = run(tmp_path, "approval")
    assert any("Acceptance, Tests" in e for e in r.errors)


def test_no_route_blocks(tmp_path: Path) -> None:
    task(tmp_path)
    assert any("no route record" in e for e in run(tmp_path, "approval").errors)


def test_standard_route_needs_design_and_passed_review(tmp_path: Path) -> None:
    d = task(tmp_path, worklog="Route: standard — x\n", plan="Route: standard — x\n")
    assert any("architecture.md" in e for e in run(tmp_path, "approval").errors)
    (d / "architecture.md").write_text("# design\n")
    assert any("no design review" in e for e in run(tmp_path, "approval").errors)
    (d / "worklog.md").write_text(HEADER + "Route: standard — x\nCensor verdict: FAIL (1 MEDIUM)\n")
    assert any("failed" in e for e in run(tmp_path, "approval").errors)
    (d / "worklog.md").write_text(
        HEADER + "Route: standard — x\nCensor verdict: FAIL\nCensor verdict: PASS\n"
    )
    assert run(tmp_path, "approval").ok


def test_failed_design_review_with_a_stop_may_go_to_the_user(tmp_path: Path) -> None:
    d = task(
        tmp_path,
        worklog=(
            "Route: standard — x\n"
            "Censor verdict: FAIL\n"
            "Censor verdict: FAIL\n"
            "STOP: design review — 2 FAILs, C2 disputed\n"
        ),
        plan="Route: standard — x\n",
    )
    (d / "architecture.md").write_text("# design\n")
    r = run(tmp_path, "approval")
    assert r.ok and r.warnings


def test_strict_needs_worst_case_and_release_go(tmp_path: Path) -> None:
    d = task(
        tmp_path,
        worklog=(
            "Route: strict — format change\nCensor verdict: PASS\nDesign status: USER-APPROVED\n"
        ),
        plan="Route: strict — x\n",
    )
    (d / "architecture.md").write_text("# design\n")
    assert any("worst case" in e for e in run(tmp_path, "approval").errors)
    (d / "architecture.md").write_text("## Worst case and way back\nrevert the two commits\n")
    assert run(tmp_path, "approval").ok
    subtask(
        d,
        log="Reviewer verdict: PASS\nCensor verdict: PASS\nTester verdict: PASS\n",
        files=("review_001.md", "censor_001.md", "testing_001.md"),
    )
    assert any("Release status" in e for e in run(tmp_path, "report").errors)
    with (d / "worklog.md").open("a") as f:
        f.write('Release status: USER-APPROVED — user: "ship it"\n')
    assert run(tmp_path, "report").ok


def test_raising_the_route_needs_a_new_approval(tmp_path: Path) -> None:
    d = task(
        tmp_path,
        worklog=(
            "Route: quick — x\n"
            "Mini-brief status: USER-APPROVED\n"
            "Route: standard — diff grew past 40 lines\n"
            "Censor verdict: PASS\n"
        ),
        plan=BRIEF,
    )
    (d / "architecture.md").write_text("# design\n")
    subtask(d)
    r = run(tmp_path, "code", "002_Fix")
    assert any("Design status: USER-APPROVED" in e for e in r.errors)


def test_test_step_needs_both_reviews_passed(tmp_path: Path) -> None:
    d = task(tmp_path, worklog="Route: quick — x\nMini-brief status: USER-APPROVED\n")
    subtask(d, log="Reviewer verdict: FAIL\nReviewer verdict: PASS\n", files=("review_001.md",))
    r = run(tmp_path, "test", "002_Fix")
    assert any("Censor verdict" in e for e in r.errors)
    with (d / "002_Fix" / "subtask_worklog.md").open("a") as f:
        f.write("Censor verdict: FAIL — 1 MEDIUM\n")
    assert any("censor verdict is FAIL" in e for e in run(tmp_path, "test", "002_Fix").errors)


def test_report_needs_every_implementation_subtask_done(tmp_path: Path) -> None:
    d = task(tmp_path, worklog="Route: quick — x\nMini-brief status: USER-APPROVED\n")
    inv = subtask(d, "001_Investigate")
    (inv / "investigation.md").write_text("# done\n")
    subtask(
        d,
        "002_Fix",
        log="Reviewer verdict: PASS\nCensor verdict: PASS\n",
        files=("review_001.md", "censor_001.md"),
    )
    r = run(tmp_path, "report")
    assert [e for e in r.errors if "Tester verdict" in e] and not [
        e for e in r.errors if "001_" in e
    ]
    with (d / "002_Fix" / "subtask_worklog.md").open("a") as f:
        f.write("Tester verdict: PASS\n")
    (d / "002_Fix" / "testing_001.md").write_text("ok\n")
    assert run(tmp_path, "report").ok


def test_architect_planned_subtask_needs_its_design(tmp_path: Path) -> None:
    d = task(tmp_path, worklog="Route: quick — x\nMini-brief status: USER-APPROVED\n")
    s = subtask(d)
    (s / "subtask.md").write_text("# fix\n\n> **architect-planned**: new algorithm\n")
    assert any("architect-planned" in e for e in run(tmp_path, "code", "002_Fix").errors)


def test_status_never_blocks_and_lists_the_state(tmp_path: Path) -> None:
    d = task(
        tmp_path,
        worklog=(
            "Route: quick — x\n"
            "Mini-brief status: USER-APPROVED\n"
            "STOP: same failure twice — flaky test\n"
        ),
    )
    subtask(d, log="Reviewer verdict: PASS\n")
    out = run(tmp_path).render()
    assert (
        ": OK" in out
        and "route: quick" in out
        and "002_Fix: reviewer PASS" in out
        and "STOP:" in out
    )


def test_bad_inputs(tmp_path: Path) -> None:
    task(tmp_path)
    assert any("unknown step" in e for e in run(tmp_path, "merge").errors)
    assert any("bad task name" in e for e in records.check(tmp_path, "../x", "status").errors)
    assert any("tasks: T" in e for e in records.check(tmp_path, "U", "status").errors)
    assert any("about one subtask" in e for e in run(tmp_path, "code").errors)
    assert any("no subtask folder" in e for e in run(tmp_path, "code", "009_X").errors)
