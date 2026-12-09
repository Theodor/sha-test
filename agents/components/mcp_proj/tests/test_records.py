# pyright: basic
import sys
from datetime import date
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
    "- Acceptance:\n"
    "  - AC1: no UBSan error — check: make test\n"
    "- Tests: z\n"
    "- Follow-ups: none\n"
)
PLAN = "Route: standard — x\n\n## Acceptance Criteria\n\n- AC1: works — check: make test\n"
REVISION = "a" * 64
DONE = "".join(
    f"{who} verdict: PASS — revision {REVISION}\n" for who in ("Reviewer", "Censor", "Tester")
)
DONE += "Criterion AC1: passed — make test, 0 UBSan lines\n"
REVIEWED = ("review_001.md", "censor_001.md", "testing_001.md", "change_map.md")


def task(home: Path, name: str = "T", worklog: str = "", plan: str = BRIEF) -> Path:
    d = home / "tasks" / name
    d.mkdir(parents=True)
    (d / "plan.md").write_text(plan)
    (d / "worklog.md").write_text(HEADER + worklog)
    if plan.startswith("## Route") or "Route: quick" in worklog:
        bind_plan(d, "quick")
    return d


def bind_plan(d: Path, route: str) -> None:
    log = d / "worklog.md"
    revision = records.plan_revision(d, route)
    lines = log.read_text().splitlines()
    for i, line in enumerate(lines):
        if line.startswith("Censor verdict: PASS") or (
            "USER-APPROVED" in line and ("Mini-brief status" in line or "Design status" in line)
        ):
            lines[i] = line.split(" — revision ")[0] + f" — revision {revision}"
    log.write_text("\n".join(lines) + "\n")


def subtask(d: Path, name: str = "002_Fix", log: str = "", files: tuple[str, ...] = ()) -> Path:
    s = d / name
    s.mkdir()
    (s / "subtask.md").write_text("# fix\n")
    (s / "subtask_worklog.md").write_text("# log\n\n" + log)
    for f in files:
        (s / f).write_text(MAP.format(cross="no", rules="none") if f == "change_map.md" else "x\n")
    return s


def run(
    home: Path, step: str = "status", sub: str | None = None, name: str = "T"
) -> records.Result:
    return records.check(home, name, step, sub, today=date(2026, 12, 6))


def errors(home: Path, step: str = "status", sub: str | None = None) -> str:
    return "\n".join(run(home, step, sub).errors)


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
    d = task(tmp_path, worklog="Route: standard — x\n", plan=PLAN)
    assert any("architecture.md" in e for e in run(tmp_path, "approval").errors)
    (d / "architecture.md").write_text("# design\n")
    assert any("no design review" in e for e in run(tmp_path, "approval").errors)
    (d / "worklog.md").write_text(HEADER + "Route: standard — x\nCensor verdict: FAIL (1 MEDIUM)\n")
    assert any("failed" in e for e in run(tmp_path, "approval").errors)
    (d / "worklog.md").write_text(
        HEADER + "Route: standard — x\nCensor verdict: FAIL\nCensor verdict: PASS\n"
    )
    bind_plan(d, "standard")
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
        plan=PLAN,
    )
    (d / "architecture.md").write_text("# design\n")
    r = run(tmp_path, "approval")
    assert r.ok and r.warnings


def test_strict_needs_worst_case_and_a_release_candidate(tmp_path: Path) -> None:
    d = task(
        tmp_path,
        worklog=(
            "Route: strict — format change\nCensor verdict: PASS\n"
            'Design status: USER-APPROVED — user: "yes"\n'
        ),
        plan=PLAN.replace("standard", "strict"),
    )
    (d / "architecture.md").write_text("# design\n")
    assert any("worst case" in e for e in run(tmp_path, "approval").errors)
    (d / "architecture.md").write_text("## Worst case and way back\nrevert the two commits\n")
    bind_plan(d, "strict")
    assert run(tmp_path, "approval").ok
    subtask(d, log=DONE, files=REVIEWED)
    assert "cannot identify strict release candidate" in errors(tmp_path, "report")
    with (d / "worklog.md").open("a") as f:
        f.write('Release status: USER-APPROVED — user: "ship it"\n')
    assert not run(tmp_path, "report").ok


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
    d = task(tmp_path, worklog='Route: quick — x\nMini-brief status: USER-APPROVED — user: "go"\n')
    inv = subtask(d, "001_Investigate")
    (inv / "investigation.md").write_text("Result: confirmed — reproduced\n")
    (tmp_path / "findings.md").write_text(
        LOG + "| F-0001 | today | fold | q | confirmed | trace | test | in force |"
        " T/001_Investigate/investigation.md |\n"
    )
    subtask(
        d,
        "002_Fix",
        log=(
            f"Reviewer verdict: PASS — revision {REVISION}\n"
            f"Censor verdict: PASS — revision {REVISION}\n"
        ),
        files=("review_001.md", "censor_001.md", "change_map.md"),
    )
    r = run(tmp_path, "report")
    assert [e for e in r.errors if "Tester verdict" in e] and not [
        e for e in r.errors if "001_" in e
    ]
    with (d / "002_Fix" / "subtask_worklog.md").open("a") as f:
        f.write(
            f"Tester verdict: PASS — revision {REVISION}\nCriterion AC1: passed — make test clean\n"
        )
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


def test_an_approval_names_its_authority(tmp_path: Path) -> None:
    d = task(tmp_path, worklog="Route: quick — x\nMini-brief status: USER-APPROVED\n")
    subtask(d)
    assert "says nothing of who approved" in errors(tmp_path, "code", "002_Fix")
    (d / "worklog.md").write_text(
        HEADER + 'Route: quick — x\nMini-brief status: USER-APPROVED — user: ""\n'
    )
    assert "words are empty" in errors(tmp_path, "code", "002_Fix")
    (d / "worklog.md").write_text(
        HEADER + "Route: quick — x\n**Mini-brief status: USER-APPROVED** — user: “ok, go”\n"
    )
    bind_plan(d, "quick")
    r = run(tmp_path, "code", "002_Fix")
    assert r.ok and any('user: "ok, go"' in f for f in r.facts), r.render()


def test_standing_decision_must_cover_the_gate_and_route(tmp_path: Path) -> None:
    d = task(
        tmp_path,
        worklog="Route: quick — x\nMini-brief status: USER-APPROVED — standing decision SD-1\n",
    )
    subtask(d)
    assert "not in" in errors(tmp_path, "code", "002_Fix")
    sd = tmp_path / "standing_decisions.md"
    sd.write_text(
        '- SD-1 — gates: design; routes: quick; words: "small fixes: go"; since: 2026-12-01\n'
    )
    assert "does not cover the mini-brief" in errors(tmp_path, "code", "002_Fix")
    sd.write_text('SD-1 — gates: mini-brief; routes: standard; words: "go"; since: 2026-12-01\n')
    assert "not quick" in errors(tmp_path, "code", "002_Fix")
    sd.write_text("SD-1 — gates: mini-brief; routes: quick; since: 2026-12-01\n")
    assert "no user's words" in errors(tmp_path, "code", "002_Fix")
    sd.write_text(
        'SD-1 — gates: mini-brief; routes: quick; words: "quick fixes need no word from me";'
        " since: 2026-09-01; revisit: 2026-12-01\n"
    )
    r = run(tmp_path, "code", "002_Fix")
    assert r.ok, r.render()
    assert any("standing decision SD-1" in f for f in r.facts)
    assert any("revisit date 2026-12-01 has passed" in w for w in r.warnings)


def test_an_assignment_needs_its_record_with_the_users_words(tmp_path: Path) -> None:
    d = task(tmp_path, worklog="Route: quick — x\nMini-brief status: USER-APPROVED — assignment\n")
    subtask(d)
    assert "no earlier" in errors(tmp_path, "code", "002_Fix")
    (d / "worklog.md").write_text(
        HEADER + "Route: quick — x\nAssignment: Anna approves the mini-brief\n"
        "Mini-brief status: USER-APPROVED — assignment\n"
    )
    assert "no user's words" in errors(tmp_path, "code", "002_Fix")
    (d / "worklog.md").write_text(
        HEADER
        + 'Route: quick — x\nAssignment: Anna approves the mini-brief — user: "Anna decides"\n'
        "Mini-brief status: USER-APPROVED — assignment\n"
    )
    bind_plan(d, "quick")
    assert run(tmp_path, "code", "002_Fix").ok


def test_the_plan_names_criteria_with_ids_and_checks(tmp_path: Path) -> None:
    d = task(
        tmp_path,
        worklog="Route: quick — x\n",
        plan=BRIEF.replace(
            "  - AC1: no UBSan error — check: make test\n", "  - make test is clean\n"
        ),
    )
    assert "no acceptance criteria" in errors(tmp_path, "approval")
    (d / "plan.md").write_text(BRIEF + "- AC2: faster\n- AC2: slower\n")
    r = run(tmp_path, "approval")
    assert "AC2 twice" in "\n".join(r.errors)
    assert any("AC2 names no check" in w for w in r.warnings)


def test_every_criterion_needs_a_status_before_the_report(tmp_path: Path) -> None:
    d = task(
        tmp_path,
        worklog='Route: quick — x\nMini-brief status: USER-APPROVED — user: "go"\n',
        plan=BRIEF.replace("- Tests:", "  - AC2: test added — check: review\n- Tests:"),
    )
    s = subtask(
        d,
        log=DONE.replace("Criterion AC1: passed — make test, 0 UBSan lines\n", ""),
        files=REVIEWED,
    )
    out = errors(tmp_path, "report")
    assert "AC1: no status" in out and "AC2: no status" in out
    log = s / "subtask_worklog.md"
    log.write_text(DONE + "Criterion AC2: failed — no test\n")
    assert "AC2 failed" in errors(tmp_path, "report")
    with (d / "worklog.md").open("a") as f:
        f.write("Criterion AC2: not applicable — waived\n")
    assert "needs the user's words" in errors(tmp_path, "report")
    with (d / "worklog.md").open("a") as f:
        f.write('Criterion AC2: not applicable — waived by the user: "the old test covers it"\n')
    assert run(tmp_path, "report").ok
    with (d / "worklog.md").open("a") as f:
        f.write("Criterion AC2: waiting — after the nightly run\n")
    r = run(tmp_path, "report")
    assert r.ok and any("AC2 is waiting" in w for w in r.warnings)


def test_strict_route_does_not_release_with_a_waiting_criterion(tmp_path: Path) -> None:
    d = task(
        tmp_path,
        worklog="Route: strict — x\nCensor verdict: PASS\n"
        'Design status: USER-APPROVED — user: "y"\n'
        'Release status: USER-APPROVED — user: "ship"\n',
        plan=PLAN.replace("standard", "strict"),
    )
    (d / "architecture.md").write_text("## Worst case and way back\nrevert\n")
    bind_plan(d, "strict")
    subtask(
        d,
        log=DONE.replace("passed — make test, 0 UBSan lines", "waiting — customer run"),
        files=REVIEWED,
    )
    assert "route strict needs evidence" in errors(tmp_path, "report")


def test_the_report_step_renders_the_receipt(tmp_path: Path) -> None:
    d = task(
        tmp_path,
        worklog="Route: quick — one line (floor: none)\n"
        'Mini-brief status: USER-APPROVED — user: "go"\n',
        plan=BRIEF.replace(
            "- Follow-ups: none\n",
            "- Follow-ups (not in this change; the user decides):\n"
            "  - int shifts have the same bug\n  - fold.c has no tests for `>>>`\n",
        ),
    )
    subtask(d, log=DONE, files=REVIEWED)
    out = run(tmp_path, "report").render()
    assert ": OK" in out and "Receipt" in out, out
    assert 'Mini-brief: user: "go"' in out
    assert "AC1 passed — make test, 0 UBSan lines (002_Fix/subtask_worklog.md:" in out
    assert "  - int shifts have the same bug" in out and "`>>>`" in out
    assert "Gaps and open items:\n      - none" in out


def test_status_lists_criteria_and_authority(tmp_path: Path) -> None:
    d = task(tmp_path, worklog='Route: quick — x\nMini-brief status: USER-APPROVED — user: "go"\n')
    subtask(d, log="Criterion AC1: passed — ok\n")
    out = run(tmp_path).render()
    assert (
        'mini-brief approved — user: "go"' in out
        and "AC1 passed (002_Fix/subtask_worklog.md:3)" in out
    )


def test_follow_ups_under_a_heading() -> None:
    text = "## Follow-ups\n\n- one\n- two\n\n## Next\n- not this\n"
    assert records.follow_ups(text) == ["one", "two"]
    assert records.follow_ups("- Follow-ups: none\n") == []
    assert records.follow_ups("- Follow-ups: a, b\n- Tests: x\n") == ["a, b"]


def test_follow_ups_of_the_fold1_plan() -> None:
    found = records.follow_ups((DATA / "fold1-plan.md").read_text())
    assert len(found) >= 2 and found[0].startswith("Signed-left-shift overflow UB")
    assert "unsigned arithmetic + cast back." in found[0]


LOG = (
    "# Findings log\n\n| No. | Date | Area | Question | Result | Key | Setup | State | Record |\n"
    "|---|---|---|---|---|---|---|---|---|\n"
)


def test_research_route_takes_no_code_step(tmp_path: Path) -> None:
    d = task(tmp_path, worklog="Route: research — why is fold slow\n")
    subtask(d)
    assert "changes no product code" in errors(tmp_path, "code", "002_Fix")
    assert "changes no product code" in errors(tmp_path, "approval")


def test_research_report_needs_a_result_and_a_findings_row(tmp_path: Path) -> None:
    d = task(tmp_path, worklog="Route: research — shift folding UB\n")
    assert "no investigation.md" in errors(tmp_path, "report")
    inv = subtask(d, "001_Investigate")
    (inv / "investigation.md").write_text("# report\n\nThe count is not masked.\n")
    out = errors(tmp_path, "report")
    assert (
        "states no result" in out
        and "no findings row for T/001_Investigate/investigation.md" in out
    )
    (inv / "investigation.md").write_text("# report\n\n**Result:** confirmed — count not masked\n")
    (tmp_path / "findings.md").write_text(
        LOG + "| F-0001 | 2026-12-06 | fold.c | is the long shift count masked? | no |"
        " UBSan: exponent 65 | make test, jcomp e564af4 | in force |"
        " T/001_Investigate/investigation.md |\n"
    )
    r = run(tmp_path, "report")
    out = r.render()
    assert r.ok, out
    assert "001_Investigate/investigation.md: confirmed — count not masked" in out
    assert "F-0001: is the long shift count masked? → no (in force)" in out
    (inv / "perf_analysis.md").write_text("Result: inconclusive — repeat the run")
    assert "no findings row for T/001_Investigate/perf_analysis.md" in errors(tmp_path, "report")


def test_research_then_a_code_route_is_not_blocked_by_research(tmp_path: Path) -> None:
    d = task(
        tmp_path,
        worklog="Route: research — find the cause\nRoute: quick — one line\n"
        'Mini-brief status: USER-APPROVED — user: "go"\n',
    )
    inv = subtask(d, "001_Investigate")
    (inv / "investigation.md").write_text("Result: confirmed — x\n")
    subtask(d, log=DONE, files=REVIEWED)
    r = run(tmp_path, "report")
    assert not r.ok
    assert any("no findings row" in e for e in r.errors)


HOTFIX = (
    "Route: hotfix — nightly CI red for everyone since e564af4\n"
    "What breaks: every jcomp build fails to link\n"
    "Change: revert e564af4\n"
    "Way back: re-apply e564af4\n"
    "- AC1: the nightly build links — check: make\n"
)


def test_hotfix_needs_what_breaks_way_back_and_the_go(tmp_path: Path) -> None:
    d = task(tmp_path, worklog="Route: hotfix — CI red\n", plan="- AC1: links — check: make\n")
    assert "`What breaks: …` and no `Way back: …`" in errors(tmp_path, "approval")
    (d / "plan.md").write_text(HOTFIX)
    assert run(tmp_path, "approval").ok
    subtask(d)
    assert "Hotfix status: USER-APPROVED" in errors(tmp_path, "code", "002_Fix")
    with (d / "worklog.md").open("a") as f:
        f.write('Hotfix status: USER-APPROVED — user: "revert it"\n')
    assert run(tmp_path, "code", "002_Fix").ok


def test_hotfix_report_lists_debt_and_overdue(tmp_path: Path) -> None:
    d = task(
        tmp_path,
        worklog='Route: hotfix — CI red\nHotfix status: USER-APPROVED — user: "revert"\n'
        "Debt: full test run\n",
        plan=HOTFIX,
    )
    subtask(d, log=DONE.replace("make test, 0 UBSan lines", "nightly links"), files=REVIEWED)
    assert "debt without owner or date" in errors(tmp_path, "report")
    (d / "worklog.md").write_text(
        HEADER + 'Route: hotfix — CI red\nHotfix status: USER-APPROVED — user: "revert"\n'
        "Debt: full test run — owner: tester; by: 2026-12-05\n"
        "Debt: post-mortem — owner: taskmaster; by: next working day\n"
        "Debt done: post-mortem — postmortem.md\n"
    )
    r = run(tmp_path, "report")
    out = r.render()
    assert r.ok, out
    assert "debt overdue since 2026-12-05: full test run" in out
    assert "open: full test run — owner: tester; by: 2026-12-05" in out
    assert "done: post-mortem — postmortem.md" in out
    assert "Hotfix debt (the task closes when none is open):" in out


def test_bold_record_lines_count(tmp_path: Path) -> None:
    d = task(
        tmp_path,
        worklog='**Route:** quick — x\n**Mini-brief status:** USER-APPROVED — user: "go"\n',
    )
    subtask(
        d,
        log=(
            f"**Reviewer verdict:** PASS — revision {REVISION}\n"
            f"**Censor verdict:** PASS — revision {REVISION}\n"
        ),
        files=("change_map.md",),
    )
    assert run(tmp_path, "test", "002_Fix").ok, run(tmp_path, "test", "002_Fix").render()


MAP = (
    "Generated by proj_change_map on 2026-12-09 from: llvm:abc..def\n"
    f"Revision: {REVISION}\n"
    "Floor: none\nQuick route: fits — 1 lines outside tests, limit 40\n"
    "Crosses repositories: {cross}\nRules touched: {rules}\n"
)


def test_touched_rules_need_a_status_before_the_report(tmp_path: Path) -> None:
    d = task(tmp_path, worklog='Route: quick — x\nMini-brief status: USER-APPROVED — user: "go"\n')
    s = subtask(d, log=DONE, files=REVIEWED)
    (s / "change_map.md").write_text(MAP.format(cross="no", rules="INV-1, INV-4"))
    out = errors(tmp_path, "report")
    assert "INV-1 is touched" in out and "INV-4 is touched" in out
    with (s / "subtask_worklog.md").open("a") as f:
        f.write("Rule INV-1: kept — fold.t passes\nRule INV-4: changed — printer v2\n")
    assert "INV-4 changed without the user's words" in errors(tmp_path, "report")
    with (d / "worklog.md").open("a") as f:
        f.write('Rule INV-4: changed — user: "v2 is the format now"\n')
    out = run(tmp_path, "report").render()
    assert ": OK" in out and "INV-1 kept — fold.t passes" in out
    assert "Rules touched (invariants.md):" in out


def test_crossing_repositories_needs_the_contract(tmp_path: Path) -> None:
    d = task(tmp_path, worklog='Route: quick — x\nMini-brief status: USER-APPROVED — user: "go"\n')
    s = subtask(d, files=("change_map.md",))
    (s / "change_map.md").write_text(MAP.format(cross="yes — jcomp, llvm", rules="none"))
    assert "not on the quick route" in errors(tmp_path, "review", "002_Fix")
    (d / "worklog.md").write_text(
        HEADER + "Route: standard — x\nCensor verdict: PASS\n"
        'Design status: USER-APPROVED — user: "go"\n'
    )
    (d / "plan.md").write_text(PLAN)
    (d / "architecture.md").write_text("# design\n")
    assert "Contract between repositories" in errors(tmp_path, "review", "002_Fix")
    for empty in ("", "<the contract\nbetween the teams>", "<!-- comment -->"):
        (d / "architecture.md").write_text(
            f"## Contract between repositories\n{empty}\n## Tests\nx"
        )
        assert "completed section" in errors(tmp_path, "review", "002_Fix")
    (d / "architecture.md").write_text(
        "## Contract between repositories\nReaders accept both versions.\n"
    )
    bind_plan(d, "standard")
    assert run(tmp_path, "review", "002_Fix").ok


def test_upstream_work_needs_provenance(tmp_path: Path) -> None:
    plan = BRIEF + "Upstream: OpenJDK \u2014 PR to openjdk/jdk\n"
    d = task(
        tmp_path,
        worklog='Route: quick \u2014 x\nMini-brief status: USER-APPROVED \u2014 user: "go"\n',
        plan=plan,
    )
    subtask(d, log=DONE, files=REVIEWED)
    assert "has no section `## Provenance`" in errors(tmp_path, "report")
    (d / "plan.md").write_text(
        plan + "\n## Provenance\n\n- Origin: written here\n- License: GPLv2\n"
    )
    assert "lacks: ai, policy" in errors(tmp_path, "report")
    (d / "plan.md").write_text(
        plan + "\n## Provenance\n\n- Origin: written here\n- License: GPLv2\n"
        "\n### AI involvement\n\nnone\n\n- Upstream policy: checked 2026-12-07\n\n## Next\n"
    )
    bind_plan(d, "quick")
    out = run(tmp_path, "report").render()
    assert ": OK" in out and "Provenance: upstream OpenJDK \u2014 PR to openjdk/jdk" in out


def test_report_receipt_goes_to_the_worklog_once(tmp_path: Path) -> None:
    d = task(tmp_path, worklog='Route: quick — x\nMini-brief status: USER-APPROVED — user: "go"\n')
    subtask(d, log=DONE, files=REVIEWED)
    r = run(tmp_path, "report")
    assert r.ok and r.receipt
    first = records.append_receipt(d, r, date(2026, 12, 7))
    assert first.startswith("receipt appended to worklog.md:")
    text = (d / "worklog.md").read_text()
    assert 'Receipt: 2026-12-07 — proj_check_task(step="report")' in text
    assert "> Route: quick (worklog.md:3)" in text
    # The quoted receipt holds no records: the route and approvals stay where they were.
    again = run(tmp_path, "report")
    assert again.ok and again.receipt == r.receipt
    assert "already in worklog.md" in records.append_receipt(d, again, date(2026, 12, 8))
    assert text == (d / "worklog.md").read_text()
    assert records.receipts(d / "worklog.md") == [(int(first.rsplit(":", 1)[1]), "2026-12-07")]


def test_hotfix_postmortem(tmp_path: Path) -> None:
    d = task(
        tmp_path,
        worklog='Route: hotfix — prod down\nHotfix status: USER-APPROVED — user: "go"\n'
        "Debt: full tests — owner: tm; by: 2099-01-01\n",
        plan="What breaks: x\nChange: y\nWay back: z\n",
    )
    subtask(d, log=DONE, files=REVIEWED)
    assert "no postmortem.md" in run(tmp_path, "report").render()
    (d / "postmortem.md").write_text("# Postmortem\n")
    assert "no postmortem.md" not in run(tmp_path, "report").render()


def test_jira_comments_on_the_plans_ticket_at_two_points(tmp_path: Path) -> None:
    approved = 'Route: quick — x\nMini-brief status: USER-APPROVED — user: "go"\n'
    d = task(
        tmp_path,
        worklog=approved + "- 10:02 — Jira comment: ABC-12 — approval — posted\n",
        plan="Ticket: ABC-12\n\n" + BRIEF,
    )
    subtask(d, log=DONE, files=REVIEWED)
    r = run(tmp_path, "report")
    assert r.ok and not r.warnings, r.render()
    assert "Ticket: ABC-12 (plan.md)" in r.receipt
    assert "Jira comment on ABC-12 at approval: posted (worklog.md:5)" in run(tmp_path).facts

    with (d / "worklog.md").open("a") as f:
        f.write("Jira comment: ABC-12 — approval — posted\n")
        f.write("Jira comment: XYZ-1 — receipt — posted\n")
        f.write("Jira comment: ABC-12 — receipt — not posted: refused by the operator\n")
    warnings = "\n".join(run(tmp_path, "report").warnings)
    assert "2 Jira comments at approval" in warnings
    assert "not on the plan's ticket ABC-12" in warnings
    assert "receipt (" not in warnings  # a refused post is no comment

    (d / "plan.md").write_text(BRIEF)
    assert "plan.md names no `Ticket:`" in run(tmp_path, "report").render()


def test_task_quick_budget_across_subtasks(tmp_path: Path) -> None:
    d = task(tmp_path, worklog='Route: quick — x\nMini-brief status: USER-APPROVED — user: "go"\n')
    first = subtask(d, "001_First", DONE, REVIEWED)
    second = subtask(d, "002_Fix", DONE, REVIEWED)
    example = MAP.format(cross="no", rules="none")
    (first / "change_map.md").write_text(example.replace("1 lines", "30 lines"))
    path = second / "change_map.md"
    path.write_text(example.replace("1 lines", "11 lines"))
    assert "41 lines" in errors(tmp_path, "review", second.name)
    assert "41 lines" in errors(tmp_path, "report")
    path.write_text(example.replace("llvm:", "jdk:"))
    assert "task crosses repositories (jdk, llvm)" in errors(tmp_path, "report")
    path.write_text(example.replace("1 lines", "10 lines"))
    assert run(tmp_path, "report").ok


def test_receipt_requires_pass_evidence(tmp_path: Path) -> None:
    d = task(tmp_path, worklog='Route: quick — x\nMini-brief status: USER-APPROVED — user: "go"\n')
    subtask(d, log=DONE.replace(" — make test, 0 UBSan lines", ""), files=REVIEWED)
    result = run(tmp_path, "report")
    assert not result.receipt
    assert "AC1 passed without evidence" in result.render()


def test_design_revision_and_stop_require_a_new_go(tmp_path: Path) -> None:
    d = task(tmp_path, worklog="Route: standard — x\n", plan=PLAN)
    arch = d / "architecture.md"
    arch.write_text("Old design\n")
    sub = subtask(d)
    log = d / "worklog.md"
    old = records.plan_revision(d, "standard")
    with log.open("a") as f:
        f.write(f"Censor verdict: PASS — revision {old}\n")
        f.write(f'Design status: USER-APPROVED — user: "yes" — revision {old}\n')
    assert run(tmp_path, "code", sub.name).ok
    arch.write_text("New design\n")
    assert "approval needs plan revision" in errors(tmp_path, "code", sub.name)
    with log.open("a") as f:
        f.write("Censor verdict: FAIL\nSTOP: design review — incompatible\n")
    assert run(tmp_path, "approval").ok
    assert "unresolved STOP" in errors(tmp_path, "code", sub.name)
    stop_line = len(log.read_text().splitlines())
    new = records.plan_revision(d, "standard")
    with log.open("a") as f:
        f.write(f"STOP resolved: {stop_line} — compatibility addressed\n")
        f.write(f"Censor verdict: PASS — revision {new}\n")
    assert not run(tmp_path, "code", sub.name).ok
    with log.open("a") as f:
        f.write(f'Design status: USER-APPROVED — user: "new design approved" — revision {new}\n')
    assert run(tmp_path, "code", sub.name).ok


def test_mini_brief_edit_invalidates_approval(tmp_path: Path) -> None:
    d = task(tmp_path, worklog='Route: quick — x\nMini-brief status: USER-APPROVED — user: "go"\n')
    sub = subtask(d)
    assert run(tmp_path, "code", sub.name).ok
    (d / "plan.md").write_text(BRIEF.replace("Exact change: x", "Exact change: y"))
    assert "approval needs plan revision" in errors(tmp_path, "code", sub.name)
