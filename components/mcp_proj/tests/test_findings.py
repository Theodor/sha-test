# pyright: basic
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from projtools import findings

HEAD = (
    "# Findings log\n\n| No. | Date | Area | Question | Result | Key | Setup | State | Record |\n"
    "|---|---|---|---|---|---|---|---|---|\n"
)
ROWS = (
    "| F-0001 | 2026-11-02 | gc | G1 pauses dominate renaissance? | refuted | 3% | host A |"
    " in force | perf/gc-1/perf_analysis.md |\n"
    "| F-0002 | 2026-11-20 | fold | shift count masked? | no, a \\| b | UBSan 65 | jcomp |"
    " withdrawn: wrong build | FOLD-1/001_Investigate/investigation.md |\n"
    "| F-0003 | 2026-12-06 | fold | shift count masked? | no | UBSan 65 | jcomp e564af4 |"
    " in force | FOLD-1-x/investigation.md |\n"
)


def test_no_log_yet(tmp_path: Path) -> None:
    assert findings.render(tmp_path).endswith("Next ID: F-0001")


def test_search_puts_withdrawn_first_and_next_id(tmp_path: Path) -> None:
    (tmp_path / "findings.md").write_text(HEAD + ROWS)
    out = findings.render(tmp_path, "fold shift")
    lines = out.splitlines()
    assert lines[0] == "2 finding(s) for 'fold shift'"
    assert lines[1].startswith("  ! F-0002") and "no, a | b" in lines[1]
    assert lines[2].startswith("  - F-0003")
    assert out.endswith("Next ID: F-0004")
    assert findings.render(tmp_path).startswith("3 finding(s) in")


def test_rows_for_a_task_match_the_whole_folder_name(tmp_path: Path) -> None:
    (tmp_path / "findings.md").write_text(HEAD + ROWS)
    rows, _ = findings.load(tmp_path)
    assert [r.id for r in findings.for_task(rows, "FOLD-1")] == ["F-0002"]


def test_problems_are_reported(tmp_path: Path) -> None:
    (tmp_path / "findings.md").write_text(
        HEAD + "| F-0001 | a | b |\n" + ROWS.splitlines(keepends=True)[0] * 2
    )
    out = findings.render(tmp_path)
    assert "3 cells, the table has 9" in out and "F-0001 is used twice" in out
