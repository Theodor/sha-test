# pyright: basic
import sys
from datetime import date
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from projtools import changemap, findings, records, registers

DAY = date(2026, 12, 7)


def test_findings_are_added_with_the_next_id(tmp_path: Path) -> None:
    rec = tmp_path / "tasks" / "FOLD-1" / "001_Investigate" / "investigation.md"
    rec.parent.mkdir(parents=True)
    rec.write_text("Result: confirmed — x\n")
    with pytest.raises(ValueError, match="no file"):
        findings.add(tmp_path, DAY, "a", "q?", "r", "e", "s", "FOLD-1/x.md")
    with pytest.raises(ValueError, match="empty: area"):
        findings.add(tmp_path, DAY, " ", "q?", "r", "e", "s", "FOLD-1/x.md")
    one = findings.add(
        tmp_path,
        DAY,
        "jcomp",
        "masked?",
        "confirmed: no",
        "a | b",
        "cc",
        "FOLD-1/001_Investigate/investigation.md",
    )
    two = findings.add(
        tmp_path,
        DAY,
        "jcomp",
        "again?",
        "refuted",
        "x",
        "cc",
        "tasks/FOLD-1/001_Investigate/investigation.md",
    )
    assert (one.id, two.id) == ("F-0001", "F-0002")
    rows, problems = findings.load(tmp_path)
    assert problems == [] and rows[0].evidence == "a | b"
    assert "do not edit by hand" in findings.path(tmp_path).read_text()
    # The records check sees the task's rows.
    assert findings.for_task(rows, "FOLD-1") == rows


def test_finding_state_changes_one_cell(tmp_path: Path) -> None:
    rec = tmp_path / "tasks" / "T" / "investigation.md"
    rec.parent.mkdir(parents=True)
    rec.write_text("x\n")
    findings.add(tmp_path, DAY, "a", "q", "r", "e", "s", "T/investigation.md")
    findings.add(tmp_path, DAY, "a", "q2", "r2", "e", "s", "T/investigation.md")
    with pytest.raises(ValueError, match="F-0009 is not in the log"):
        findings.set_state(tmp_path, "F-0001", "replaced by F-0009")
    row = findings.set_state(tmp_path, "f-0001", "replaced by F-0002")
    assert row.state == "replaced by F-0002" and row.warning
    rows, _ = findings.load(tmp_path)
    assert [r.question for r in rows] == ["q", "q2"] and rows[1].state == "in force"


def test_standing_decisions_get_ids_and_are_read_back(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="words are required"):
        registers.add_decision(tmp_path, DAY, "  ", "mini-brief")
    with pytest.raises(ValueError, match="unknown gate: deploy"):
        registers.add_decision(tmp_path, DAY, "ok", "deploy")
    sd, _ = registers.add_decision(
        tmp_path, DAY, 'tests "ok"', "mini-brief", "quick", "jcomp/test only"
    )
    sd2, _ = registers.add_decision(tmp_path, DAY, "designs ok", "design", revisit="2027-01-01")
    assert (sd, sd2) == ("SD-1", "SD-2")
    found = records.standing_decisions(tmp_path)
    assert found["SD-1"]["gates"] == "mini-brief" and found["SD-1"]["routes"] == "quick"
    assert found["SD-1"]["words"] == "\"tests 'ok'\"" and found["SD-1"]["revisit"] == "2027-03-07"
    assert "routes" not in found["SD-2"] and found["SD-2"]["revisit"] == "2027-01-01"


def test_rules_get_ids_and_replacing_retires_the_old_one(tmp_path: Path) -> None:
    args = {
        "rule": "Shifts mask",
        "level": "critical",
        "paths": "jcomp/src/fold.c",
        "check": "make test",
        "why": "miscompile",
        "owner": "lead",
    }
    with pytest.raises(ValueError, match="level"):
        registers.add_rule(tmp_path, DAY, "yes", **{**args, "level": "high"})
    inv, _ = registers.add_rule(tmp_path, DAY, "yes", origin="FOLD-1 postmortem", **args)
    assert inv == "INV-1"
    with pytest.raises(ValueError, match="INV-7 is not an active rule"):
        registers.add_rule(tmp_path, DAY, "yes", replaces="INV-7", **args)
    inv2, _ = registers.add_rule(
        tmp_path, DAY, "widen it", replaces="INV-1", **{**args, "paths": "jcomp/src/**"}
    )
    assert inv2 == "INV-2"
    active = changemap.rules(tmp_path)
    assert [(r.id, r.level, r.paths) for r in active] == [("INV-2", "critical", ["jcomp/src/**"])]
    text = (tmp_path / "invariants.md").read_text()
    assert "- Status: replaced by INV-2 (2026-12-07)" in text
    assert 'user: "widen it"; replaces INV-1' in text
