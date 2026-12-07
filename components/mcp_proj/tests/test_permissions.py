# pyright: basic
"""The agents may edit the record files the workflow tells them to write.

Reads the Records table of the proj-workflow skill (record, written by, where)
and each agent card's ``permission.edit`` globs. Worklogs are written with the
append tool of the session-state plugin, and ``change_map.md`` by
``proj_change_map``, so neither needs an edit permission.
"""

import re
from pathlib import Path, PurePosixPath

import yaml

COMPONENTS = Path(__file__).resolve().parents[2]
APPENDED = {"worklog.md", "subtask_worklog.md", "investigation_log.md"}
_CELL = re.compile(r"(?<!\\)\|")
_FILE = re.compile(r"`(?:PROJ_HOME/)?([\w/<>.-]+\.md)`")


def edit_globs(agent: str) -> tuple[list[str], list[str]]:
    """Allowed and denied edit globs of an agent card."""
    text = (COMPONENTS / f"agent_{agent}" / "agent.md").read_text(encoding="utf-8")
    front = yaml.safe_load(text.split("---")[1])
    rules = front["permission"]["edit"]
    if isinstance(rules, str):
        rules = {"*": rules}
    return (
        [g for g, v in rules.items() if v == "allow"],
        [g for g, v in rules.items() if v == "deny"],
    )


def may_edit(agent: str, name: str) -> bool:
    allowed, _ = edit_globs(agent)
    sample = PurePosixPath("home/work/tasks/T-1/001_Sub", name.replace("<date>", "2026-12-07"))
    return any(g == "*" or sample.full_match(g) for g in allowed)


def records() -> list[tuple[str, list[str], list[str]]]:
    """(record, writers, files) for each row of the Records table."""
    text = (COMPONENTS / "skill_proj-workflow" / "SKILL.md").read_text(encoding="utf-8")
    rows: list[tuple[str, list[str], list[str]]] = []
    for line in text.splitlines():
        cells = [c.strip() for c in _CELL.split(line.strip())[1:-1]]
        if len(cells) != 3 or cells[0] in ("Record line", "---"):
            continue
        writers = re.findall(r"@([\w-]+)", cells[1])
        files = [
            f.rsplit("/", 1)[-1]
            for f in _FILE.findall(cells[2])
            if not f.startswith("references/")  # the skill's own docs, not records
        ]
        if writers and files:
            rows.append((cells[0], writers, files))
    return rows


def test_sample_matching() -> None:
    assert may_edit("taskmaster", "plan.md")
    assert not may_edit("taskmaster", "fold.c")
    assert may_edit("developer", "fold.c")


def test_records_table_is_read() -> None:
    rows = records()
    assert len(rows) >= 15
    assert any("findings.md" in files for _, _, files in rows)


def test_each_record_file_is_writable_by_a_writer() -> None:
    missing = []
    for record, writers, files in records():
        for name in files:
            if name in APPENDED:
                continue
            if not any(may_edit(w, name) for w in writers):
                missing.append(f"{name} ({record[:40]}): none of {writers} may edit it")
    assert not missing, "\n".join(missing)


def test_taskmaster_may_write_its_own_records() -> None:
    # Files the taskmaster card and the process-review command tell it to write.
    names = [
        "plan.md",
        "report.md",
        "failure.md",
        "provenance.md",
        "findings.md",
        "process_changes.md",
        "process_reviews/<date>.md",
        "standing_decisions.md",
        "invariants.md",
    ]
    assert [n for n in names if not may_edit("taskmaster", n)] == []
    assert not may_edit("taskmaster", "src/fold.c")
