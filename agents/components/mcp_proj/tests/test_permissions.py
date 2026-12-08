# pyright: basic
"""The agents may edit the record files the workflow tells them to write.

Reads the Records table of the proj-workflow skill (record, written by, where)
and each agent card's ``permission.edit`` globs. Worklogs are appended with the
session-state plugin's tool; the files in ``TOOL_WRITTEN`` are written by proj
MCP tools, so none of them needs an edit permission. New records get a tool and
a check rather than a wider allowlist: the taskmaster keeps the original
compiler-agents list.
"""

import json
import re
from fnmatch import fnmatchcase
from pathlib import Path, PurePosixPath

import yaml

COMPONENTS = Path(__file__).resolve().parents[2]
APPENDED = {"worklog.md", "subtask_worklog.md", "investigation_log.md"}
TOOL_WRITTEN = {
    "change_map.md": "proj_change_map",
    "findings.md": "proj_add_finding",
    "standing_decisions.md": "proj_add_standing_decision",
    "invariants.md": "proj_add_rule",
}
ORIGINAL_TASKMASTER = [
    "**/plan.md",
    "**/worklog.md",
    "**/subtask.md",
    "**/subtask_worklog.md",
    "**/lessons_learned.md",
    "**/postmortem.md",
    "**/perf_*.md",
    "*tmp/opencode/*",
]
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
            if name in APPENDED or name in TOOL_WRITTEN:
                continue
            if not any(may_edit(w, name) for w in writers):
                missing.append(f"{name} ({record[:40]}): none of {writers} may edit it")
    assert not missing, "\n".join(missing)


def test_taskmaster_keeps_the_original_edit_list() -> None:
    allowed, denied = edit_globs("taskmaster")
    assert allowed == ORIGINAL_TASKMASTER and denied == ["*"]
    # Its own records: plan, worklog, lessons (task and project), postmortem.
    for name in ("plan.md", "postmortem.md", "lessons_learned.md"):
        assert may_edit("taskmaster", name)
    for name in TOOL_WRITTEN:
        assert not may_edit("taskmaster", name)


def test_tool_written_files_have_their_tools() -> None:
    sources = "\n".join(
        p.read_text(encoding="utf-8")
        for p in (Path(__file__).resolve().parents[1] / "projtools" / "tools").glob("*.py")
    )
    tools = set(re.findall(r"@mcp\.tool\(\)\s+def (\w+)", sources))
    assert set(TOOL_WRITTEN.values()) | {"proj_set_finding_state"} <= tools


def jira_effect(agent: str, tool: str) -> str:
    """OpenCode's decision for an mcp-atlassian tool: the last matching rule wins,
    team rules first, then the agent's own (checked against OpenCode 2.4.3)."""
    config = json.loads(
        (COMPONENTS / "opencode-config_compiler" / "opencode.json").read_text(encoding="utf-8")
    )
    rules = config["permissions"] + config["agents"].get(agent, {}).get("permissions", [])
    effect = "ask"  # no rule matches
    for r in rules:
        if fnmatchcase(f"atlassian_{tool}", r["action"]) and r["resource"] == "*":
            effect = r["effect"]
    return effect


def test_jira_reading_and_posting() -> None:
    readers = ("taskmaster", "investigator", "architect", "developer", "perf-analyst")
    reads = (
        "jira_get_issue",
        "jira_search",
        "jira_batch_get_changelogs",
        "jira_download_attachments",
    )
    writes = (
        "jira_add_comment",
        "jira_transition_issue",
        "jira_create_issue",
        "jira_update_issue",
        "jira_edit_comment",
        "jira_add_worklog",
        "confluence_update_page",
        "confluence_get_page",
    )
    for agent in (*readers, "reviewer", "censor", "tester"):
        for tool in reads:
            assert jira_effect(agent, tool) == ("allow" if agent in readers else "deny"), (
                agent,
                tool,
            )
        for tool in writes:
            want = "ask" if (agent, tool) == ("taskmaster", "jira_add_comment") else "deny"
            assert jira_effect(agent, tool) == want, (agent, tool)
