# pyright: basic
import subprocess
import sys
from datetime import date
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from projtools import changemap, records

TODAY = date(2026, 12, 6)
REGISTRY = (
    "# Rules\n\n## INV-1: long shift counts are masked to 6 bits\n"
    "- Level: critical\n- Paths: jcomp/src/fold.c\n- Check: make test (fold.t)\n"
    "- Owner: JDK lead\n\n## INV-2: the IR printer is stable\n- Paths: jcomp/src/print/**\n"
)


def git(repo: Path, *args: str) -> str:
    env = {
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@x",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@x",
        "HOME": str(repo),
        "PATH": "/usr/bin:/bin",
    }
    return subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True, check=True, env=env
    ).stdout.strip()


def repo(home: Path, name: str, files: dict[str, str]) -> tuple[Path, str]:
    r = home / name
    r.mkdir(parents=True)
    git(r, "init", "-q", "-b", "main")
    (r / "README").write_text("x\n")
    git(r, "add", ".")
    git(r, "commit", "-q", "-m", "base")
    base = git(r, "rev-parse", "HEAD")
    for path, text in files.items():
        (r / path).parent.mkdir(parents=True, exist_ok=True)
        (r / path).write_text(text)
    git(r, "add", ".")
    git(r, "commit", "-q", "-m", "change")
    return r, base


def build(home: Path, specs: dict[str, tuple[Path, str]], process: dict | None = None):
    ranges = [changemap.parse_range(f"{name}:{base}..HEAD") for name, (_, base) in specs.items()]
    homes = {name: path for name, (path, _) in specs.items()}
    return changemap.build(home, homes, ranges, process or {}, set(homes))


def test_parse_range() -> None:
    r = changemap.parse_range("llvm@feature/x:abc..")
    assert (r.repo, r.branch, r.base, r.head) == ("llvm", "feature/x", "abc", "HEAD")
    with pytest.raises(ValueError, match="bad range"):
        changemap.parse_range("llvm abc")


def test_size_tests_floor_and_rules(tmp_path: Path) -> None:
    (tmp_path / "invariants.md").write_text(REGISTRY)
    spec = repo(
        tmp_path,
        "jcomp",
        {
            "src/fold.c": "a\nb\nc\n",
            "test/fold.t": "".join(f"{i}\n" for i in range(50)),
        },
    )
    m = build(
        tmp_path,
        {"jcomp": spec},
        {"quick_max_lines": "40", "strict_paths": ["jcomp/src/serial/**"]},
    )
    text = m.render("FOLD-1/002_Fix", TODAY)
    assert "Quick route: fits — 3 lines outside tests, limit 40" in text
    assert "Floor: standard — a critical rule is touched" in text
    assert "Crosses repositories: no" in text and "Rules touched: INV-1" in text
    assert "| jcomp | `jcomp/test/fold.t` | 50 | 0 | yes |" in text
    assert "INV-1 (critical): long shift counts are masked to 6 bits — check: make test" in text
    assert "A critical rule is touched" in text


def test_strict_floor_and_crossing(tmp_path: Path) -> None:
    a = repo(tmp_path, "jcomp", {"src/serial/format.c": "x\n" * 45})
    b = repo(tmp_path, "llvm", {"lib/X86/sel.cpp": "y\n"})
    m = build(tmp_path, {"jcomp": a, "llvm": b}, {"strict_paths": ["jcomp/src/serial"]})
    text = m.render("T/002", TODAY)
    assert "Floor: strict — jcomp/src/serial/format.c matches jcomp/src/serial" in text
    assert "Quick route: exceeds — 46 lines outside tests, limit 40" in text
    assert "Crosses repositories: yes — jcomp, llvm" in text
    assert "commits: jcomp 1, llvm 1" in text


@pytest.mark.parametrize("source", ["standard_paths", "strict_paths", "INV-1"])
def test_checkout_prefix_in_existing_rules_names_the_bad_rule(tmp_path: Path, source: str) -> None:
    spec = repo(tmp_path, "custom-clone", {"lib/file": "x\n"})
    pattern = "custom-clone/lib/**"
    process = {}
    if source == "INV-1":
        (tmp_path / "invariants.md").write_text(f"## INV-1: rule\n- Paths: {pattern}\n")
    else:
        process[source] = [pattern]
    with pytest.raises(ValueError, match=rf"{source}:.*configured repository key.*llvm"):
        build(tmp_path, {"llvm": spec}, process)


@pytest.mark.parametrize("floor", ["standard", "strict"])
def test_rule_paths_follow_repo_key_across_worktrees(tmp_path: Path, floor: str) -> None:
    workspace = tmp_path / "workspace"
    root, base = repo(workspace, "src/renamed-clone", {"src/fold.c": "a\n"})
    worktree = tmp_path / "outside" / "feature-checkout"
    git(root, "worktree", "add", "-q", "--detach", str(worktree))
    (workspace / "invariants.md").write_text(REGISTRY)
    for checkout in (root, worktree):
        m = build(workspace, {"jcomp": (checkout, base)}, {f"{floor}_paths": ["jcomp/src/**"]})
        assert [f.path for f in m.files] == ["jcomp/src/fold.c"]
        assert m.floor_why == ["jcomp/src/fold.c matches jcomp/src/**"]
        assert m.floor == floor
        assert [(rule.id, paths) for rule, paths in m.touched] == [("INV-1", ["jcomp/src/fold.c"])]


def test_amend_invalidates_verdicts_even_with_the_same_tree(tmp_path: Path) -> None:
    checkout, base = repo(tmp_path, "llvm", {"lib/file": "x\n"})
    sub = tmp_path / "tasks" / "T" / "002_Fix"
    sub.mkdir(parents=True)
    (sub.parent / "plan.md").write_text("Route: quick\nExact change: x\nAcceptance: x\nTests: x\n")
    plan_revision = records.plan_revision(sub.parent, "quick")
    (sub.parent / "worklog.md").write_text(
        f'Route: quick\nMini-brief status: USER-APPROVED — user: "go" — revision {plan_revision}\n'
    )
    (sub / "subtask.md").write_text("x\n")

    def refresh() -> str:
        m = build(tmp_path, {"llvm": (checkout, base)})
        text = m.render("T/002_Fix", TODAY)
        (sub / "change_map.md").write_text(text)
        return next(line.split()[1] for line in text.splitlines() if line.startswith("Revision: "))

    def gate(step: str) -> bool:
        return records.check(tmp_path, "T", step, sub.name, TODAY).ok

    first = refresh()
    log = sub / "subtask_worklog.md"
    log.write_text(
        "".join(
            f"{role} verdict: PASS — revision {first}\n"
            for role in ("Reviewer", "Censor", "Tester")
        )
    )
    assert gate("done")
    git(checkout, "commit", "--amend", "-qm", "amended message")
    second = refresh()
    assert first != second
    assert not gate("test")
    with log.open("a") as f:
        f.write(
            f"Reviewer verdict: PASS — revision {second}\n"
            f"Censor verdict: PASS — revision {second}\n"
        )
    assert gate("test")
    assert not gate("done")
    with log.open("a") as f:
        f.write(f"Tester verdict: PASS — revision {second}\n")
    assert gate("done")


def test_records_check_reads_the_map(tmp_path: Path) -> None:
    (tmp_path / "invariants.md").write_text(REGISTRY)
    spec = repo(tmp_path, "jcomp", {"src/fold.c": "a\n"})
    m = build(tmp_path, {"jcomp": spec})
    d = tmp_path / "tasks" / "T"
    s = d / "002_Fix"
    s.mkdir(parents=True)
    (d / "plan.md").write_text(
        "Route: quick — x\n- Exact change: x\n- Acceptance:\n"
        "  - AC1: ok — check: make\n- Tests: t\n- Follow-ups: none\n"
    )
    (d / "worklog.md").write_text(
        'Route: quick — x\nMini-brief status: USER-APPROVED — user: "go"\n'
    )
    (s / "subtask.md").write_text("x\n")
    (s / "subtask_worklog.md").write_text("")
    out = "\n".join(records.check(tmp_path, "T", "review", "002_Fix", TODAY).errors)
    assert "no change_map.md" in out
    (s / "change_map.md").write_text(m.render("T/002_Fix", TODAY))
    out = "\n".join(records.check(tmp_path, "T", "review", "002_Fix", TODAY).errors)
    assert "floor standard" in out and "above route quick" in out


def test_strict_release_requires_integrated_evidence_for_current_worktrees(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    llvm, llvm_base = repo(tmp_path, "llvm", {"lib/file": "llvm\n"})
    jdk, jdk_base = repo(tmp_path, "jdk", {"lib/file": "jdk\n"})
    feature = tmp_path / "jdk-feature"
    git(jdk, "worktree", "add", "-q", "-b", "feature", str(feature))
    git(feature, "commit", "-q", "--allow-empty", "-m", "feature")
    (tmp_path / "proj_env.yaml").write_text(
        f'repos:\n  llvm: {{home: "{llvm}"}}\n  jdk: {{home: "{jdk}"}}\n'
    )
    monkeypatch.setenv("PROJ_ENV_FILE", str(tmp_path / "proj_env.yaml"))
    task = tmp_path / "tasks" / "T"
    sub = task / "001_Change"
    sub.mkdir(parents=True)
    (task / "plan.md").write_text("Route: strict\n- AC1: works — check: cross-repo test\n")
    (task / "architecture.md").write_text(
        "## Worst case and way back\nRevert\n## Contract between repositories\nSame ABI\n"
    )
    (sub / "subtask.md").write_text("Change both repos\n")
    plan = records.plan_revision(task, "strict")
    worklog = task / "worklog.md"
    worklog.write_text(
        f"Route: strict\nCensor verdict: PASS — revision {plan}\n"
        f'Design status: USER-APPROVED — user: "go" — revision {plan}\n'
        'Release status: USER-APPROVED — user: "too early"\n'
    )

    def refresh() -> None:
        ranges = [
            changemap.parse_range(f"llvm:{llvm_base}..HEAD"),
            changemap.parse_range(f"jdk@feature:{jdk_base}..HEAD"),
        ]
        built = changemap.build(
            tmp_path, {"llvm": llvm, "jdk": feature}, ranges, {}, {"llvm", "jdk"}
        )
        change_map = built.render("T/001_Change", TODAY)
        (sub / "change_map.md").write_text(change_map)
        revision = next(
            line.split()[1] for line in change_map.splitlines() if line.startswith("Revision: ")
        )
        (sub / "subtask_worklog.md").write_text(
            "".join(
                f"{role} verdict: PASS — revision {revision}\n"
                for role in ("Reviewer", "Censor", "Tester")
            )
            + "Criterion AC1: passed — cross-repo test\n"
        )

    def check(step: str) -> records.Result:
        return records.check(tmp_path, "T", step, today=TODAY)

    def append(line: str) -> None:
        with worklog.open("a") as log:
            log.write(line + "\n")

    refresh()
    candidate = check("integration")
    assert candidate.ok, candidate.render()
    assert f"jdk@feature:{git(feature, 'rev-parse', 'HEAD')}" in candidate.render()
    revision = next(f.split()[-1] for f in candidate.facts if f.startswith("Integration revision:"))
    assert not check("release").ok
    append(f"Integrated test: PASS — integrated_001.md — revision {revision}")
    assert "needs evidence fields" in check("release").render()
    evidence = task / "integrated_001.md"
    evidence.write_text(
        "Environment: local test build\nRun at: 2026-12-09T10:00:00Z\n"
        "Scenario: old reader against new writer\nExpected: same result\nActual: same result\n"
    )
    release = check("release")
    assert release.ok, release.render()
    assert "after the integrated test PASS" in check("report").render()
    release_revision = next(
        f.split()[-1] for f in release.facts if f.startswith("Release revision:")
    )
    append(f'Release status: USER-APPROVED — user: "ship" — revision {release_revision}')
    report = check("report")
    assert report.ok, report.render()
    assert "Integrated test: PASS (integrated_001.md)" in report.receipt
    evidence.write_text(evidence.read_text() + "\nMore evidence\n")
    assert "release approval needs release revision" in check("report").render()
    git(feature, "commit", "-q", "--allow-empty", "-m", "new candidate")
    assert "final reviewed commit" in check("report").render()
    refresh()
    assert "needs an integrated test PASS" in check("report").render()
