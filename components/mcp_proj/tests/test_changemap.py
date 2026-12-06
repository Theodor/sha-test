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
    "- Owner: compiler lead\n\n## INV-2: the IR printer is stable\n- Paths: jcomp/src/print/**\n"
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
    return changemap.build(home, homes, ranges, process or {}), ranges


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
    m, ranges = build(
        tmp_path,
        {"jcomp": spec},
        {"quick_max_lines": "40", "strict_paths": ["jcomp/src/serial/**"]},
    )
    text = m.render("FOLD-1/002_Fix", ranges, TODAY)
    assert "Quick route: fits — 3 lines outside tests, limit 40" in text
    assert "Floor: standard — a critical rule is touched" in text
    assert "Crosses repositories: no" in text and "Rules touched: INV-1" in text
    assert "| jcomp | `jcomp/test/fold.t` | 50 | 0 | yes |" in text
    assert "INV-1 (critical): long shift counts are masked to 6 bits — check: make test" in text
    assert "A critical rule is touched" in text


def test_strict_floor_and_crossing(tmp_path: Path) -> None:
    a = repo(tmp_path, "jcomp", {"src/serial/format.c": "x\n" * 45})
    b = repo(tmp_path, "llvm", {"lib/X86/sel.cpp": "y\n"})
    m, ranges = build(tmp_path, {"jcomp": a, "llvm": b}, {"strict_paths": ["jcomp/src/serial"]})
    text = m.render("T/002", ranges, TODAY)
    assert "Floor: strict — jcomp/src/serial/format.c matches jcomp/src/serial" in text
    assert "Quick route: exceeds — 46 lines outside tests, limit 40" in text
    assert "Crosses repositories: yes — jcomp, llvm" in text
    assert "commits: jcomp 1, llvm 1" in text


def test_records_check_reads_the_map(tmp_path: Path) -> None:
    (tmp_path / "invariants.md").write_text(REGISTRY)
    spec = repo(tmp_path, "jcomp", {"src/fold.c": "a\n"})
    m, ranges = build(tmp_path, {"jcomp": spec})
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
    (s / "change_map.md").write_text(m.render("T/002_Fix", ranges, TODAY))
    out = "\n".join(records.check(tmp_path, "T", "review", "002_Fix", TODAY).errors)
    assert "floor standard" in out and "above route quick" in out
