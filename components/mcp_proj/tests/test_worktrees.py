# pyright: basic, reportMissingParameterType=false, reportUnknownMemberType=false
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

import projtools.config
import projtools.worktrees
from projtools.worktrees import Worktree


@pytest.fixture(autouse=True)
def clear_config_cache():
    """Avoid leaking the real config cache between tests."""
    projtools.config.config_cache = None
    yield
    projtools.config.config_cache = None


_SAMPLE = """\
worktree /home/user/work/llvm
HEAD 1111111111111111111111111111111111111111
branch refs/heads/PROJ-6062-wrapper-expand-cost-rev3

worktree /home/user/work/llvm-1832
HEAD 2222222222222222222222222222222222222222
branch refs/heads/dev/user/PROJ-3341-effective-size-revival

worktree /tmp/llvm-reorder
HEAD 3333333333333333333333333333333333333333
detached
locked
prunable gitdir file points to non-existent location
"""


def test_parse_porcelain_blocks():
    wts = projtools.worktrees._parse_porcelain(_SAMPLE)
    assert [w.path for w in wts] == [
        "/home/user/work/llvm",
        "/home/user/work/llvm-1832",
        "/tmp/llvm-reorder",
    ]
    maindir, linked, detached = wts
    assert maindir.branch == "PROJ-6062-wrapper-expand-cost-rev3"
    assert maindir.head == "1111111111111111111111111111111111111111"
    assert linked.branch == "dev/user/PROJ-3341-effective-size-revival"
    assert detached.branch is None


def test_parse_porcelain_empty():
    assert projtools.worktrees._parse_porcelain("") == []


def test_list_worktrees_nonzero_returncode(monkeypatch):
    class Proc:
        returncode = 128
        stdout = ""

    monkeypatch.setattr(projtools.worktrees.subprocess, "run", lambda *a, **k: Proc())
    assert projtools.worktrees.list_worktrees("/home/user/work/llvm") == []


def test_resolve_worktree_maindir_match(monkeypatch):
    wts = [
        Worktree(path="/home/user/work/llvm", head="h", branch="main-branch"),
        Worktree(path="/home/user/work/llvm-wt", head="h", branch="feature/x"),
    ]
    monkeypatch.setattr(projtools.worktrees, "list_worktrees", lambda home: wts)
    assert (
        projtools.worktrees.resolve_worktree("/home/user/work/llvm", "main-branch")
        == "/home/user/work/llvm"
    )


def test_resolve_worktree_linked_match(monkeypatch):
    wts = [
        Worktree(path="/home/user/work/llvm", head="h", branch="main-branch"),
        Worktree(path="/home/user/work/llvm-wt", head="h", branch="feature/x"),
    ]
    monkeypatch.setattr(projtools.worktrees, "list_worktrees", lambda home: wts)
    assert (
        projtools.worktrees.resolve_worktree("/home/user/work/llvm", "feature/x")
        == "/home/user/work/llvm-wt"
    )


def test_resolve_worktree_no_match(monkeypatch):
    wts = [Worktree(path="/home/user/work/llvm", head="h", branch="main-branch")]
    monkeypatch.setattr(projtools.worktrees, "list_worktrees", lambda home: wts)
    assert projtools.worktrees.resolve_worktree("/home/user/work/llvm", "nope") is None


def test_resolve_worktree_detached_unmatchable(monkeypatch):
    wts = [Worktree(path="/tmp/llvm-reorder", head="h", branch=None)]
    monkeypatch.setattr(projtools.worktrees, "list_worktrees", lambda home: wts)
    assert projtools.worktrees.resolve_worktree("/home/user/work/llvm", "detached") is None


def _patch_repo_config(monkeypatch, tmp_path, repo="llvm"):
    repo_home = tmp_path / repo
    repo_home.mkdir()
    repo_cfg = {
        "home": str(repo_home),
        "flavors": {"fastdebug": {"build_dir": "build-fastdebug"}},
    }
    config = {"defaults": {"build_concurrency": 8}, "repos": {repo: repo_cfg}}
    monkeypatch.setattr(projtools.config, "load_config", lambda: config)
    return repo_home


def test_repo_home_branch_resolves_worktree(monkeypatch, tmp_path):
    _patch_repo_config(monkeypatch, tmp_path)
    monkeypatch.setattr(
        projtools.worktrees,
        "resolve_worktree",
        lambda home, branch: str(tmp_path / "llvm-wt") if branch == "feature/x" else None,
    )
    assert projtools.config.repo_home("llvm", branch="feature/x") == str(tmp_path / "llvm-wt")


def test_repo_home_branch_no_match_raises(monkeypatch, tmp_path):
    _patch_repo_config(monkeypatch, tmp_path)
    monkeypatch.setattr(projtools.worktrees, "resolve_worktree", lambda home, branch: None)
    with pytest.raises(ValueError, match="No git worktree"):
        projtools.config.repo_home("llvm", branch="nope")


def test_repo_home_no_branch_does_not_call_git(monkeypatch, tmp_path):
    repo_home = _patch_repo_config(monkeypatch, tmp_path)
    calls = []

    def spy(home, branch):
        calls.append((home, branch))
        return None

    monkeypatch.setattr(projtools.worktrees, "resolve_worktree", spy)
    assert projtools.config.repo_home("llvm") == str(repo_home)
    assert calls == []


def test_build_dir_branch(monkeypatch, tmp_path):
    _patch_repo_config(monkeypatch, tmp_path)
    monkeypatch.setattr(
        projtools.worktrees,
        "resolve_worktree",
        lambda home, branch: str(tmp_path / "llvm-wt"),
    )
    assert projtools.config.build_dir("llvm", "fastdebug", branch="feature/x") == str(
        tmp_path / "llvm-wt" / "build-fastdebug"
    )


def test_install_dir_branch_falls_back_to_build_dir(monkeypatch, tmp_path):
    _patch_repo_config(monkeypatch, tmp_path)
    monkeypatch.setattr(
        projtools.worktrees,
        "resolve_worktree",
        lambda home, branch: str(tmp_path / "llvm-wt"),
    )
    assert projtools.config.install_dir("llvm", "fastdebug", branch="feature/x") == str(
        tmp_path / "llvm-wt" / "build-fastdebug"
    )


def test_build_dir_no_branch_does_not_call_git(monkeypatch, tmp_path):
    repo_home = _patch_repo_config(monkeypatch, tmp_path)
    calls = []

    def spy(home, branch):
        calls.append((home, branch))
        return None

    monkeypatch.setattr(projtools.worktrees, "resolve_worktree", spy)
    assert projtools.config.build_dir("llvm", "fastdebug") == str(repo_home / "build-fastdebug")
    assert calls == []
