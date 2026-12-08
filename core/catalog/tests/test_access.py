"""Tests for aij.catalog.access: rules, mounts and the kube rewrite."""

from __future__ import annotations

import json
import subprocess
from typing import TYPE_CHECKING

import pytest
import yaml

from aij.catalog import access
from aij.catalog.access import Rule

if TYPE_CHECKING:
    from pathlib import Path


def _git(*args: str) -> None:
    subprocess.run(  # noqa: S603
        ["git", "-c", "user.name=t", "-c", "user.email=t@t", *args],  # noqa: S607
        check=True,
    )


def _ws(tmp_path: Path) -> tuple[Path, Path, Path]:
    home = tmp_path / "home"
    proj = home / "work"
    aij = tmp_path / "aij"
    for d in (proj / "llvm", proj / ".aij" / "rendered" / ".opencode", aij):
        d.mkdir(parents=True)
    return home, proj, aij


def _plan(
    tmp_path: Path,
    team: str = "${PROJ_HOME}: write\n",
    local: str | None = None,
    proj_env: dict[str, object] | None = None,
) -> tuple[access.Plan, Path]:
    home, proj, aij = _ws(tmp_path)
    team_file = tmp_path / "access.yaml"
    team_file.write_text(team)
    local_file = proj / "access.local.yaml"
    if local is not None:
        local_file.write_text(local)
    env = (
        proj_env
        if proj_env is not None
        else {
            "repos": {
                "llvm": {"home": "${PROJ_HOME}/llvm"},
                "jcomp": {"home": "${PROJ_HOME}/jcomp"},
            },
        }
    )
    the_plan = access.plan(
        proj_home=proj,
        aij_home=aij,
        proj_env=env,
        team=team_file,
        local=local_file,
        home=home,
    )
    return the_plan, proj


def _mounts(the_plan: access.Plan) -> dict[str, str]:
    return {r.path: r.mode for r in the_plan.mounts}


def test_default_mounts_workspace_writable_aij_state_hidden(tmp_path: Path) -> None:
    the_plan, proj = _plan(tmp_path)
    mounts = _mounts(the_plan)
    assert mounts[str(proj)] == "write"
    assert mounts[str(proj / ".aij")] == "hide"
    assert mounts[str(proj / ".aij" / "rendered")] == "read"
    assert mounts[str(proj / ".aij" / "rendered" / ".opencode")] == "write"
    assert mounts[str(tmp_path / "aij")] == "read"
    assert str(proj / "llvm") not in mounts  # same mode as the workspace: no mount
    assert the_plan.missing == ()  # inside the writable workspace: nothing to mount
    read_only, proj = _plan(tmp_path / "ro", team="${PROJ_HOME}: read\n")
    assert [r.path for r in read_only.missing] == [str(proj / "jcomp")]


def test_lookup_deepest_rule_decides(tmp_path: Path) -> None:
    nfs = tmp_path / "nfs"
    (nfs / "tools").mkdir(parents=True)
    the_plan, proj = _plan(
        tmp_path, local=f"${{PROJ_HOME}}: read\n{nfs}: read\n{nfs}/tools: write\n"
    )
    assert the_plan.lookup(str(proj / "x")).mode == "read"  # type: ignore[union-attr]
    llvm = the_plan.lookup(str(proj / "llvm" / "src"))
    assert llvm == Rule(str(proj / "llvm"), "write", "repo llvm")
    assert the_plan.lookup(str(nfs / "tools" / "bin")).mode == "write"  # type: ignore[union-attr]
    assert the_plan.lookup("/etc") is None
    assert _mounts(the_plan)[str(proj / "llvm")] == "write"


def test_local_overrides_and_null_drops_team_rule(tmp_path: Path) -> None:
    extra = tmp_path / "extra"
    extra.mkdir()
    the_plan, _ = _plan(
        tmp_path,
        team=f"${{PROJ_HOME}}: write\n{extra}: read\n",
        local=f"{extra}: null\n",
    )
    assert the_plan.lookup(str(extra)) is None


def test_tilde_and_invalid_rules(tmp_path: Path) -> None:
    the_plan, proj = _plan(tmp_path, local="~/work: read\n")
    assert the_plan.lookup(str(proj)).source == "access.local.yaml"  # type: ignore[union-attr]
    with pytest.raises(ValueError, match="not one of"):
        _plan(tmp_path / "a", local="/x: rw\n")
    with pytest.raises(ValueError, match="absolute"):
        _plan(tmp_path / "b", local="relative/x: read\n")


def test_tools_mounted_only_when_on_host(tmp_path: Path) -> None:
    jdk = tmp_path / "nfs" / "jdk"
    jdk.mkdir(parents=True)
    env: dict[str, object] = {"tools": {"boot_jdk": str(jdk), "jtreg": "/opt/jtreg"}}
    the_plan, _ = _plan(tmp_path, proj_env=env)
    assert _mounts(the_plan)[str(jdk)] == "read"
    assert the_plan.lookup("/opt/jtreg") is None


def test_repo_worktrees_are_writable(tmp_path: Path) -> None:
    home, proj, aij = _ws(tmp_path)
    repo = proj / "llvm"
    wt = tmp_path / "elsewhere" / "llvm-wt"
    _git("init", "-q", str(repo))
    _git("-C", str(repo), "commit", "-q", "--allow-empty", "-m", "x")
    _git("-C", str(repo), "worktree", "add", "-q", str(wt))
    team = tmp_path / "access.yaml"
    team.write_text("${PROJ_HOME}: read\n")
    the_plan = access.plan(
        proj_home=proj,
        aij_home=aij,
        proj_env={"repos": {"llvm": {"home": str(repo)}}},
        team=team,
        local=proj / "none.yaml",
        home=home,
    )
    assert _mounts(the_plan)[str(wt)] == "write"


def test_create_missing_dirs_only_for_explicit_workspace_rules(tmp_path: Path) -> None:
    the_plan, proj = _plan(
        tmp_path,
        team="${PROJ_HOME}: read\n",
        local="${PROJ_HOME}/tasks: hide\n${PROJ_HOME}/out: write\n",
    )
    after = access.create_missing_dirs(the_plan, proj)
    assert (proj / "out").is_dir()
    assert not (proj / "tasks").exists()
    assert not (proj / "jcomp").exists()
    assert _mounts(after)[str(proj / "out")] == "write"


def test_apply_to_kube_adds_mounts(tmp_path: Path) -> None:
    kube = tmp_path / "kube.yaml"
    kube.write_text(
        "apiVersion: v1\nkind: Pod\nmetadata: {name: opencode}\n"
        "spec:\n  containers:\n    - name: opencode\n      image: x\n"
    )
    mounts = [
        Rule("/w", "write", "team"),
        Rule("/w/.aij", "hide", "aij"),
        Rule("/n", "read", "t"),
    ]
    access.apply_to_kube(kube, "opencode", "opencode", mounts)
    doc = yaml.safe_load(kube.read_text())
    cont = doc["spec"]["containers"][0]
    assert [(m["mountPath"], m["readOnly"]) for m in cont["volumeMounts"]] == [
        ("/w", False),
        ("/w/.aij", False),
        ("/n", True),
    ]
    assert doc["spec"]["volumes"][1] == {
        "name": "access-1",
        "emptyDir": {"medium": "Memory"},
    }
    assert kube.stat().st_mode & 0o777 == 0o600
    with pytest.raises(ValueError, match="no container"):
        access.apply_to_kube(kube, "other", "opencode", mounts)


def test_set_local_rule_keeps_comments(tmp_path: Path) -> None:
    local = tmp_path / "access.local.yaml"
    access.set_local_rule(local, "/nfs/a", "read")
    assert local.read_text().startswith("# What the agents")
    text = local.read_text() + "# mine\n"
    local.write_text(text)
    access.set_local_rule(local, "/nfs/a", "write")
    access.set_local_rule(local, "/nfs/b", "read")
    access.set_local_rule(local, "/nfs/b", None)
    data = yaml.safe_load(local.read_text())
    assert data == {"/nfs/a": "write"}
    assert "# mine" in local.read_text()


def test_describe_lists_writable_and_readonly(tmp_path: Path) -> None:
    the_plan, proj = _plan(tmp_path)
    note = access.describe(the_plan)
    assert f"- `{proj}`" in note.split("Read-only:")[0]
    assert "aij access <path> write" in note


def test_running_mounts_and_differences() -> None:
    inspect = json.dumps(
        [
            {"Type": "bind", "Destination": "/w", "RW": True},
            {"Type": "bind", "Destination": "/n/", "RW": False},
            {"Type": "tmpfs", "Destination": "/w/.aij"},
            {"Type": "bind", "Destination": "/data", "RW": True},
        ]
    )
    running = access.running_mounts(inspect, ignore=("/data",))
    assert running == {"/w": "write", "/n": "read", "/w/.aij": "hide"}
    planned = access.Plan(
        rules=(),
        mounts=(
            Rule("/w", "read", "t"),
            Rule("/w/.aij", "hide", "aij"),
            Rule("/x", "read", "t"),
        ),
        missing=(),
    )
    assert access.differences(planned, running) == [
        "- read /n",
        "~ /w: write -> read",
        "+ read /x",
    ]
    with pytest.raises(ValueError, match="Expecting"):
        access.running_mounts("not json")


def test_own_mounts_skips_access_mounts(tmp_path: Path) -> None:
    kube = tmp_path / "kube.yaml"
    kube.write_text(
        "apiVersion: v1\nkind: Pod\nmetadata: {name: opencode}\n"
        "spec:\n  containers:\n    - name: opencode\n      image: x\n"
        "      volumeMounts:\n        - {name: data, mountPath: /root/data}\n"
    )
    access.apply_to_kube(kube, "opencode", "opencode", [Rule("/w", "write", "t")])
    assert access.own_mounts(kube, "opencode", "opencode") == {"/root/data"}
    assert access.own_mounts(tmp_path / "none.yaml", "opencode", "opencode") == set()
