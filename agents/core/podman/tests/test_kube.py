from __future__ import annotations

import subprocess
import unittest.mock
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

import pytest

from aij.podman.env import Podman
from aij.podman.kube import (
    ImageBuildSpec,
    build_images,
    changed,
    fingerprints,
    play,
    pod_names,
    render_kube_yaml,
)

if TYPE_CHECKING:
    from pathlib import Path


@dataclass
class _Call:
    """A single recorded podman invocation."""

    cmd: list[str]
    env: dict[str, str] | None
    kwargs: dict[str, object]


@dataclass
class _FakeRunner:
    """Records podman calls; returns configurable return codes in order."""

    returncodes: list[int] = field(default_factory=list[int])
    calls: list[_Call] = field(default_factory=list[_Call])

    def __call__(
        self,
        cmd: list[str],
        env: dict[str, str] | None = None,
        **kwargs: object,
    ) -> subprocess.CompletedProcess[str]:
        self.calls.append(_Call(list(cmd), env, dict(kwargs)))
        rc = self.returncodes.pop(0) if self.returncodes else 0
        return subprocess.CompletedProcess(
            args=cmd, returncode=rc, stdout="", stderr=""
        )


def _podman(tmp_path: Path, runner: _FakeRunner) -> Podman:
    return Podman(aij_home=tmp_path, runner=runner)


def test_render_substitutes_proj_home(tmp_path: Path) -> None:
    m1 = tmp_path / "pod.yaml"
    m1.write_text(
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: app\n"
        "spec:\n  volumes:\n    - name: home\n      hostPath:\n"
        "        path: ${PROJ_HOME}\n"
    )
    m2 = tmp_path / "pod2.yaml"
    m2.write_text(
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: x\n"
        "spec:\n  volumes:\n    - name: home\n      hostPath:\n"
        "        path: $PROJ_HOME\n"
    )
    out = tmp_path / "rendered" / "kube.yaml"

    render_kube_yaml([m1, m2], tmp_path, out)

    text = out.read_text()
    assert str(tmp_path) in text
    assert "${PROJ_HOME}" not in text
    assert "$PROJ_HOME" not in text
    doc1 = (
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: app\n"
        "spec:\n  volumes:\n    - name: home\n      hostPath:\n"
        f"        path: {tmp_path}"
    )
    doc2 = (
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: x\n"
        "spec:\n  volumes:\n    - name: home\n      hostPath:\n"
        f"        path: {tmp_path}"
    )
    assert text == doc1 + "\n---\n" + doc2 + "\n"


def test_render_strips_leading_separators_and_joins(
    tmp_path: Path,
) -> None:
    m1 = tmp_path / "a.yaml"
    m1.write_text("---\nkind: ConfigMap\nmetadata:\n  name: a\n")
    m2 = tmp_path / "b.yaml"
    m2.write_text("kind: Pod\nmetadata:\n  name: b\n")
    out = tmp_path / "kube.yaml"

    render_kube_yaml([m1, m2], tmp_path, out)

    text = out.read_text()
    assert text.startswith("kind: ConfigMap")
    assert "\n---\nkind: Pod\n" in text


def test_build_images_invokes_podman_build(tmp_path: Path) -> None:
    runner = _FakeRunner()
    podman = _podman(tmp_path, runner)
    ctx = tmp_path / "image_app"
    ctx.mkdir()
    (ctx / "Containerfile").write_text("FROM ubuntu\n")

    build_images(podman, [ImageBuildSpec("localhost/app", ctx)])

    assert len(runner.calls) == 1
    args = runner.calls[0].cmd[1:]
    assert args == ["build", "-t", "localhost/app", str(ctx)]


def test_build_images_raises_on_failure(tmp_path: Path) -> None:
    runner = _FakeRunner(returncodes=[1])
    podman = _podman(tmp_path, runner)
    ctx = tmp_path / "image_app"
    ctx.mkdir()
    (ctx / "Containerfile").write_text("FROM ubuntu\n")

    with pytest.raises(RuntimeError, match="build failed"):
        build_images(podman, [ImageBuildSpec("localhost/app", ctx)])


def test_play_creates_network_when_missing(tmp_path: Path) -> None:
    runner = _FakeRunner(returncodes=[1, 0, 0])
    podman = _podman(tmp_path, runner)
    kube = tmp_path / "kube.yaml"
    kube.write_text("kind: Pod\n")

    play(podman, kube)

    cmds = [c.cmd[1:] for c in runner.calls]
    assert cmds[0] == ["network", "exists", "aij"]
    assert cmds[1] == ["network", "create", "aij"]
    assert cmds[2] == ["kube", "play", "--replace", "--network", "aij", str(kube)]


def test_play_skips_create_when_network_exists(tmp_path: Path) -> None:
    runner = _FakeRunner(returncodes=[0, 0])
    podman = _podman(tmp_path, runner)
    kube = tmp_path / "kube.yaml"
    kube.write_text("kind: Pod\n")

    play(podman, kube)

    cmds = [c.cmd[1:] for c in runner.calls]
    assert cmds == [
        ["network", "exists", "aij"],
        ["kube", "play", "--replace", "--network", "aij", str(kube)],
    ]


def test_play_raises_on_kube_play_failure(tmp_path: Path) -> None:
    runner = _FakeRunner(returncodes=[0, 1])
    podman = _podman(tmp_path, runner)
    kube = tmp_path / "kube.yaml"
    kube.write_text("kind: Pod\n")

    with pytest.raises(RuntimeError, match="kube play failed"):
        play(podman, kube)


def test_render_substitutes_env_and_is_private(tmp_path: Path) -> None:
    manifest = tmp_path / "pod.yaml"
    manifest.write_text("a: ${KEY}\nb: ${OTHER}\n")
    out = tmp_path / "out" / "kube.yaml"

    render_kube_yaml([manifest], tmp_path, out, {"KEY": "v1"})

    assert out.read_text() == "a: v1\nb: ${OTHER}\n"
    assert out.stat().st_mode & 0o777 == 0o600


def test_pod_names_reads_pods_only(tmp_path: Path) -> None:
    kube = tmp_path / "kube.yaml"
    kube.write_text(
        "apiVersion: v1\nkind: Pod\nmetadata:\n  labels:\n    a: b\n  name: one\n"
        "---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cfg\n"
        "---\nmetadata:\n  name: two\nkind: Pod\n"
        "---\n{kind: Pod, metadata: {labels: {name: other}, name: three}}\n"
    )
    assert pod_names(kube) == ["one", "two", "three"]


def test_fingerprints_follow_symlinks_and_skip_caches(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.md").write_text("a")
    (src / "__pycache__").mkdir()
    (src / "__pycache__" / "x.pyc").write_text("1")
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "link").symlink_to(src)
    other = tmp_path / "other"
    other.mkdir()
    (other / "b.md").write_text("b")
    podman = Podman(aij_home=tmp_path, runner=unittest.mock.Mock())
    inputs = {"tree": tree, "other": other}
    first = fingerprints(podman, inputs, [])
    (src / "__pycache__" / "x.pyc").write_text("2")
    assert fingerprints(podman, inputs, []) == first
    (src / "a.md").write_text("changed")
    assert changed(first, fingerprints(podman, inputs, [])) == ["tree"]


def test_changed_reports_added_and_removed() -> None:
    assert changed({"a": "1", "b": "2"}, {"b": "2", "c": "3"}) == ["a", "c"]
