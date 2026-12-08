from __future__ import annotations

import os
import subprocess
import tarfile
import unittest.mock
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from aij.podman import fetch
from aij.podman.env import CheckResult, Podman, Runner

if TYPE_CHECKING:
    from collections.abc import Callable


def _write_stub_podman(prefix: Path, version: str) -> None:
    """Write an executable podman stub at prefix/bin/podman that prints a version."""
    binary = prefix / "bin" / "podman"
    binary.parent.mkdir(parents=True, exist_ok=True)
    binary.write_text(f"#!/bin/sh\necho 'podman version {version}'\n")
    binary.chmod(0o755)


def _write_share_configs(prefix: Path) -> None:
    """Create share/containers config files that render_configs copies from."""
    share = prefix / "share" / "containers"
    share.mkdir(parents=True, exist_ok=True)
    for name in ("seccomp.json", "registries.conf", "policy.json"):
        (share / name).write_text("{}")


def _make_tarball(tarball: Path, version: str, staging: Path) -> None:
    """Build a real tarball containing podman/bin/podman (a stub script)."""
    _write_stub_podman(staging, version)
    _write_share_configs(staging)
    tarball.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(tarball, "w:gz") as tf:
        tf.add(staging, arcname="podman")


def _fake_runner(captured: dict[str, object]) -> Runner:
    """Return a subprocess.run-compatible runner that records the call."""

    def run(
        cmd: list[str],
        env: dict[str, str] | None = None,
        **kwargs: object,
    ) -> subprocess.CompletedProcess[str]:
        captured["cmd"] = cmd
        captured["env"] = env
        captured["kwargs"] = kwargs
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

    return run


def _mock_check_host_ok(monkeypatch: pytest.MonkeyPatch) -> None:
    """Mock ``Podman.check_host`` to return all-passing results."""

    def _all_ok(_self: Podman) -> list[CheckResult]:
        return [CheckResult(label="mocked", ok=True, detail="ok")]

    monkeypatch.setattr(Podman, "check_host", _all_ok)


def _mock_no_firewall(monkeypatch: pytest.MonkeyPatch) -> None:
    """Hide iptables and nft from PATH and the sbin dirs."""
    real_which = __import__("shutil").which

    def _which(cmd: str, /, *_a: object, **_kw: object) -> str | None:
        if cmd in ("iptables", "nft"):
            return None
        return real_which(cmd)

    monkeypatch.setattr("shutil.which", _which)
    monkeypatch.setattr("aij.podman.env._SBIN_DIRS", ())


# ---------------------------------------------------------------------------
# Env overlay tests.
# ---------------------------------------------------------------------------


def test_env_overlay_paths(tmp_path: Path) -> None:
    podman = Podman(aij_home=tmp_path, version="5.8.4", latest="5.8.4")
    env = podman.env_overlay()
    prefix = tmp_path / ".local/podman"
    etc = prefix / "etc/containers"
    assert env["XDG_RUNTIME_DIR"] == str(podman.runtime_dir)
    assert env["XDG_CONFIG_HOME"] == str(prefix / "etc")
    assert env["CONTAINERS_CONF"] == str(etc / "containers.conf")
    assert env["CONTAINERS_STORAGE_CONF"] == str(etc / "storage.conf")
    assert env["CONTAINERS_REGISTRIES_CONF"] == str(etc / "registries.conf")
    assert "CONTAINERS_POLICY_CONF" not in env
    assert "CONTAINERS_SECCOMP_CONF" not in env
    assert "LD_LIBRARY_PATH" not in env
    path_parts = env["PATH"].split(":")
    assert str(prefix / "bin") in path_parts


def test_env_overlay_policy_under_prefix(tmp_path: Path) -> None:
    podman = Podman(aij_home=tmp_path, version="5.8.4", latest="5.8.4")
    prefix = tmp_path / ".local/podman"
    share = prefix / "share" / "containers"
    share.mkdir(parents=True)
    (share / "policy.json").write_text(
        '{"default": [{"type": "insecureAcceptAnything"}]}'
    )

    podman.render_configs()

    assert (prefix / "etc/containers/policy.json").is_file()
    env = podman.env_overlay()
    assert env["XDG_CONFIG_HOME"] == str(prefix / "etc")


# ---------------------------------------------------------------------------
# render_configs tests.
# ---------------------------------------------------------------------------


def test_render_configs_writes_paths_and_sections(tmp_path: Path) -> None:
    podman = Podman(aij_home=tmp_path)
    prefix = tmp_path / ".local/podman"
    share = prefix / "share" / "containers"
    share.mkdir(parents=True)
    for name in ("seccomp.json", "registries.conf", "policy.json"):
        (share / name).write_text("content")

    podman.render_configs()

    etc = prefix / "etc/containers"
    storage = (etc / "storage.conf").read_text()
    assert "[storage]" in storage
    assert 'driver = "overlay"' in storage
    assert f'graphroot = "{prefix}/data/storage"' in storage
    assert "[storage.options.overlay]" in storage
    assert f'mount_program = "{prefix}/bin/fuse-overlayfs"' in storage
    assert f"{podman.runtime_dir}/runroot" in storage

    containers = (etc / "containers.conf").read_text()
    assert "[engine]" in containers
    assert f'conmon_path = ["{prefix}/lib/podman/conmon"]' in containers
    assert f'runtime = "{prefix}/bin/crun"' in containers
    assert 'init_path = ""' in containers
    assert f'helper_binaries_dir = ["{prefix}/lib/podman/"]' in containers
    assert 'events_logger = "file"' in containers
    assert 'cgroup_manager = "cgroupfs"' in containers
    assert "[network]" in containers
    assert 'network_backend = "netavark"' in containers
    assert "[containers]" in containers
    assert f'seccomp_profile = "{prefix}/etc/containers/seccomp.json"' in containers
    assert "cni_plugin_dirs" not in containers
    assert "network_cmd_path" not in containers

    for name in ("seccomp.json", "registries.conf", "policy.json"):
        assert (etc / name).read_text() == "content"


def test_render_configs_writes_policy_to_home(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()
    podman = Podman(aij_home=tmp_path)
    prefix = tmp_path / ".local/podman"
    share = prefix / "share" / "containers"
    share.mkdir(parents=True)
    (share / "policy.json").write_text(
        '{"default": [{"type": "insecureAcceptAnything"}]}'
    )

    podman.render_configs()

    home_policy = tmp_path / "home" / ".config" / "containers" / "policy.json"
    assert home_policy.is_file()
    assert (
        home_policy.read_text() == '{"default": [{"type": "insecureAcceptAnything"}]}'
    )


def test_render_configs_is_idempotent(tmp_path: Path) -> None:
    podman = Podman(aij_home=tmp_path)
    prefix = tmp_path / ".local/podman"
    podman.render_configs()
    storage1 = (prefix / "etc/containers/storage.conf").read_text()
    containers1 = (prefix / "etc/containers/containers.conf").read_text()
    podman.render_configs()
    assert (prefix / "etc/containers/storage.conf").read_text() == storage1
    assert (prefix / "etc/containers/containers.conf").read_text() == containers1


# ---------------------------------------------------------------------------
# cmd tests.
# ---------------------------------------------------------------------------


def test_cmd_invokes_binary_with_overlay(tmp_path: Path) -> None:
    captured: dict[str, object] = {}
    podman = Podman(aij_home=tmp_path, runner=_fake_runner(captured))

    podman.cmd("ps", "-a")

    cmd = captured["cmd"]
    assert isinstance(cmd, list)
    assert cmd[0] == str(tmp_path / ".local/podman/bin/podman")
    assert cmd[1:] == ["ps", "-a"]
    env = captured["env"]
    assert isinstance(env, dict)
    assert env["XDG_RUNTIME_DIR"] == str(podman.runtime_dir)
    assert "CONTAINERS_CONF" in env
    kwargs = captured["kwargs"]
    assert isinstance(kwargs, dict)
    assert kwargs["text"] is True


def test_cmd_propagates_capture_output(tmp_path: Path) -> None:
    captured: dict[str, object] = {}
    podman = Podman(aij_home=tmp_path, runner=_fake_runner(captured))

    podman.cmd("--version", capture_output=True)

    kwargs = captured["kwargs"]
    assert isinstance(kwargs, dict)
    assert kwargs["capture_output"] is True


# ---------------------------------------------------------------------------
# ensure tests.
# ---------------------------------------------------------------------------


def test_ensure_extracts_and_verifies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _mock_check_host_ok(monkeypatch)
    share = tmp_path / "share"
    staging = tmp_path / "staging/podman"
    tarball = share / "5.8.4" / "podman-5.8.4-amd64.tar.gz"
    _make_tarball(tarball, "5.8.4", staging)
    podman = Podman(
        aij_home=tmp_path,
        bin_dir=share,
        version="5.8.4",
        latest="5.8.4",
    )

    result = podman.ensure()

    assert result == tmp_path / ".local/podman"
    assert podman.bin.is_file()
    assert (podman.prefix / "etc/containers/storage.conf").is_file()
    assert podman.installed_version() == "5.8.4"


def test_ensure_reinstalls_on_version_mismatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _mock_check_host_ok(monkeypatch)
    share = tmp_path / "share"
    staging = tmp_path / "staging/podman"
    tarball = share / "5.8.4" / "podman-5.8.4-amd64.tar.gz"
    _make_tarball(tarball, "5.8.4", staging)
    podman = Podman(aij_home=tmp_path, bin_dir=share, version="5.8.4", latest="5.8.4")
    _write_stub_podman(podman.prefix, "4.0.0")
    assert podman.installed_version() == "4.0.0"

    podman.ensure()

    assert podman.installed_version() == "5.8.4"


def test_ensure_skips_extract_when_correct(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _mock_check_host_ok(monkeypatch)
    podman = Podman(
        aij_home=tmp_path,
        bin_dir=tmp_path / "nonexistent-share",
        version="5.8.4",
        latest="5.8.4",
    )
    _write_stub_podman(podman.prefix, "5.8.4")

    result = podman.ensure()

    assert result == podman.prefix
    assert podman.installed_version() == "5.8.4"
    assert not (tmp_path / "nonexistent-share").exists()
    assert (podman.prefix / "etc/containers/storage.conf").is_file()
    assert (podman.prefix / "etc/containers/containers.conf").is_file()


# ---------------------------------------------------------------------------
# check tests.
# ---------------------------------------------------------------------------


def test_check_true_when_correct(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _mock_check_host_ok(monkeypatch)
    podman = Podman(aij_home=tmp_path, version="5.8.4", latest="5.8.4")
    _write_stub_podman(podman.prefix, "5.8.4")
    _write_share_configs(podman.prefix)
    podman.render_configs()

    assert podman.check() is True


def test_check_false_on_version_mismatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _mock_check_host_ok(monkeypatch)
    podman = Podman(aij_home=tmp_path, version="5.8.4", latest="5.8.4")
    _write_stub_podman(podman.prefix, "4.0.0")
    _write_share_configs(podman.prefix)
    podman.render_configs()

    assert podman.check() is False


def test_check_false_when_binary_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _mock_check_host_ok(monkeypatch)
    podman = Podman(aij_home=tmp_path, version="5.8.4", latest="5.8.4")
    podman.render_configs()

    assert podman.check() is False


def test_check_false_when_configs_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _mock_check_host_ok(monkeypatch)
    podman = Podman(aij_home=tmp_path, version="5.8.4", latest="5.8.4")
    _write_stub_podman(podman.prefix, "5.8.4")

    assert podman.check() is False


def test_check_false_when_share_config_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _mock_check_host_ok(monkeypatch)
    podman = Podman(aij_home=tmp_path, version="5.8.4", latest="5.8.4")
    _write_stub_podman(podman.prefix, "5.8.4")
    _write_share_configs(podman.prefix)
    podman.render_configs()
    (podman.prefix / "etc/containers/seccomp.json").unlink()

    assert podman.check() is False


def test_check_false_on_host_prereq_error(tmp_path: Path) -> None:
    podman = Podman(aij_home=tmp_path, version="5.8.4", latest="5.8.4")
    _write_stub_podman(podman.prefix, "5.8.4")
    _write_share_configs(podman.prefix)
    podman.render_configs()

    with unittest.mock.patch.object(
        Podman,
        "check_host",
        return_value=[CheckResult(label="newuidmap", ok=False, detail="not found")],
    ):
        assert podman.check() is False


# ---------------------------------------------------------------------------
# check_host tests.
# ---------------------------------------------------------------------------


def test_check_host_returns_list(tmp_path: Path) -> None:
    podman = Podman(aij_home=tmp_path)
    results = podman.check_host()
    assert isinstance(results, list)
    assert all(isinstance(r, CheckResult) for r in results)


def test_check_host_firewall_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _mock_no_firewall(monkeypatch)
    podman = Podman(aij_home=tmp_path)
    results = podman.check_host()
    fw = [r for r in results if r.label == "firewall"]
    assert len(fw) == 1
    assert not fw[0].ok
    assert fw[0].severity == "error"


def test_check_host_firewall_present_iptables(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_which = __import__("shutil").which

    def _which(cmd: str, /, *_a: object, **_kw: object) -> str | None:
        if cmd == "iptables":
            return "/usr/sbin/iptables"
        return real_which(cmd)

    monkeypatch.setattr("shutil.which", _which)
    podman = Podman(aij_home=tmp_path)
    results = podman.check_host()
    fw = [r for r in results if r.label == "firewall"]
    assert len(fw) == 1
    assert fw[0].ok
    assert "iptables" in fw[0].detail


def test_check_host_newuidmap_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:

    def _which(_cmd: str, _path: str | None = None) -> str | None:
        return None

    monkeypatch.setattr("shutil.which", _which)
    podman = Podman(aij_home=tmp_path)
    results = podman.check_host()
    newuid = [r for r in results if r.label == "newuidmap"]
    assert len(newuid) == 1
    assert not newuid[0].ok
    assert newuid[0].severity == "error"


def test_runtime_dir_follows_xdg_runtime_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path / "rt"))
    assert Podman(aij_home=tmp_path).runtime_dir == tmp_path / "rt" / "aij"
    monkeypatch.delenv("XDG_RUNTIME_DIR")
    runtime_dir = Podman(aij_home=tmp_path).runtime_dir
    assert str(runtime_dir) == f"/run/user/{os.getuid()}/aij"


def test_env_overlay_path_includes_sbin(tmp_path: Path) -> None:
    env = Podman(aij_home=tmp_path).env_overlay()
    assert "/usr/sbin" in env["PATH"].split(":")


# ---------------------------------------------------------------------------
# Host setup (one confirmation, one sudo run).
# ---------------------------------------------------------------------------


def _fake_check(results: list[CheckResult]) -> Callable[[Podman], list[CheckResult]]:
    def _check(_self: Podman) -> list[CheckResult]:
        return results

    return _check


def test_setup_host_nothing_to_fix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(Podman, "check_host", _fake_check([]))
    calls: list[object] = []
    podman = Podman(aij_home=tmp_path, runner=unittest.mock.Mock())
    assert podman.setup_host(lambda q: calls.append(q) or True)
    assert calls == []


def test_setup_host_declined_runs_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    failed = CheckResult(label="x", ok=False, detail="d", fix=("apt-get install -y x",))
    monkeypatch.setattr(Podman, "check_host", _fake_check([failed]))
    runner = unittest.mock.Mock()
    podman = Podman(aij_home=tmp_path, runner=runner)
    assert not podman.setup_host(lambda _q: False)
    runner.assert_not_called()


def test_setup_host_runs_all_fixes_in_one_sudo(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pending = [
        CheckResult(
            label="a", ok=False, detail="d", fix=("apt-get install -y uidmap",)
        ),
        CheckResult(
            label="b", ok=False, detail="d", fix=("apt-get install -y uidmap",)
        ),
        CheckResult(
            label="c", ok=False, detail="d", fix=("apt-get install -y iptables",)
        ),
    ]
    state = {"fixed": False}

    def _check(_self: Podman) -> list[CheckResult]:
        return [] if state["fixed"] else pending

    def _run(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        state["fixed"] = True
        return subprocess.CompletedProcess(cmd, 0, "", "")

    runner = unittest.mock.Mock(side_effect=_run)
    monkeypatch.setattr(Podman, "check_host", _check)
    podman = Podman(aij_home=tmp_path, runner=runner)
    assert podman.setup_host(lambda _q: True)
    runner.assert_called_once()
    cmd = runner.call_args.args[0]
    assert cmd[:3] == ["sudo", "sh", "-c"]
    assert cmd[3].count("apt-get install -y uidmap") == 1
    assert "apt-get install -y iptables" in cmd[3]


def test_setup_host_unknown_fix_fails_without_asking(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    failed = CheckResult(label="x", ok=False, detail="d")
    monkeypatch.setattr(Podman, "check_host", _fake_check([failed]))
    asked: list[str] = []
    podman = Podman(aij_home=tmp_path, runner=unittest.mock.Mock())
    assert not podman.setup_host(lambda q: asked.append(q) or True)
    assert asked == []


def test_apparmor_profile_required_when_restricted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    flag = tmp_path / "restrict"
    flag.write_text("1\n")
    monkeypatch.setattr("aij.podman.env._APPARMOR_USERNS", flag)
    monkeypatch.setattr("aij.podman.env._APPARMOR_DIR", tmp_path / "apparmor.d")
    podman = Podman(aij_home=tmp_path)
    results = [r for r in podman.check_host() if r.label == "apparmor"]
    assert len(results) == 1
    assert not results[0].ok
    assert str(podman.bin) in results[0].fix[0]
    assert results[0].fix[1].startswith("apparmor_parser -r ")

    (tmp_path / "apparmor.d").mkdir()
    podman.apparmor_profile.write_text(f"profile x {podman.bin} {{}}\n")
    results = [r for r in podman.check_host() if r.label == "apparmor"]
    assert results[0].ok


def test_apparmor_not_checked_when_unrestricted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    flag = tmp_path / "restrict"
    flag.write_text("0\n")
    monkeypatch.setattr("aij.podman.env._APPARMOR_USERNS", flag)
    results = Podman(aij_home=tmp_path).check_host()
    assert [r for r in results if r.label == "apparmor"] == []


def test_install_upstream_layout(tmp_path: Path) -> None:
    src = tmp_path / "src" / "podman-linux-amd64"
    for rel in (
        "usr/local/bin/podman",
        "usr/local/lib/podman/conmon",
        "etc/containers/policy.json",
        "usr/local/share/zsh/site-functions/_podman",
    ):
        (src / rel).parent.mkdir(parents=True, exist_ok=True)
        (src / rel).write_text(rel)
    tarball = tmp_path / "up.tar.gz"
    with tarfile.open(tarball, "w:gz") as tf:
        tf.add(src, arcname="podman-linux-amd64")
    prefix = tmp_path / "home" / "podman"
    prefix.parent.mkdir()
    fetch.install_upstream(tarball, prefix)
    assert (prefix / "bin/podman").read_text() == "usr/local/bin/podman"
    assert (prefix / "lib/podman/conmon").is_file()
    assert (prefix / "share/containers/policy.json").is_file()
    assert not (prefix / "share/zsh").exists()


def test_download_rejects_unpinned_version(tmp_path: Path) -> None:
    with pytest.raises(RuntimeError, match="no pinned checksum"):
        fetch.download("0.0.0", tmp_path)


@pytest.mark.parametrize("flag", [0, 1])
def test_host_check_identifies_restricted_launcher(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, flag: int
) -> None:
    monkeypatch.setattr("os.geteuid", lambda: 1000)
    with unittest.mock.patch.object(
        Path, "read_text", return_value=f"NoNewPrivs:\t{flag}\nCapEff:\t0000\n"
    ):
        failures = [
            r
            for r in Podman(aij_home=tmp_path).check_host()
            if r.label == "rootless UID/GID mapping"
        ]
    assert bool(failures) == bool(flag)
    if failures:
        assert not failures[0].ok and "host terminal" in failures[0].detail
