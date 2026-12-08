from __future__ import annotations

import json
import logging
import multiprocessing
import os
import tarfile
from dataclasses import dataclass
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from aij.cli import app
from aij.core.logging import StdoutHandler
from aij.podman.env import CheckResult, Podman

runner = CliRunner()

_COMMANDS = ["checkout"]

_PODMAN_STUB = """\
#!/bin/sh
case "$1" in
  --version) echo "podman version 5.8.4"; exit 0 ;;
esac
printf '%s\\n' "$*" >> "$AIJ_HOME/.local/podman-calls.log"
case "$*" in *Mounts*) echo "${FAKE_MOUNTS:-[]}"; exit 0 ;; esac
case "$*" in *ExecIDs*) echo "${FAKE_EXECS:-0}"; exit 0 ;; esac
case "$*" in "container inspect --format {{.Id}}"*) echo container-id; exit 0 ;; esac
if [ "$1" = container ]; then echo "${FAKE_OPENCODE_RUNNING:-true}"; exit 0; fi
if [ "$1 $2" = "kube play" ] && [ -n "$FAKE_PLAY_FAIL" ]; then exit 1; fi
if [ "$1" = kube ] && [ -n "$FAKE_POD_STATE_FILE" ]; then
  rm -f "$FAKE_POD_STATE_FILE"
fi
if [ "$1" = pod ]; then
  if [ -n "$FAKE_INSPECT_ERROR" ]; then exit 125; fi
  if [ "$2" = rm ] && [ -n "$FAKE_RM_FAIL" ]; then exit 1; fi
  if [ -n "$FAKE_POD_MISSING" ]; then exit 1; fi
  if [ -f "${FAKE_POD_STATE_FILE:-/nonexistent}" ]; then cat "$FAKE_POD_STATE_FILE"
  else echo "${FAKE_POD_STATE:-Running}"; fi
  exit 0
fi
if [ "$1" = image ]; then echo "sha256:fake"; exit 0; fi
exit "${FAKE_PODMAN_EXIT:-0}"
"""


@dataclass(frozen=True)
class FakePodman:
    """Handle to a fake podman environment for CLI tests."""

    aij_home: Path
    proj_home: Path
    calls_log: Path

    def calls(self) -> list[str]:
        """Return the forwarded-args lines written by the stub podman."""
        if not self.calls_log.is_file():
            return []
        return [line for line in self.calls_log.read_text().splitlines() if line]


def _build_fake_tarball(proj_home: Path) -> Path:
    staging = proj_home / "staging" / "podman"
    bin_dir = staging / "bin"
    bin_dir.mkdir(parents=True)
    (bin_dir / "podman").write_text(_PODMAN_STUB)
    (bin_dir / "podman").chmod(0o755)
    containers = staging / "share" / "containers"
    containers.mkdir(parents=True)
    for name in ("seccomp.json", "registries.conf", "policy.json"):
        (containers / name).write_text("{}")
    share = proj_home / "share"
    tarball = share / "5.8.4" / "podman-5.8.4-amd64.tar.gz"
    tarball.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(tarball, "w:gz") as tf:
        tf.add(staging, arcname="podman")
    return share


@pytest.fixture
def fake_podman(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> FakePodman:
    """Configure env so the CLI's ``Podman()`` extracts the fake tarball."""
    aij_home = tmp_path / "aij"
    proj_home = tmp_path / "proj"
    aij_home.mkdir()
    proj_home.mkdir()
    monkeypatch.setenv("AIJ_HOME", str(aij_home))
    monkeypatch.setenv("PROJ_HOME", str(proj_home))
    monkeypatch.setenv("PODMAN_VERSION", "5.8.4")
    monkeypatch.setenv("PODMAN_LATEST", "5.8.4")
    share = _build_fake_tarball(tmp_path)
    monkeypatch.setenv("PODMAN_BIN_DIR", str(share))

    def _no_host_errors(_self: Podman) -> list[CheckResult]:
        return [CheckResult(label="mocked", ok=True, detail="ok")]

    monkeypatch.setattr("aij.cli._api_get", _idle_api)
    monkeypatch.setattr(Podman, "check_host", _no_host_errors)
    return FakePodman(
        aij_home=aij_home,
        proj_home=proj_home,
        calls_log=aij_home / ".local" / "podman-calls.log",
    )


@pytest.mark.parametrize("command", _COMMANDS)
def test_command_stub_exits_1_with_message(command: str) -> None:
    result = runner.invoke(app, [command])
    assert result.exit_code == 1
    assert "not implemented yet" in result.stdout
    assert "\u274c" in result.stdout


def test_up_accepts_profile_argument(fake_podman: FakePodman) -> None:
    _build_up_catalog(fake_podman.aij_home)
    result = runner.invoke(app, ["up", "proj"])

    assert result.exit_code == 0


def test_opencode_without_args_opens_tui_on_pod_server(
    fake_podman: FakePodman,
) -> None:
    result = runner.invoke(app, ["opencode"])
    assert result.exit_code == 0
    home = fake_podman.proj_home
    assert fake_podman.calls()[-1] == (
        f"exec -i -w {home} container-id opencode --server http://127.0.0.1:4096"
    )


def test_opencode_forwards_extra_args(fake_podman: FakePodman) -> None:
    result = runner.invoke(app, ["opencode", "run", "--agent", "taskmaster", "hi"])
    assert result.exit_code == 0
    assert fake_podman.calls()[-1].endswith(
        "container-id opencode run --agent taskmaster hi"
    )


@pytest.mark.parametrize(
    ("args", "tail"),
    [
        (["--continue"], "opencode --server http://127.0.0.1:4096 --continue"),
        (["-s", "ses_1"], "opencode --server http://127.0.0.1:4096 -s ses_1"),
        (["--standalone", "-c"], "opencode --standalone -c"),
        (["--server", "http://x", "-c"], "opencode --server http://x -c"),
        (["session", "list"], "opencode session list"),
    ],
)
def test_opencode_adds_the_server_to_flags_only(
    fake_podman: FakePodman, args: list[str], tail: str
) -> None:
    result = runner.invoke(app, ["opencode", *args])
    assert result.exit_code == 0
    assert fake_podman.calls()[-1].endswith(f"opencode-opencode {tail}")


def test_opencode_starts_pods_when_not_running(
    fake_podman: FakePodman, monkeypatch: pytest.MonkeyPatch
) -> None:
    _build_up_catalog(fake_podman.aij_home)
    monkeypatch.setenv("FAKE_OPENCODE_RUNNING", "false")
    monkeypatch.setattr("aij.cli._wait_for_server", lambda: True)
    result = runner.invoke(app, ["opencode"])
    assert result.exit_code == 0
    calls = fake_podman.calls()
    assert any(c.startswith("kube play") for c in calls)
    assert calls[-1].endswith("container-id opencode --server http://127.0.0.1:4096")


def test_opencode_running_skips_up(fake_podman: FakePodman) -> None:
    result = runner.invoke(app, ["opencode"])
    assert result.exit_code == 0
    assert not any(c.startswith("kube play") for c in fake_podman.calls())


def test_up_does_not_open_tui(
    fake_podman: FakePodman, monkeypatch: pytest.MonkeyPatch
) -> None:
    _build_up_catalog(fake_podman.aij_home)
    monkeypatch.setattr("aij.cli._wait_for_server", lambda: True)
    result = runner.invoke(app, ["up"])
    assert result.exit_code == 0
    assert not any(c.startswith("exec") for c in fake_podman.calls())


def _plays(fake_podman: FakePodman) -> int:
    return sum(c.startswith("kube play") for c in fake_podman.calls())


def test_up_unchanged_does_not_restart(
    fake_podman: FakePodman, monkeypatch: pytest.MonkeyPatch
) -> None:
    _build_up_catalog(fake_podman.aij_home)
    monkeypatch.setattr("aij.cli._wait_for_server", lambda: True)
    assert runner.invoke(app, ["up"]).exit_code == 0
    assert runner.invoke(app, ["up"]).exit_code == 0
    assert _plays(fake_podman) == 1


def test_up_restarts_when_a_component_changes(
    fake_podman: FakePodman, monkeypatch: pytest.MonkeyPatch
) -> None:
    _build_up_catalog(fake_podman.aij_home)
    monkeypatch.setattr("aij.cli._wait_for_server", lambda: True)
    assert runner.invoke(app, ["up"]).exit_code == 0
    agent = fake_podman.aij_home / "components" / "agent_cod" / "agent.md"
    agent.write_text(agent.read_text() + "changed\n")
    assert runner.invoke(app, ["up"]).exit_code == 0
    assert _plays(fake_podman) == 2


def test_up_restarts_when_pods_are_not_running(
    fake_podman: FakePodman, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _build_up_catalog(fake_podman.aij_home)
    monkeypatch.setattr("aij.cli._wait_for_server", lambda: True)
    assert runner.invoke(app, ["up"]).exit_code == 0
    state = tmp_path / "pod-state"
    state.write_text("Exited\n")
    monkeypatch.setenv("FAKE_POD_STATE_FILE", str(state))
    result = runner.invoke(app, ["up"])
    assert result.exit_code == 0
    assert "not running: app Exited" in result.stdout
    assert "(re)started" in result.stdout
    assert _plays(fake_podman) == 2


def test_up_unchanged_says_so(
    fake_podman: FakePodman, monkeypatch: pytest.MonkeyPatch
) -> None:
    _build_up_catalog(fake_podman.aij_home)
    monkeypatch.setattr("aij.cli._wait_for_server", lambda: True)
    first = runner.invoke(app, ["up"])
    assert "first start" in first.stdout
    second = runner.invoke(app, ["up"])
    assert "unchanged since" in second.stdout


def test_up_reports_what_changed(
    fake_podman: FakePodman, monkeypatch: pytest.MonkeyPatch
) -> None:
    _build_up_catalog(fake_podman.aij_home)
    monkeypatch.setattr("aij.cli._wait_for_server", lambda: True)
    runner.invoke(app, ["up"])
    agent = fake_podman.aij_home / "components" / "agent_cod" / "agent.md"
    agent.write_text("changed\n")
    result = runner.invoke(app, ["up"])
    assert "changed: agent_cod" in result.stdout


def test_up_force_restarts_unchanged(
    fake_podman: FakePodman, monkeypatch: pytest.MonkeyPatch
) -> None:
    _build_up_catalog(fake_podman.aij_home)
    monkeypatch.setattr("aij.cli._wait_for_server", lambda: True)
    runner.invoke(app, ["up"])
    result = runner.invoke(app, ["up", "--force"])
    assert result.exit_code == 0
    assert "forced" in result.stdout
    assert _plays(fake_podman) == 2


def test_up_fails_when_pods_stay_down(
    fake_podman: FakePodman, monkeypatch: pytest.MonkeyPatch
) -> None:
    _build_up_catalog(fake_podman.aij_home)
    monkeypatch.setattr("aij.cli._wait_for_server", lambda: True)
    monkeypatch.setenv("FAKE_POD_STATE", "Exited")
    result = runner.invoke(app, ["up"])
    assert result.exit_code == 1
    assert "pod start failed: not running: app Exited" in result.stdout
    assert "aij podman logs opencode-opencode" in result.stdout


def test_up_fails_when_server_does_not_answer(
    fake_podman: FakePodman, monkeypatch: pytest.MonkeyPatch
) -> None:
    _build_up_catalog(fake_podman.aij_home)
    monkeypatch.setattr("aij.cli._wait_for_server", lambda: False)
    monkeypatch.setenv("FAKE_OPENCODE_RUNNING", "false")
    result = runner.invoke(app, ["opencode"])
    assert result.exit_code == 1
    assert "opencode server failed: no answer" in result.stdout
    assert not any(c.startswith("exec") for c in fake_podman.calls())


def test_up_fails_on_build_error(
    fake_podman: FakePodman, monkeypatch: pytest.MonkeyPatch
) -> None:
    _build_up_catalog(fake_podman.aij_home)
    monkeypatch.setenv("FAKE_PODMAN_EXIT", "3")
    result = runner.invoke(app, ["up"])
    assert result.exit_code == 1
    assert "image build failed" in result.stdout


def test_no_args_shows_help() -> None:
    result = runner.invoke(app, [])
    assert result.exit_code != 0


def test_unknown_command_errors() -> None:
    result = runner.invoke(app, ["nope"])
    assert result.exit_code != 0


def test_telemetry_wires_stdout_handler() -> None:
    result = runner.invoke(app, ["down"])
    assert result.exit_code == 1
    logger = logging.getLogger("aij")
    assert any(isinstance(h, StdoutHandler) for h in logger.handlers)


def test_log_level_env_var(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AIJ_LOG_LEVEL", "ERROR")
    result = runner.invoke(app, ["down"])
    assert result.exit_code == 1
    assert logging.getLogger("aij").level == logging.ERROR


def test_init_extracts_and_renders_configs(fake_podman: FakePodman) -> None:
    result = runner.invoke(app, ["init"])

    assert result.exit_code == 0
    assert (fake_podman.aij_home / ".local/podman/bin/podman").is_file()
    etc = fake_podman.aij_home / ".local/podman/etc/containers"
    assert (etc / "storage.conf").is_file()
    assert (etc / "containers.conf").is_file()


def test_check_fails_on_fresh_home(fake_podman: FakePodman) -> None:
    result = runner.invoke(app, ["check"])

    assert result.exit_code == 1
    assert not (fake_podman.aij_home / ".local/podman/bin/podman").is_file()


def test_check_passes_after_init(fake_podman: FakePodman) -> None:
    runner.invoke(app, ["init"])

    result = runner.invoke(app, ["check"])

    assert result.exit_code == 0
    assert (fake_podman.aij_home / ".local/podman/bin/podman").is_file()


def test_podman_forwards_args(fake_podman: FakePodman) -> None:
    result = runner.invoke(app, ["podman", "ps", "-a"])

    assert result.exit_code == 0
    assert fake_podman.calls() == ["ps -a"]


def test_podman_propagates_exit_code(
    fake_podman: FakePodman,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("FAKE_PODMAN_EXIT", "42")

    result = runner.invoke(app, ["podman", "ps"])

    assert result.exit_code == 42
    assert fake_podman.calls() == ["ps"]


def test_check_prints_install_hint_on_host_prereq_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _host_errors(_self: Podman) -> list[CheckResult]:
        return [
            CheckResult(
                label="newuidmap",
                ok=False,
                detail="not found (install: sudo apt install uidmap)",
            )
        ]

    monkeypatch.setattr(Podman, "check_host", _host_errors)

    result = runner.invoke(app, ["check"])

    assert result.exit_code == 1
    assert "install.md" in result.stdout


def _build_catalog_tree(base: Path) -> Path:
    """Build a minimal components/ tree for ls tests; return its path."""
    components = base / "components"

    pod = components / "pod_app"
    pod.mkdir(parents=True)
    (pod / "pod.yaml").write_text(
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: app\n"
        "spec:\n  containers:\n    - image: localhost/app\n"
    )

    image = components / "image_app"
    image.mkdir(parents=True)
    (image / "Containerfile").write_text("FROM ubuntu:22.04\n")

    agent = components / "agent_coder"
    agent.mkdir(parents=True)
    (agent / "agent.md").write_text("# Coder\n")

    return components


def test_ls_lists_components_pods_first(tmp_path: Path) -> None:
    components = _build_catalog_tree(tmp_path)
    result = runner.invoke(app, ["ls", "--path", str(components)])

    assert result.exit_code == 0
    lines = result.stdout.splitlines()
    pod_idx = lines.index("pod_app")
    agent_idx = lines.index("agent_coder")
    image_idx = lines.index("image_app")
    assert pod_idx < agent_idx
    assert pod_idx < image_idx
    assert "  \u2192 image_app" in lines


def test_ls_shows_pod_dependencies(tmp_path: Path) -> None:
    components = _build_catalog_tree(tmp_path)
    result = runner.invoke(app, ["ls", "--path", str(components)])

    assert result.exit_code == 0
    stdout = result.stdout
    assert "pod_app" in stdout
    assert "  \u2192 image_app" in stdout


def test_ls_empty_dir_exits_1(tmp_path: Path) -> None:
    empty = tmp_path / "components"
    empty.mkdir()
    result = runner.invoke(app, ["ls", "--path", str(empty)])

    assert result.exit_code == 1
    assert "no components found" in result.stdout


# --- up tests ---


def _build_up_catalog(aij_home: Path) -> Path:
    """Build a minimal components/ tree for `aij up` (default profile proj)."""
    components = aij_home / "components"

    profile = components / "profile_proj"
    profile.mkdir(parents=True)
    (profile / "profile.yaml").write_text(
        "apiVersion: aij/v1\nkind: Profile\nmetadata:\n  name: proj\n"
        "spec:\n  dependencies: [opencode-config_base, pod_app, image_app, agent_cod]\n"
    )

    cfg = components / "opencode-config_base"
    cfg.mkdir(parents=True)
    (cfg / "opencode.json").write_text('{"model": "x"}')

    pod = components / "pod_app"
    pod.mkdir(parents=True)
    (pod / "pod.yaml").write_text(
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: app\n"
        "spec:\n  containers:\n    - name: app\n      image: localhost/app\n"
        "      volumeMounts:\n        - name: home\n          mountPath: /proj\n"
        "  volumes:\n    - name: home\n      hostPath:\n        path: ${PROJ_HOME}\n"
    )

    image = components / "image_app"
    image.mkdir(parents=True)
    (image / "Containerfile").write_text("FROM ubuntu:22.04\n")

    agent = components / "agent_cod"
    agent.mkdir(parents=True)
    (agent / "agent.md").write_text("# Cod\n")

    return components


def test_up_renders_and_starts_pods(fake_podman: FakePodman) -> None:
    _build_up_catalog(fake_podman.aij_home)

    result = runner.invoke(app, ["up"])

    assert result.exit_code == 0
    rendered = fake_podman.proj_home / ".aij" / "rendered"
    assert (rendered / "kube.yaml").is_file()
    assert (rendered / "opencode.json").is_file()
    assert (rendered / ".opencode" / "agents" / "cod.md").is_symlink()
    calls = fake_podman.calls()
    assert any("build -t localhost/app" in c for c in calls)
    assert any("network exists aij" in c for c in calls)
    assert any("kube play --replace --network aij" in c for c in calls)


def test_up_kube_yaml_substitutes_proj_home(fake_podman: FakePodman) -> None:
    _build_up_catalog(fake_podman.aij_home)

    runner.invoke(app, ["up"])

    kube = (fake_podman.proj_home / ".aij" / "rendered" / "kube.yaml").read_text()
    assert "${PROJ_HOME}" not in kube
    assert str(fake_podman.proj_home) in kube


def test_up_kube_yaml_substitutes_aij_home(fake_podman: FakePodman) -> None:
    _build_up_catalog(fake_podman.aij_home)
    pod = fake_podman.aij_home / "components" / "pod_app" / "pod.yaml"
    pod.write_text(pod.read_text() + "      # harness: ${AIJ_HOME}\n")

    assert runner.invoke(app, ["up"]).exit_code == 0

    kube = (fake_podman.proj_home / ".aij" / "rendered" / "kube.yaml").read_text()
    assert f"# harness: {fake_podman.aij_home}" in kube


def test_up_requires_an_existing_workspace(
    fake_podman: FakePodman, monkeypatch: pytest.MonkeyPatch
) -> None:
    _build_up_catalog(fake_podman.aij_home)
    missing = fake_podman.proj_home.parent / "no-such-workspace"
    monkeypatch.setenv("PROJ_HOME", str(missing))

    result = runner.invoke(app, ["up"])

    assert result.exit_code == 1
    assert f"workspace {missing} does not exist" in result.stdout
    assert not missing.exists()


def test_up_unknown_profile_exits_1(fake_podman: FakePodman) -> None:
    _build_up_catalog(fake_podman.aij_home)

    result = runner.invoke(app, ["up", "nope"])

    assert result.exit_code == 1


def test_up_empty_catalog_exits_1(fake_podman: FakePodman) -> None:
    (fake_podman.aij_home / "components").mkdir()

    result = runner.invoke(app, ["up"])

    assert result.exit_code == 1


def _add_env_component(aij_home: Path, body: str) -> None:
    env = aij_home / "components" / "aij_env"
    env.mkdir(parents=True)
    (env / "aij.yaml").write_text(
        "apiVersion: aij/v1\nkind: AijEnv\nmetadata:\n  name: env\n" + body
    )
    profile = aij_home / "components" / "profile_proj" / "profile.yaml"
    profile.write_text(profile.read_text().replace("agent_cod]", "agent_cod, aij_env]"))
    pod = aij_home / "components" / "pod_app" / "pod.yaml"
    pod.write_text(
        pod.read_text().replace(
            "      image: localhost/app\n",
            "      image: localhost/app\n      env:\n        - name: KEY\n"
            "          value: ${KEY}\n        - name: PASS\n"
            "          value: ${PASS}\n",
        )
    )


def test_up_stops_when_a_declared_env_var_is_missing(
    fake_podman: FakePodman, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("KEY", raising=False)
    _build_up_catalog(fake_podman.aij_home)
    _add_env_component(
        fake_podman.aij_home,
        "spec:\n  env_vars:\n    KEY:\n      obtain: ask the gateway admin\n",
    )

    result = runner.invoke(app, ["up"])

    assert result.exit_code == 1
    assert "KEY is not set: ask the gateway admin" in result.stdout
    assert not any("kube play" in c for c in fake_podman.calls())


def test_up_substitutes_env_and_keeps_generated_secret(
    fake_podman: FakePodman, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("KEY", "k-123")
    monkeypatch.delenv("PASS", raising=False)
    _build_up_catalog(fake_podman.aij_home)
    _add_env_component(
        fake_podman.aij_home,
        "spec:\n  env_vars:\n    KEY: {}\n    PASS:\n      generate: true\n",
    )

    assert runner.invoke(app, ["up"]).exit_code == 0
    kube = fake_podman.proj_home / ".aij" / "rendered" / "kube.yaml"
    secret = fake_podman.proj_home / ".aij" / "secrets" / "PASS"
    password = secret.read_text().strip()
    text = kube.read_text()
    assert "value: k-123" in text
    assert f"value: {password}" in text
    assert len(password) >= 24
    assert kube.stat().st_mode & 0o777 == 0o600
    assert secret.stat().st_mode & 0o777 == 0o600

    assert runner.invoke(app, ["up"]).exit_code == 0
    assert secret.read_text().strip() == password


_REPO = Path(__file__).resolve().parents[3]
_LEGACY = _REPO / "components" / "opencode-config_jdk" / "legacy"


def _with_legacy_templates(components: Path) -> None:
    dest = components / "opencode-config_jdk" / "legacy"
    dest.mkdir(parents=True)
    for f in _LEGACY.iterdir():
        (dest / f.name).write_text(f.read_text())


def test_legacy_proj_env_changes_carried_over(
    fake_podman: FakePodman, monkeypatch: pytest.MonkeyPatch
) -> None:
    components = _build_up_catalog(fake_podman.aij_home)
    _with_legacy_templates(components)
    template = (_LEGACY / "compiler-agents-proj_env.yaml.template").read_text()
    (fake_podman.proj_home / "proj_env.yaml").write_text(
        template.replace("build_concurrency: 8", "build_concurrency: 32")
    )
    monkeypatch.setenv("AIJ_ASSUME_YES", "1")
    monkeypatch.setattr("aij.cli._wait_for_server", lambda: True)
    result = runner.invoke(app, ["up"])
    assert result.exit_code == 0
    local = fake_podman.proj_home / "proj_env.local.yaml"
    assert "build_concurrency: 32" in local.read_text()
    assert "repos" not in local.read_text()
    again = runner.invoke(app, ["up"])
    assert "compiler-agents" not in again.stdout


def test_legacy_opencode_changes_are_shown(
    fake_podman: FakePodman, monkeypatch: pytest.MonkeyPatch
) -> None:
    components = _build_up_catalog(fake_podman.aij_home)
    _with_legacy_templates(components)
    template = (_LEGACY / "compiler-agents-opencode.json.template").read_text()
    data = json.loads(template.replace("${PROJ_HOME}", str(fake_podman.proj_home)))
    data["model"] = "gpt-internal/my-model"
    (fake_podman.proj_home / "opencode.json").write_text(json.dumps(data))
    monkeypatch.setattr("aij.cli._wait_for_server", lambda: True)
    result = runner.invoke(app, ["up"])
    assert result.exit_code == 0
    assert '"model": "gpt-internal/my-model"' in result.stdout
    assert "opencode.local.json" in result.stdout


def test_unchanged_legacy_files_need_nothing(
    fake_podman: FakePodman, monkeypatch: pytest.MonkeyPatch
) -> None:
    components = _build_up_catalog(fake_podman.aij_home)
    _with_legacy_templates(components)
    (fake_podman.proj_home / "proj_env.yaml").write_text(
        (_LEGACY / "compiler-agents-proj_env.yaml.template").read_text()
    )
    monkeypatch.setattr("aij.cli._wait_for_server", lambda: True)
    result = runner.invoke(app, ["up"])
    assert "no local changes" in result.stdout
    assert not (fake_podman.proj_home / "proj_env.local.yaml").exists()


def test_config_prints_effective_opencode(fake_podman: FakePodman) -> None:
    _build_up_catalog(fake_podman.aij_home)
    (fake_podman.proj_home / "opencode.local.json").write_text('{"model": "y"}')
    summary = runner.invoke(app, ["config"])
    assert summary.exit_code == 0
    assert "opencode.local.json: your overrides" in summary.stdout
    printed = runner.invoke(app, ["config", "opencode"])
    assert json.loads(printed.stdout) == {"model": "y"}


def test_config_reports_invalid_local_file(fake_podman: FakePodman) -> None:
    _build_up_catalog(fake_podman.aij_home)
    (fake_podman.proj_home / "opencode.local.json").write_text("{oops")
    result = runner.invoke(app, ["config"])
    assert result.exit_code == 1
    assert "invalid JSON" in result.stdout


def test_default_workspace_is_home_work(
    fake_podman: FakePodman, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _build_up_catalog(fake_podman.aij_home)
    home = tmp_path / "userhome"
    (home / "work").mkdir(parents=True)
    monkeypatch.delenv("PROJ_HOME", raising=False)
    monkeypatch.setenv("HOME", str(home))
    result = runner.invoke(app, ["config"])
    assert result.exit_code == 0
    assert str(home / "work" / "opencode.local.json") in result.stdout


def _with_opencode_pod(components: Path) -> None:
    pod = components / "pod_app" / "pod.yaml"
    pod.write_text(pod.read_text().replace("name: app\n", "name: opencode\n", 2))
    (components / "pod_app" / "access.yaml").write_text("${PROJ_HOME}: write\n")


@pytest.mark.parametrize("endpoint", ["", "https://jira.example.test/mcp"])
def test_compiler_profile_jira_settings_reach_opencode(
    fake_podman: FakePodman, monkeypatch: pytest.MonkeyPatch, endpoint: str
) -> None:
    (fake_podman.aij_home / "components").symlink_to(_REPO / "components")
    auth = "Token example: contains # YAML punctuation" if endpoint else ""
    monkeypatch.setenv("JIRA_MCP_URL", endpoint)
    monkeypatch.setenv("JIRA_MCP_AUTH", auth)
    monkeypatch.setenv("LLM_BASE_URL", "https://gateway.example.test")
    monkeypatch.setenv("LLM_API_KEY", "example")
    monkeypatch.setattr("aij.cli._wait_for_server", lambda: True)
    result = runner.invoke(app, ["up"])
    assert result.exit_code == 0, result.stdout
    rendered = fake_podman.proj_home / ".aij" / "rendered"
    servers = json.loads((rendered / "opencode.json").read_text())["mcp"]["servers"]
    assert ("atlassian" in servers) == bool(endpoint)
    pod = yaml.safe_load((rendered / "kube.yaml").read_text())
    values = {e["name"]: e["value"] for e in pod["spec"]["containers"][0]["env"]}
    assert values["JIRA_MCP_URL"] == endpoint
    assert values["JIRA_MCP_AUTH"] == auth


def test_up_mounts_from_access_rules(
    fake_podman: FakePodman, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    components = _build_up_catalog(fake_podman.aij_home)
    _with_opencode_pod(components)
    nfs = tmp_path / "nfs"
    nfs.mkdir()
    (fake_podman.proj_home / "access.local.yaml").write_text(f"{nfs}: read\n")
    monkeypatch.setattr("aij.cli._wait_for_server", lambda: True)
    result = runner.invoke(app, ["up"])
    assert result.exit_code == 0, result.stdout
    rendered = fake_podman.proj_home / ".aij" / "rendered"
    kube = yaml.safe_load((rendered / "kube.yaml").read_text())
    mounts = {
        m["mountPath"]: m["readOnly"]
        for m in kube["spec"]["containers"][0]["volumeMounts"]
        if m["name"].startswith("access-")
    }
    assert mounts[str(nfs)] is True
    assert mounts[str(fake_podman.proj_home)] is False
    config = json.loads((rendered / "opencode.json").read_text())
    assert config["instructions"] == [str(rendered / "access.md")]
    assert str(nfs) in (rendered / "access.md").read_text()


def test_access_command_sets_and_shows_rules(
    fake_podman: FakePodman, tmp_path: Path
) -> None:
    components = _build_up_catalog(fake_podman.aij_home)
    _with_opencode_pod(components)
    nfs = tmp_path / "nfs"
    nfs.mkdir()
    result = runner.invoke(app, ["access", str(nfs), "read"])
    assert result.exit_code == 0, result.stdout
    local = fake_podman.proj_home / "access.local.yaml"
    assert yaml.safe_load(local.read_text()) == {str(nfs): "read"}
    shown = runner.invoke(app, ["access", str(nfs / "x")])
    assert f"{nfs / 'x'}: read (rule {nfs}" in shown.stdout
    listing = runner.invoke(app, ["access"])
    assert f"write  {fake_podman.proj_home}  [team]" in listing.stdout
    assert "hide " in listing.stdout
    assert "/etc: not visible" in runner.invoke(app, ["access", "/etc"]).stdout
    runner.invoke(app, ["access", str(nfs), "reset"])
    assert yaml.safe_load(local.read_text()) is None
    assert runner.invoke(app, ["access", str(nfs), "rw"]).exit_code == 2


def _running_mounts_json(proj_home: Path) -> str:
    kube = yaml.safe_load((proj_home / ".aij" / "rendered" / "kube.yaml").read_text())
    volumes = {v["name"]: v for v in kube["spec"]["volumes"]}
    return json.dumps(
        [
            {
                "Type": "bind" if "hostPath" in volumes[m["name"]] else "tmpfs",
                "Destination": m["mountPath"],
                "RW": not m.get("readOnly", False),
            }
            for m in kube["spec"]["containers"][0]["volumeMounts"]
        ]
    )


def test_up_restarts_when_running_access_differs(
    fake_podman: FakePodman, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    components = _build_up_catalog(fake_podman.aij_home)
    _with_opencode_pod(components)
    monkeypatch.setattr("aij.cli._wait_for_server", lambda: True)
    assert runner.invoke(app, ["up"]).exit_code == 0
    monkeypatch.setenv("FAKE_MOUNTS", _running_mounts_json(fake_podman.proj_home))
    same = runner.invoke(app, ["up"])
    assert "unchanged since" in same.stdout

    nfs = tmp_path / "nfs"
    nfs.mkdir()
    stale = json.loads(_running_mounts_json(fake_podman.proj_home))
    stale.append({"Type": "bind", "Destination": str(nfs), "RW": True})
    monkeypatch.setenv("FAKE_MOUNTS", json.dumps(stale))
    result = runner.invoke(app, ["up"])
    assert "file access differs" in result.stdout
    assert f"access - write {nfs}" in result.stdout
    assert "(re)started" in result.stdout


def test_access_reports_running_drift(
    fake_podman: FakePodman, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    components = _build_up_catalog(fake_podman.aij_home)
    _with_opencode_pod(components)
    monkeypatch.setattr("aij.cli._wait_for_server", lambda: True)
    assert runner.invoke(app, ["up"]).exit_code == 0
    monkeypatch.setenv("FAKE_MOUNTS", _running_mounts_json(fake_podman.proj_home))
    assert "has these rules in effect" in runner.invoke(app, ["access"]).stdout

    nfs = tmp_path / "nfs"
    nfs.mkdir()
    result = runner.invoke(app, ["access", str(nfs), "read"])
    assert "does not have these rules yet" in result.stdout
    assert f"+ read {nfs}" in result.stdout
    assert "aij up" in result.stdout

    monkeypatch.setenv("FAKE_OPENCODE_RUNNING", "false")
    assert "not running" in runner.invoke(app, ["access"]).stdout


def test_opencode_warns_about_access_drift_without_restart(
    fake_podman: FakePodman, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    components = _build_up_catalog(fake_podman.aij_home)
    _with_opencode_pod(components)
    monkeypatch.setattr("aij.cli._wait_for_server", lambda: True)
    assert runner.invoke(app, ["up"]).exit_code == 0
    monkeypatch.setenv("FAKE_MOUNTS", _running_mounts_json(fake_podman.proj_home))
    nfs = tmp_path / "nfs"
    nfs.mkdir()
    (fake_podman.proj_home / "access.local.yaml").write_text(f"{nfs}: read\n")
    before = len(fake_podman.calls())
    result = runner.invoke(app, ["opencode"])
    assert result.exit_code == 0
    assert f"+ read {nfs}" in result.stdout
    assert "[auto-no]" in result.stdout
    calls = fake_podman.calls()[before:]
    assert not any("kube play" in c for c in calls)
    assert calls[-1].endswith("opencode --server http://127.0.0.1:4096")


def _busy_api(path: str, _password: str | None) -> object:
    if path == "/api/session/active":
        return {"data": {"ses_1": {"type": "running"}}}
    return {"data": {"id": "ses_1", "title": "Fix the LLVM build"}}


def test_up_asks_before_interrupting_and_force_skips(
    fake_podman: FakePodman, monkeypatch: pytest.MonkeyPatch
) -> None:
    components = _build_up_catalog(fake_podman.aij_home)
    _with_opencode_pod(components)
    monkeypatch.setattr("aij.cli._wait_for_server", lambda: True)
    assert runner.invoke(app, ["up"]).exit_code == 0
    live = fake_podman.proj_home / ".aij" / "rendered"
    service = live / ".opencode" / "service.json"
    service.write_text("active")
    inode = service.parent.stat().st_ino
    previous = (live / "kube.yaml").read_bytes()
    monkeypatch.setenv("FAKE_MOUNTS", _running_mounts_json(fake_podman.proj_home))
    assert runner.invoke(app, ["up"]).exit_code == 0
    assert service.parent.stat().st_ino == inode
    (fake_podman.proj_home / "access.local.yaml").write_text("/: read\n")
    monkeypatch.setattr("aij.cli._api_get", _busy_api)
    monkeypatch.setenv("FAKE_EXECS", "1")
    before = len(fake_podman.calls())

    refused = runner.invoke(app, ["up"])
    assert refused.exit_code == 1
    assert "running session: Fix the LLVM build" in refused.stdout
    assert "attached terminals (aij opencode): 1" in refused.stdout
    assert "aij up --force" in refused.stdout
    assert not any("kube play" in c for c in fake_podman.calls()[before:])

    assert service.read_text() == "active"
    assert service.parent.stat().st_ino == inode
    assert (live / "kube.yaml").read_bytes() == previous

    def unavailable(*_: object) -> None:
        return None

    monkeypatch.setattr("aij.cli._api_get", unavailable)
    monkeypatch.setenv("FAKE_EXECS", "0")
    unknown = runner.invoke(app, ["up"])
    assert unknown.exit_code == 1
    assert "could not determine active sessions" in unknown.stdout

    monkeypatch.setenv("AIJ_ASSUME_YES", "1")
    assert runner.invoke(app, ["up"]).exit_code == 0
    monkeypatch.delenv("AIJ_ASSUME_YES")

    (fake_podman.proj_home / "access.local.yaml").write_text("")
    forced = runner.invoke(app, ["up"])
    assert forced.exit_code == 1
    forced = runner.invoke(app, ["up", "--force"])
    assert forced.exit_code == 0
    assert "running session" not in forced.stdout
    assert "(re)started" in forced.stdout


def _idle_api(_path: str, _password: str | None) -> object:
    return {"data": {}}


def test_up_does_not_ask_when_idle(
    fake_podman: FakePodman, monkeypatch: pytest.MonkeyPatch
) -> None:
    components = _build_up_catalog(fake_podman.aij_home)
    _with_opencode_pod(components)
    monkeypatch.setattr("aij.cli._wait_for_server", lambda: True)
    monkeypatch.setattr("aij.cli._api_get", _idle_api)
    assert runner.invoke(app, ["up"]).exit_code == 0
    (fake_podman.proj_home / "access.local.yaml").write_text("/: read\n")
    result = runner.invoke(app, ["up"])
    assert result.exit_code == 0
    assert "Restart now?" not in result.stdout


def _idle(*_: object) -> list[str]:
    return []


def _busy(*_: object) -> list[str]:
    return ["running session: FOLD-1"]


def test_down_without_up_has_nothing_to_stop(fake_podman: FakePodman) -> None:
    result = runner.invoke(app, ["down"])
    assert result.exit_code == 0
    assert "nothing to stop: aij up has not run" in result.stdout
    assert not any(c.startswith("kube down") for c in fake_podman.calls())


def test_down_stops_the_pods_and_up_starts_them_again(
    fake_podman: FakePodman, monkeypatch: pytest.MonkeyPatch
) -> None:
    _build_up_catalog(fake_podman.aij_home)
    monkeypatch.setattr("aij.cli._wait_for_server", lambda: True)
    monkeypatch.setattr("aij.cli._in_use", _idle)
    assert runner.invoke(app, ["up"]).exit_code == 0
    result = runner.invoke(app, ["down"])
    assert result.exit_code == 0, result.stdout
    kube = fake_podman.proj_home / ".aij" / "rendered" / "kube.yaml"
    assert f"kube down {kube}" in fake_podman.calls()
    assert "stopped: app" in result.stdout
    assert not (fake_podman.proj_home / ".aij" / "up.json").exists()
    again = runner.invoke(app, ["up"])
    assert "first start" in again.stdout
    assert _plays(fake_podman) == 2


def test_failed_down_preserves_ownership_for_retry(
    fake_podman: FakePodman, monkeypatch: pytest.MonkeyPatch
) -> None:
    _build_up_catalog(fake_podman.aij_home)
    assert runner.invoke(app, ["up"]).exit_code == 0
    owners = fake_podman.aij_home / ".local" / "pods.json"
    stamp = fake_podman.proj_home / ".aij" / "up.json"
    before = owners.read_bytes(), stamp.read_bytes()
    monkeypatch.setenv("FAKE_PODMAN_EXIT", "1")
    assert runner.invoke(app, ["down", "--force"]).exit_code == 1
    assert (owners.read_bytes(), stamp.read_bytes()) == before
    monkeypatch.delenv("FAKE_PODMAN_EXIT")
    assert runner.invoke(app, ["down", "--force"]).exit_code == 0
    assert json.loads(owners.read_text()) == {}
    assert not stamp.exists()


def test_down_when_pods_are_gone(
    fake_podman: FakePodman, monkeypatch: pytest.MonkeyPatch
) -> None:
    _build_up_catalog(fake_podman.aij_home)
    monkeypatch.setattr("aij.cli._wait_for_server", lambda: True)
    assert runner.invoke(app, ["up"]).exit_code == 0
    monkeypatch.setenv("FAKE_POD_MISSING", "1")
    result = runner.invoke(app, ["down"])
    assert result.exit_code == 0
    assert "nothing to stop: no pods" in result.stdout
    assert not any(c.startswith("kube down") for c in fake_podman.calls())


def test_down_asks_when_opencode_is_in_use(
    fake_podman: FakePodman, monkeypatch: pytest.MonkeyPatch
) -> None:
    _build_up_catalog(fake_podman.aij_home)
    monkeypatch.setattr("aij.cli._wait_for_server", lambda: True)
    assert runner.invoke(app, ["up"]).exit_code == 0
    monkeypatch.setattr("aij.cli._in_use", _busy)
    refused = runner.invoke(app, ["down"])  # no tty: the answer is no
    assert refused.exit_code == 1
    assert "running session: FOLD-1" in refused.stdout
    assert "aij down --force" in refused.stdout
    assert not any(c.startswith("kube down") for c in fake_podman.calls())
    forced = runner.invoke(app, ["down", "--force"])
    assert forced.exit_code == 0
    assert any(c.startswith("kube down") for c in fake_podman.calls())


def test_sync_is_up(fake_podman: FakePodman, monkeypatch: pytest.MonkeyPatch) -> None:
    _build_up_catalog(fake_podman.aij_home)
    monkeypatch.setattr("aij.cli._wait_for_server", lambda: True)
    assert "first start" in runner.invoke(app, ["sync"]).stdout
    assert "unchanged since" in runner.invoke(app, ["sync"]).stdout
    assert "forced" in runner.invoke(app, ["sync", "--force"]).stdout
    assert _plays(fake_podman) == 2


def test_check_reports_the_workspace(fake_podman: FakePodman) -> None:
    runner.invoke(app, ["init"])
    _build_up_catalog(fake_podman.aij_home)

    result = runner.invoke(app, ["check", "--offline"])

    assert result.exit_code == 1
    assert "workspace and configuration:" in result.stdout
    assert "provider x is not defined" in result.stdout
    assert "pods: not started" in result.stdout


def test_check_passes_with_a_valid_configuration(fake_podman: FakePodman) -> None:
    runner.invoke(app, ["init"])
    _build_up_catalog(fake_podman.aij_home)
    (fake_podman.proj_home / "opencode.local.json").write_text(
        '{"model": "p/m", "providers": {"p": {"models": {"m": {}}}}}'
    )

    result = runner.invoke(app, ["check", "--offline"])

    assert result.exit_code == 0, result.stdout
    assert "your overrides: opencode.local.json" in result.stdout
    assert "network: skipped (--offline)" in result.stdout
    assert "0 problem(s), 1 warning(s)" in result.stdout


def _add_second_profile(aij_home: Path) -> None:
    components = aij_home / "components"
    prof = components / "profile_other"
    prof.mkdir()
    (prof / "profile.yaml").write_text(
        "apiVersion: aij/v1\nkind: Profile\nmetadata:\n  name: other\n"
        "spec:\n  dependencies: [opencode-config_base, pod_b, image_app]\n"
    )
    pod = components / "pod_b"
    pod.mkdir()
    (pod / "pod.yaml").write_text(
        (components / "pod_app" / "pod.yaml")
        .read_text()
        .replace("name: app\n", "name: b\n", 1)
    )


def test_the_workspace_remembers_its_profile(fake_podman: FakePodman) -> None:
    _build_up_catalog(fake_podman.aij_home)
    _add_second_profile(fake_podman.aij_home)
    assert runner.invoke(app, ["up", "other"]).exit_code == 0
    state = fake_podman.proj_home / ".aij"
    assert (state / "profile").read_text().strip() == "other"
    assert json.loads((state / "up.json").read_text())["profile"] == "other"

    again = runner.invoke(app, ["up"])

    assert again.exit_code == 0
    assert "profile other is up, unchanged" in again.stdout


def test_switching_profiles_stops_the_old_pods(fake_podman: FakePodman) -> None:
    _build_up_catalog(fake_podman.aij_home)
    _add_second_profile(fake_podman.aij_home)
    runner.invoke(app, ["up"])
    calls_before = len(fake_podman.calls())

    result = runner.invoke(app, ["up", "other"])

    assert result.exit_code == 0, result.stdout
    assert "switching this workspace from profile proj to other" in result.stdout
    assert "profile changed: proj -> other" in result.stdout
    new_calls = fake_podman.calls()[calls_before:]
    assert "pod rm --force app" in new_calls
    owners = json.loads((fake_podman.aij_home / ".local" / "pods.json").read_text())
    assert set(owners) == {"b"}
    assert owners["b"]["profile"] == "other"


def test_profile_switch_retries_failed_leftover_removal(
    fake_podman: FakePodman, monkeypatch: pytest.MonkeyPatch
) -> None:
    _build_up_catalog(fake_podman.aij_home)
    _add_second_profile(fake_podman.aij_home)
    assert runner.invoke(app, ["up"]).exit_code == 0
    monkeypatch.setenv("FAKE_RM_FAIL", "1")
    assert runner.invoke(app, ["up", "other"]).exit_code == 1
    owners = fake_podman.aij_home / ".local" / "pods.json"
    assert set(json.loads(owners.read_text())) == {"app"}
    monkeypatch.delenv("FAKE_RM_FAIL")
    assert runner.invoke(app, ["up", "other"]).exit_code == 0
    assert fake_podman.calls().count("pod rm --force app") == 2
    assert set(json.loads(owners.read_text())) == {"b"}


def _owned_by_elsewhere(fake_podman: FakePodman) -> None:
    path = fake_podman.aij_home / ".local" / "pods.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"app": {"workspace": "/elsewhere", "profile": "proj"}}))


def test_up_refuses_another_workspaces_pods(fake_podman: FakePodman) -> None:
    _build_up_catalog(fake_podman.aij_home)
    _owned_by_elsewhere(fake_podman)

    result = runner.invoke(app, ["up"])

    assert result.exit_code == 1
    assert "pod app runs for workspace /elsewhere" in result.stdout
    assert "PROJ_HOME=/elsewhere aij down" in result.stdout
    assert not any("kube play" in c for c in fake_podman.calls())


def test_down_leaves_another_workspaces_pods(fake_podman: FakePodman) -> None:
    _build_up_catalog(fake_podman.aij_home)
    runner.invoke(app, ["up"])
    _owned_by_elsewhere(fake_podman)
    calls_before = len(fake_podman.calls())

    result = runner.invoke(app, ["down", "--force"])

    assert result.exit_code == 0
    assert "left running: pod app of workspace /elsewhere" in result.stdout
    assert not any("kube down" in c for c in fake_podman.calls()[calls_before:])


def test_failed_play_retains_claim_and_prevents_replacement(
    fake_podman: FakePodman, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _build_up_catalog(fake_podman.aij_home)
    monkeypatch.setenv("FAKE_PLAY_FAIL", "1")
    assert runner.invoke(app, ["up"]).exit_code == 1
    other = tmp_path / "other"
    other.mkdir()
    monkeypatch.setenv("PROJ_HOME", str(other))
    result = runner.invoke(app, ["up", "--force"])
    assert "runs for workspace" in result.stdout
    assert _plays(fake_podman) == 1


def test_concurrent_workspaces_cannot_replace_the_same_pod(
    fake_podman: FakePodman, tmp_path: Path
) -> None:

    _build_up_catalog(fake_podman.aij_home)
    # Both processes see an existing, initially unclaimed pod.
    ctx = multiprocessing.get_context("fork")
    start = ctx.Event()

    def launch(workspace: Path) -> None:
        os.environ["PROJ_HOME"] = str(workspace)
        start.wait(5)
        raise SystemExit(runner.invoke(app, ["up", "--force"]).exit_code)

    other = tmp_path / "other"
    other.mkdir()
    jobs = [
        ctx.Process(target=launch, args=(w,)) for w in (fake_podman.proj_home, other)
    ]
    for job in jobs:
        job.start()
    start.set()
    for job in jobs:
        job.join(10)
    assert sorted(str(job.exitcode) for job in jobs) == ["0", "1"]
    assert _plays(fake_podman) == 1


def test_offline_check_is_read_only_and_compares_effective_config(
    fake_podman: FakePodman, monkeypatch: pytest.MonkeyPatch
) -> None:
    (fake_podman.aij_home / "components").symlink_to(_REPO / "components")
    monkeypatch.setenv("LLM_BASE_URL", "https://gateway.example.test")
    monkeypatch.setenv("LLM_API_KEY", "example")
    monkeypatch.setattr("aij.cli._wait_for_server", lambda: True)

    def unexpected_http(*_: object) -> None:
        pytest.fail("offline check attempted an HTTP probe")

    monkeypatch.setattr("aij.cli.setup_check.http", unexpected_http)
    state = fake_podman.proj_home / ".aij"
    assert not state.exists()
    assert "network: skipped" in runner.invoke(app, ["check", "--offline"]).stdout
    assert not state.exists()
    assert runner.invoke(app, ["up"]).exit_code == 0
    result = runner.invoke(app, ["check", "--offline"])
    assert "network: skipped" in result.stdout
    assert "changed since the last" not in result.stdout
    (state / "rendered" / "proj_env.yaml").write_text("repos: {}")
    assert "proj_env.yaml changed" in runner.invoke(app, ["check", "--offline"]).stdout


def test_second_team_inherits_workflow_with_its_own_agents(
    fake_podman: FakePodman,
) -> None:
    components = fake_podman.aij_home / "components"
    components.mkdir()
    shared = _REPO / "components"
    deps = yaml.safe_load((shared / "profile_workflow/profile.yaml").read_text())[
        "spec"
    ]["dependencies"]
    for identity in ["profile_workflow", *deps]:
        (components / identity).symlink_to(shared / identity, target_is_directory=True)
    team = components / "profile_docs"
    team.mkdir()
    (team / "profile.yaml").write_text(
        "apiVersion: aij/v1\nkind: Profile\nmetadata: {name: docs}\n"
        "spec: {dependencies: [profile_workflow, agent_editor, opencode-config_docs]}"
    )
    agent = components / "agent_editor"
    agent.mkdir()
    (agent / "agent.md").write_text("# Editor")
    cfg = components / "opencode-config_docs"
    cfg.mkdir()
    (cfg / "opencode.json").write_text('{"default_agent":"editor"}')
    (cfg / "proj_env.yaml.template").write_text("workflow_roles: {taskmaster: editor}")
    assert runner.invoke(app, ["up", "docs"]).exit_code == 0
    out = fake_podman.proj_home / ".aij/rendered"
    assert (
        yaml.safe_load((out / "proj_env.yaml").read_text())["workflow_roles"][
            "taskmaster"
        ]
        == "editor"
    )
    tree = out / ".opencode"
    assert [a.stem for a in (tree / "agents").iterdir()] == ["editor"]
    command = (tree / "commands/process-review.md").read_text().split("---")[1]
    assert "agent" not in yaml.safe_load(command)
    assert (
        'proj_env(kind="workflow_roles")'
        in (tree / "skills/proj-workflow/SKILL.md").read_text()
    )


def test_up_repairs_a_modified_live_render(fake_podman: FakePodman) -> None:
    _build_up_catalog(fake_podman.aij_home)
    assert runner.invoke(app, ["up"]).exit_code == 0
    config = fake_podman.proj_home / ".aij/rendered/opencode.json"
    original = config.read_bytes()
    config.write_text("{}")
    result = runner.invoke(app, ["up"])
    assert result.exit_code == 0 and "live configuration changed" in result.stdout
    assert config.read_bytes() == original
    assert _plays(fake_podman) == 2


def test_unknown_pod_state_prevents_start_and_stop(
    fake_podman: FakePodman, monkeypatch: pytest.MonkeyPatch
) -> None:
    _build_up_catalog(fake_podman.aij_home)
    assert runner.invoke(app, ["up"]).exit_code == 0
    before = len(fake_podman.calls())
    monkeypatch.setenv("FAKE_INSPECT_ERROR", "1")
    for command in ("up", "down"):
        result = runner.invoke(app, [command, "--force"])
        assert result.exit_code == 1 and "could not inspect pods" in result.stdout
    assert not any(c.startswith("kube ") for c in fake_podman.calls()[before:])
