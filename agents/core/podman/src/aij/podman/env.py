r"""Bundled Podman bootstrap and isolation.

A pinned, self-contained Podman tarball (pre-built statically-linked binaries
from ``mgoltzsche/podman-static``, repackaged by ``tools/build-podman`` and
staged on a shared tools directory) is extracted into
``$AIJ_HOME/.local/podman/``.  The binaries are fully static (Alpine/musl) so
they work on any Linux kernel regardless of the host's glibc version.  An env
overlay and rendered configs isolate aij's Podman state from the user's system
Podman/Docker.  See ``docs/adr/ADR-005.md``.

Config defaults are read from the environment once at construction
(``PODMAN_VERSION``/``PODMAN_LATEST``/``PODMAN_BIN_DIR``/``AIJ_HOME``),
mirroring the uv pins in the bash bootstrap.  Tests construct
``Podman(...)`` with explicit fields instead of mutating module globals or env
vars.
"""

from __future__ import annotations

import hashlib
import os
import pwd
import re
import shlex
import shutil
import subprocess
import tarfile
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from aij.core.logging import SUCCESS_LEVEL, get_logger
from aij.podman import fetch

logger = get_logger("aij.podman")

_VERSION_RE = re.compile(r"(\d+(?:\.\d+)+)")

Runner = Callable[..., subprocess.CompletedProcess[str]]


@dataclass(frozen=True, kw_only=True)
class CheckResult:
    """Result of a single host or installation requirement check."""

    label: str
    ok: bool
    detail: str
    severity: str = "error"
    fix: tuple[str, ...] = ()
    """Shell commands, run as root, that fix this failure (empty: none known)."""


def _env_version() -> str:
    return os.getenv("PODMAN_VERSION", "5.8.4")


def _env_latest() -> str:
    return os.getenv("PODMAN_LATEST", "5.8.4")


def _env_bin_dir() -> Path:
    return Path(os.getenv("PODMAN_BIN_DIR", "/opt/aij-tools/podman"))


def _env_runtime_base() -> Path:
    base = os.getenv("XDG_RUNTIME_DIR")
    return Path(base) if base else Path(f"/run/user/{os.getuid()}")


def _host_which(name: str) -> str | None:
    """Find a host tool on PATH or in the sbin dirs a user PATH often lacks."""
    found = shutil.which(name)
    if found:
        return found
    for d in _SBIN_DIRS:
        candidate = Path(d) / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


_SBIN_DIRS = ("/usr/local/sbin", "/usr/sbin", "/sbin")


_APPARMOR_USERNS = Path("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
_APPARMOR_DIR = Path("/etc/apparmor.d")
_APPARMOR_TEMPLATE = """abi <abi/4.0>,
include <tunables/global>

# Written by aij: lets aij's bundled podman create user namespaces.
profile {name} {binary} flags=(unconfined) {{
  userns,
}}
"""


def _path_tag(path: Path) -> str:
    return hashlib.sha256(str(path).encode()).hexdigest()[:8]


def _env_aij_home() -> Path:
    home = os.getenv("AIJ_HOME")
    return Path(home) if home else Path.home() / ".local" / "share" / "aij"


@dataclass(frozen=True)
class Podman:
    """Bundled Podman bootstrap and isolation.

    A pinned tarball of statically-linked Podman binaries is extracted into
    :attr:`prefix` (``$AIJ_HOME/.local/podman``) and the binary is invoked by
    absolute path.  An env overlay (:meth:`env_overlay`) and rendered configs
    (:meth:`render_configs`) keep aij's state separate from the user's system
    Podman/Docker.
    """

    version: str = field(default_factory=_env_version)
    latest: str = field(default_factory=_env_latest)
    bin_dir: Path = field(default_factory=_env_bin_dir)
    aij_home: Path = field(default_factory=_env_aij_home)
    runtime_base: Path = field(default_factory=_env_runtime_base)
    runner: Runner = field(default=subprocess.run)

    @property
    def prefix(self) -> Path:
        """Extraction target: ``$AIJ_HOME/.local/podman``."""
        return self.aij_home / ".local" / "podman"

    @property
    def tarball(self) -> Path:
        """Staged tarball: ``$PODMAN_BIN_DIR/$VER/podman-$VER-amd64.tar.gz``."""
        name = f"podman-{self.version}-amd64.tar.gz"
        return self.bin_dir / self.version / name

    @property
    def bin(self) -> Path:
        """Absolute path to the podman binary."""
        return self.prefix / "bin" / "podman"

    @property
    def runtime_dir(self) -> Path:
        """Isolated podman runtime dir: ``aij`` under the caller's runtime dir.

        The caller's ``$XDG_RUNTIME_DIR`` when set (not every login creates
        ``/run/user/$UID``), else ``/run/user/$UID``.
        """
        return self.runtime_base / "aij"

    def installed_version(self) -> str | None:
        """Return the version reported by the podman binary, or ``None``."""
        binary = self.bin
        if not binary.is_file() or not os.access(binary, os.X_OK):
            logger.warning(f"'{self.bin}' is not executable")
            return None
        try:
            result = self.cmd("--version", capture_output=True)
        except subprocess.CalledProcessError as e:
            logger.warning(
                f"'podman --version' failed: {e}"
                f"\nstdout: {e.stdout}"
                f"\nstderr: {e.stderr}"
            )
            return None

        except (OSError, subprocess.SubprocessError) as e:
            logger.warning(f"System error executing command: {e}")
            return None
        if result.returncode != 0:
            logger.warning(
                f"'podman --version' exited with {result.returncode}"
                f"\nstdout: {result.stdout}"
                f"\nstderr: {result.stderr}"
            )
            return None
        match = _VERSION_RE.search(result.stdout or "")
        if not match:
            logger.warning(f"Unknonwn version format: '{result.stdout}'")
            return None
        return match.group(1)

    def _extract(self) -> None:
        tarball = self.tarball
        if not tarball.is_file():
            self.prefix.parent.mkdir(parents=True, exist_ok=True)
            upstream = fetch.download(self.version, self.aij_home / ".local" / "cache")
            fetch.install_upstream(upstream, self.prefix)
            return
        parent = self.prefix.parent
        parent.mkdir(parents=True, exist_ok=True)
        with tarfile.open(tarball, "r:gz") as tf:
            tf.extractall(parent, filter="tar")

    def ensure_runtime_dir(self) -> None:
        """Create the isolated podman runtime dir (mode 0700)."""
        try:
            self.runtime_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        except OSError as exc:
            msg = f"cannot create podman runtime dir {self.runtime_dir}: {exc}"
            raise RuntimeError(msg) from exc

    def ensure(self, *, force: bool = False) -> Path:
        """Ensure podman is available and configured.

        Checks host prerequisites (warnings only) before proceeding with the
        bootstrap.  Extract the tarball when ``force``, when the binary is
        missing/broken, or when the installed version does not match.
        Configs are rendered (idempotent) before any check.  Returns the
        prefix.
        """
        self._warn_host_prereqs()
        if self.version != self.latest:
            logger.warning(
                "pinned podman %s is behind the latest known (%s)",
                self.version,
                self.latest,
            )
        self.ensure_runtime_dir()
        self.render_configs()
        binary = self.bin
        current = self.installed_version()

        if force:
            logger.info("reinstalling podman %s (forced)", self.version)
        elif not binary.is_file():
            logger.info("installing podman %s", self.version)
        elif current is None:
            logger.warning("existing podman at %s is broken; reinstalling", binary)
        elif current != self.version:
            logger.warning(
                "installed podman (%s) does not match pinned version (%s)",
                current,
                self.version,
            )
        else:
            return self.prefix

        self._extract()
        self.render_configs()
        ver = self.installed_version()
        if ver is None:
            msg = f"podman --version failed after extracting {self.tarball}"
            raise RuntimeError(msg)
        logger.info("podman %s installed", ver)
        return self.prefix

    def check(self) -> bool:
        """Non-mutating check: host prereqs, binary present, configs rendered.

        Logs each requirement with ✅ (success) or ❌ (error).  Also verifies
        the version matches the pin.
        """
        results = self.check_host()
        for r in results:
            self._log_result(r)

        ok = all(r.ok for r in results if r.severity == "error")
        if not ok:
            return False

        binary = self.bin
        if not binary.is_file() or not os.access(binary, os.X_OK):
            logger.error("podman binary missing or not executable: %s", binary)
            return False
        logger.log(SUCCESS_LEVEL, "podman binary: %s", binary)

        etc = self.prefix / "etc/containers"
        config_files = (
            "containers.conf",
            "storage.conf",
            "registries.conf",
            "policy.json",
            "seccomp.json",
        )
        for name in config_files:
            if not (etc / name).is_file():
                logger.error("config file missing: %s", etc / name)
                return False
        logger.log(SUCCESS_LEVEL, "config files rendered")

        ver = self.installed_version()
        if ver is None:
            logger.error("podman binary at %s is broken", binary)
            return False
        if ver != self.version:
            logger.error(
                "installed podman (%s) does not match pinned version (%s)",
                ver,
                self.version,
            )
            return False
        logger.log(SUCCESS_LEVEL, "podman version: %s", ver)
        return True

    def check_host(self) -> list[CheckResult]:
        """Check host prerequisites that cannot be bundled.

        Returns a list of :class:`CheckResult` items.  Items with
        ``severity="error"`` are hard failures that prevent rootless podman
        from working.  Items with ``severity="warning"`` are recommendations.
        """
        results: list[CheckResult] = []
        self._check_mapping_privileges(results)
        self._check_userns(results)
        self._check_helper("newuidmap", "uidmap", results)
        self._check_helper("newgidmap", "uidmap", results)
        self._check_subid(results)
        self._check_firewall(results)
        self._check_apparmor(results)
        return results

    def _log_result(self, r: CheckResult) -> None:
        if r.ok:
            logger.log(SUCCESS_LEVEL, "%s: %s", r.label, r.detail)
        elif r.severity == "warning":
            logger.warning("%s: %s", r.label, r.detail)
        else:
            logger.error("%s: %s", r.label, r.detail)

    def _check_userns(self, results: list[CheckResult]) -> None:
        try:
            val = Path("/proc/sys/kernel/unprivileged_userns_clone").read_text().strip()
            if val == "1":
                results.append(CheckResult(label="userns", ok=True, detail="enabled"))
            else:
                results.append(
                    CheckResult(
                        label="userns",
                        ok=False,
                        detail=(
                            "kernel.unprivileged_userns_clone is not 1 "
                            "(enable: echo 1 | sudo tee "
                            "/proc/sys/kernel/unprivileged_userns_clone)"
                        ),
                    )
                )
        except OSError:
            results.append(
                CheckResult(
                    label="userns",
                    ok=True,
                    detail="not checked (file unavailable)",
                )
            )

    def _check_mapping_privileges(self, results: list[CheckResult]) -> None:
        """Detect launchers that prevent setuid mapping helpers from working."""
        if os.geteuid() == 0:
            return
        try:
            status = Path("/proc/self/status").read_text()
        except OSError:
            return
        if re.search(r"^NoNewPrivs:\s*1$", status, re.MULTILINE) and re.search(
            r"^CapEff:\s*0+$", status, re.MULTILINE
        ):
            results.append(
                CheckResult(
                    label="rootless UID/GID mapping",
                    ok=False,
                    detail="NoNewPrivs=1 and no effective capabilities. "
                    "run aij from a regular host terminal so the uidmap helpers "
                    "can create the container namespace",
                )
            )

    def _check_helper(self, name: str, pkg: str, results: list[CheckResult]) -> None:
        if shutil.which(name):
            results.append(
                CheckResult(
                    label=name,
                    ok=True,
                    detail=f"found at {shutil.which(name)}",
                )
            )
        else:
            results.append(
                CheckResult(
                    label=name,
                    ok=False,
                    detail=f"not found (install: sudo apt install {pkg})",
                    fix=(f"apt-get install -y {pkg}",),
                )
            )

    def _check_subid(self, results: list[CheckResult]) -> None:
        user = pwd.getpwuid(os.getuid()).pw_name
        for f in ("/etc/subuid", "/etc/subgid"):
            found = False
            try:
                for line in Path(f).read_text().splitlines():
                    if line.startswith(f"{user}:"):
                        found = True
                        break
            except OSError:
                pass
            if found:
                results.append(
                    CheckResult(
                        label=f,
                        ok=True,
                        detail=f"entry for {user} present",
                    )
                )
            else:
                results.append(
                    CheckResult(
                        label=f,
                        ok=False,
                        detail=(
                            f"no entry for user '{user}' in {f} "
                            "(add: sudo usermod --add-subuids 100000-165535 "
                            f"--add-subgids 100000-165535 {user})"
                        ),
                        fix=(
                            "usermod --add-subuids 100000-165535 "
                            f"--add-subgids 100000-165535 {user}",
                        ),
                    )
                )

    def _check_firewall(self, results: list[CheckResult]) -> None:
        iptables = _host_which("iptables")
        nft = _host_which("nft")
        if iptables or nft:
            detail = f"iptables at {iptables}" if iptables else f"nft at {nft}"
            results.append(CheckResult(label="firewall", ok=True, detail=detail))
        else:
            results.append(
                CheckResult(
                    label="firewall",
                    ok=False,
                    detail=(
                        "neither iptables nor nft found "
                        "(install: sudo apt install iptables)"
                    ),
                    fix=("apt-get install -y iptables",),
                )
            )

    @property
    def apparmor_profile(self) -> Path:
        """AppArmor profile that lets this install's podman create user namespaces."""
        return _APPARMOR_DIR / f"aij-podman-{_path_tag(self.bin)}"

    def _check_apparmor(self, results: list[CheckResult]) -> None:
        try:
            restricted = _APPARMOR_USERNS.read_text().strip() == "1"
        except OSError:
            return
        if not restricted:
            return
        profile = self.apparmor_profile
        if profile.is_file() and str(self.bin) in profile.read_text():
            results.append(
                CheckResult(label="apparmor", ok=True, detail=f"profile {profile}")
            )
            return
        text = _APPARMOR_TEMPLATE.format(name=profile.name, binary=self.bin)
        results.append(
            CheckResult(
                label="apparmor",
                ok=False,
                detail=(
                    "the host restricts unprivileged user namespaces; "
                    f"aij's podman ({self.bin}) needs an AppArmor profile"
                ),
                fix=(
                    f"printf '%s' {shlex.quote(text)} > {profile}",
                    f"apparmor_parser -r {profile}",
                ),
            )
        )

    def setup_host(self, ask: Callable[[str], bool]) -> bool:
        """Fix failed host prerequisites with sudo, after one confirmation.

        Returns ``True`` when nothing is left to fix. Failures without a known
        fix are logged and make the result ``False``.
        """
        failed = [r for r in self.check_host() if not r.ok and r.severity == "error"]
        if not failed:
            return True
        commands: list[str] = []
        for r in failed:
            logger.warning("%s: %s", r.label, r.detail)
            for c in r.fix:
                if c not in commands:
                    commands.append(c)
        if len(commands) == 0 or any(not r.fix for r in failed):
            return False
        logger.info("aij will run as root (sudo):")
        for c in commands:
            logger.info("  %s", c.splitlines()[0] + (" ..." if "\n" in c else ""))
        if not ask("Set up the host now?"):
            return False
        script = "set -e\n" + "\n".join(commands) + "\n"
        result = self.runner(
            ["sudo", "sh", "-c", script], check=False, capture_output=False, text=True
        )
        if result.returncode != 0:
            logger.error("host setup failed (exit %d)", result.returncode)
            return False
        remaining = [r for r in self.check_host() if not r.ok and r.severity == "error"]
        for r in remaining:
            logger.error("%s: %s", r.label, r.detail)
        return not remaining

    def _warn_host_prereqs(self) -> None:
        """Log host prerequisite problems as warnings (non-blocking)."""
        for r in self.check_host():
            if not r.ok:
                logger.warning("%s: %s", r.label, r.detail)

    def env_overlay(self) -> dict[str, str]:
        """Build the isolation env overlay.

        ``CONTAINERS_*`` configs, ``XDG_RUNTIME_DIR``, ``XDG_CONFIG_HOME``
        — all redirecting podman state under the prefix.  ``PATH`` is
        prepended with the prefix ``bin`` so bundled helpers (pasta,
        fuse-overlayfs, crun) are found.
        """
        prefix = self.prefix
        etc = prefix / "etc" / "containers"
        env: dict[str, str] = {
            "XDG_RUNTIME_DIR": str(self.runtime_dir),
            "XDG_CONFIG_HOME": str(prefix / "etc"),
            "CONTAINERS_CONF": str(etc / "containers.conf"),
            "CONTAINERS_STORAGE_CONF": str(etc / "storage.conf"),
            "CONTAINERS_REGISTRIES_CONF": str(etc / "registries.conf"),
        }
        # sbin dirs last: netavark needs iptables/nft, which a user PATH
        # often lacks.
        parts = [str(prefix / "bin")]
        existing_path = os.environ.get("PATH", "")
        if existing_path:
            parts.append(existing_path)
        parts += [d for d in _SBIN_DIRS if d not in existing_path.split(":")]
        env["PATH"] = ":".join(parts)
        return env

    def render_configs(self, prefix: Path | None = None) -> None:
        """Write path-specific container configs.

        Writes ``containers.conf``, ``storage.conf``, ``registries.conf``,
        ``policy.json``, and ``seccomp.json`` into ``prefix/etc/containers/``.
        Also writes ``policy.json`` to ``$HOME/.config/containers/`` because
        the ``containers/image`` library hardcodes that path (no env var
        override exists).  Idempotent.
        """
        if prefix is None:
            prefix = self.prefix
        etc = prefix / "etc/containers"
        etc.mkdir(parents=True, exist_ok=True)

        storage_lines = [
            "[storage]",
            'driver = "overlay"',
            f'runroot = "{self.runtime_dir}/runroot"',
            f'graphroot = "{prefix}/data/storage"',
            "",
            "[storage.options.overlay]",
            f'mount_program = "{prefix}/bin/fuse-overlayfs"',
        ]
        (etc / "storage.conf").write_text("\n".join(storage_lines) + "\n")

        (etc / "containers.conf").write_text(
            "[engine]\n"
            f'conmon_path = ["{prefix}/lib/podman/conmon"]\n'
            f'runtime = "{prefix}/bin/crun"\n'
            'init_path = ""\n'
            f'helper_binaries_dir = ["{prefix}/lib/podman/"]\n'
            'events_logger = "file"\n'
            'cgroup_manager = "cgroupfs"\n'
            "\n"
            "[network]\n"
            'network_backend = "netavark"\n'
            "\n"
            "[containers]\n"
            f'seccomp_profile = "{prefix}/etc/containers/seccomp.json"\n'
        )

        share = prefix / "share/containers"
        defaults = (
            (
                "registries.conf",
                'unqualified-search-registries = ["docker.io"]\n',
            ),
            (
                "policy.json",
                '{"default":[{"type":"insecureAcceptAnything"}],'
                '"transports":{"docker-daemon":'
                '{"":[{"type":"insecureAcceptAnything"}]}}}\n',
            ),
            (
                "seccomp.json",
                '{"defaultAction":"SCMP_ACT_ALLOW"}\n',
            ),
        )
        for name, default_content in defaults:
            src = share / name
            if src.is_file():
                shutil.copyfile(src, etc / name)
            else:
                (etc / name).write_text(default_content)

        # policy.json must also be at $HOME/.config/containers/ — the
        # containers/image library hardcodes this path via homedir.Get()
        # and there is no env var override.  See ADR-005.
        home = Path.home()
        home_containers = home / ".config" / "containers"
        home_containers.mkdir(parents=True, exist_ok=True)
        home_policy = home_containers / "policy.json"
        if not home_policy.is_file():
            src = share / "policy.json"
            if src.is_file():
                shutil.copyfile(src, home_policy)
            else:
                home_policy.write_text(defaults[1][1])

    def cmd(
        self,
        *args: str,
        capture_output: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        """Run the podman binary with the env overlay.

        This is the single chokepoint through which every podman call flows.
        """
        return self.runner(
            [str(self.bin), *args],
            env={**os.environ, **self.env_overlay()},
            capture_output=capture_output,
            text=True,
            check=False,
        )
