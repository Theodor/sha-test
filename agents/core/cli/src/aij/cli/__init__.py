"""Command-line interface for aij.

``init``, ``check``, ``podman``, ``ls``, ``up`` and ``opencode`` are
implemented (they bootstrap and run the isolated Podman from
:mod:`aij.podman`, list the component catalog via :mod:`aij.catalog`, start a
profile, or run opencode in its pod). The remaining subcommands (``down``,
``sync``, ``checkout``) are empty stubs that log ``not
implemented yet`` (error) and exit with code 1. Telemetry (traces, metrics,
logs) and the stdout logging handler are initialised once per run in the Typer
callback so every command invocation is wired identically.

Each command is wrapped in an OTel span (see :func:`_command_span`) so an
``aij`` invocation is observable end-to-end when a collector is configured;
with no endpoint the spans are no-ops at near-zero cost.
"""

from __future__ import annotations

import contextlib
import logging
import os
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, NoReturn, cast

import typer
from opentelemetry.trace import Span, Status, StatusCode

from aij.core.logging import SUCCESS_LEVEL, get_logger
from aij.core.telemetry import get_telemetry, init_telemetry

if TYPE_CHECKING:
    from collections.abc import Generator

    from aij.catalog.access import Plan
    from aij.catalog.catalog import Catalog
    from aij.catalog.selection import Selection
    from aij.podman.env import CheckResult, Podman

app = typer.Typer(
    name="aij",
    help="Configure and run opencode and other development services in Podman.",
    no_args_is_help=True,
)

logger = get_logger("aij.cli")

_NOT_IMPLEMENTED = "not implemented yet"

OPENCODE_CONTAINER = "opencode-opencode"
OPENCODE_URL = "http://127.0.0.1:4096"
OPENCODE_POD = "opencode"
DEFAULT_PROFILE = "proj"
LOCAL_OPENCODE = "opencode.local.json"
LOCAL_PROJ_ENV = "proj_env.local.yaml"
LOCAL_ACCESS = "access.local.yaml"
_OPENCODE = ("opencode", "opencode")  # the agents' pod and its container


def _proj_home() -> Path:
    """Return the workspace (``$PROJ_HOME``, default ``~/work``); exit if absent.

    The workspace is any directory holding the project's repositories. aij's
    own clone is ``$AIJ_HOME``; per-workspace state lives in ``$PROJ_HOME/.aij``.
    """
    home = Path(os.getenv("PROJ_HOME") or Path.home() / "work")
    if not home.is_dir():
        logger.error("workspace %s does not exist (set PROJ_HOME)", home)
        raise typer.Exit(code=1)
    return home


def _workspace_dir() -> Path:
    """Return ``$PROJ_HOME`` (default ``~/work``) without requiring it to exist."""
    return Path(os.getenv("PROJ_HOME") or Path.home() / "work")


def _stored_profile(proj_home: Path) -> str | None:
    """Return the profile the workspace last started (``.aij/profile``)."""
    path = proj_home / ".aij" / "profile"
    name = path.read_text().strip() if path.is_file() else ""
    return name or None


def _pick_profile(arg: str | None) -> str:
    """Return the named profile, else the workspace's, else ``proj``."""
    return arg or _stored_profile(_workspace_dir()) or DEFAULT_PROFILE


def _owners_file(podman: Podman) -> Path:
    return podman.aij_home / ".local" / "pods.json"


@contextlib.contextmanager
def _lifecycle_lock(podman: Podman) -> Generator[None]:
    """Serialize lifecycle decisions across all workspaces sharing this Podman."""
    import fcntl

    path = _owners_file(podman).with_suffix(".lock")
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def _owners(podman: Podman) -> dict[str, dict[str, str]]:
    """Which workspace and profile started each pod (shared by all workspaces).

    All workspaces of one ``$AIJ_HOME`` share its Podman, and pods have fixed
    names (the opencode pod also a fixed port), so one workspace's ``aij up``
    would replace another's pods; this record lets aij refuse instead.
    """
    import json

    path = _owners_file(podman)
    try:
        data: object = json.loads(path.read_text()) if path.is_file() else {}
    except (OSError, ValueError) as exc:
        logger.error("cannot read pod ownership from %s: %s", path, exc)
        raise typer.Exit(code=1) from exc
    if isinstance(data, dict):
        owners = cast("dict[str, object]", data)
        if all(
            isinstance(owner, dict)
            and isinstance(cast("dict[str, object]", owner).get("workspace"), str)
            and cast("dict[str, object]", owner)["workspace"]
            for owner in owners.values()
        ):
            return cast("dict[str, dict[str, str]]", owners)
    logger.error("invalid pod ownership record in %s", path)
    raise typer.Exit(code=1)


def _set_owners(podman: Podman, names: list[str], owner: dict[str, str] | None) -> None:
    """Record ``owner`` for ``names`` (``None``: forget them)."""
    import json

    owners = _owners(podman)
    for name in names:
        if owner is None:
            owners.pop(name, None)
        else:
            owners[name] = owner
    path = _owners_file(podman)
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        pending = Path(tmp) / path.name
        pending.write_text(json.dumps(owners, indent=1, sort_keys=True) + "\n")
        pending.replace(path)


def _foreign_pods(
    podman: Podman, proj_home: Path, states: dict[str, str]
) -> dict[str, dict[str, str]]:
    """Existing pods among ``states`` that another workspace started."""
    owners = _owners(podman)
    return {
        name: owners[name]
        for name, state in states.items()
        if state != "missing"
        and name in owners
        and Path(owners[name]["workspace"]).resolve() != proj_home.resolve()
    }


def _refuse_foreign(foreign: dict[str, dict[str, str]]) -> NoReturn:
    for name, owner in foreign.items():
        logger.error(
            "pod %s runs for workspace %s (profile %s)",
            name,
            owner.get("workspace", "?"),
            owner.get("profile", "?"),
        )
    workspace = next(iter(foreign.values())).get("workspace", "?")
    logger.error(
        "one workspace's pods run at a time (fixed pod names, port 4096); "
        "stop them there first: PROJ_HOME=%s aij down",
        workspace,
    )
    raise typer.Exit(code=1)


def _not_implemented() -> None:
    logger.error(_NOT_IMPLEMENTED)
    raise typer.Exit(code=1)


@contextlib.contextmanager
def _command_span(
    name: str,
    **attributes: str | int | bool,
) -> Generator[Span]:
    """Wrap a command body in an OTel span.

    ``typer.Exit`` with a non-zero code is a control-flow exit, not a bug: the
    span is marked ERROR but no exception is recorded, keeping the trace
    clean. A zero-code exit is success. Any other exception is a real bug: the
    span is marked ERROR and the exception propagates. With no OTel endpoint
    configured the span is a no-op (see :mod:`aij.core.telemetry`).
    """
    with get_telemetry().tracer.start_as_current_span(name) as span:
        for key, value in attributes.items():
            span.set_attribute(f"aij.{key}", value)
        try:
            yield span
        except typer.Exit as exc:
            if exc.exit_code != 0:
                span.set_status(Status(StatusCode.ERROR, f"exit {exc.exit_code}"))
            raise
        except Exception:
            span.set_status(Status(StatusCode.ERROR))
            raise


@app.callback()
def bootstrap() -> None:
    """Initialise telemetry and logging for the run."""
    init_telemetry("aij-cli", log_level=os.getenv("AIJ_LOG_LEVEL"))


@app.command()
def init() -> None:
    """Install aij's Podman under $AIJ_HOME and verify OS requirements."""
    with _command_span("init"):
        from aij.podman.env import Podman

        try:
            Podman().ensure()
        except (FileNotFoundError, RuntimeError) as exc:
            logger.error("%s", exc)
            logger.error("see docs/guide/install.md for setup instructions")
            raise typer.Exit(code=1) from exc
        logger.log(SUCCESS_LEVEL, "podman installed and configured")


@app.command()
def check(
    profile: Annotated[str | None, typer.Argument(help="Profile name")] = None,
    *,
    offline: Annotated[
        bool,
        typer.Option(
            "--offline",
            help="Skip all HTTP probes, including the local OpenCode server",
        ),
    ] = False,
) -> None:
    """Check the installation, then the workspace's configuration and pods.

    Changes nothing. Each item says what was found; each problem says how to
    fix it. Exit 1 when something is wrong (warnings do not count).
    """
    with _command_span("check", offline=offline) as span:
        from aij.podman.env import Podman

        podman = Podman()
        installed = podman.check()
        if not installed:
            logger.error("see docs/guide/install.md for setup instructions")
        workspace_ok = True
        if (podman.aij_home / "components").is_dir():
            logger.info("workspace and configuration:")
            results = _workspace_checks(_pick_profile(profile), podman, offline=offline)
            for r in results:
                _log_check(r)
            errors = sum(1 for r in results if not r.ok and r.severity == "error")
            warnings = sum(1 for r in results if not r.ok and r.severity != "error")
            workspace_ok = errors == 0
            if errors or warnings:
                logger.info("%d problem(s), %d warning(s)", errors, warnings)
        if not (installed and workspace_ok):
            span.set_status(Status(StatusCode.ERROR, "check failed"))
            raise typer.Exit(code=1)
        logger.log(SUCCESS_LEVEL, "all checks passed")


def _log_check(r: CheckResult) -> None:
    if r.ok:
        logger.log(SUCCESS_LEVEL, "%s: %s", r.label, r.detail)
    elif r.severity == "error":
        logger.error("%s: %s", r.label, r.detail)
    else:
        logger.warning("%s: %s", r.label, r.detail)


def _catalog_checks(catalog: Catalog) -> list[CheckResult]:
    from aij.catalog.resolver import CycleError, ResolutionError
    from aij.catalog.selection import resolve_profile
    from aij.cli import setup_check as sc

    issues = {f"{e.identity}: {e.message}" for e in catalog.errors}
    for component in catalog.components.values():
        if component.kind in ("profile", "repo"):
            try:
                issues.update(resolve_profile(catalog, component.identity).errors)
            except (CycleError, ResolutionError) as exc:
                issues.add(str(exc))
    return [
        sc.bad("catalog", issue, "fix the named component") for issue in sorted(issues)
    ]


def _workspace_checks(
    profile: str, podman: Podman, *, offline: bool
) -> list[CheckResult]:
    """Everything after the installation; see :mod:`aij.cli.setup_check`."""
    import json

    from aij.catalog.catalog import Catalog
    from aij.catalog.projenv import load_yaml_mapping, render_proj_env
    from aij.catalog.resolver import CycleError, ResolutionError
    from aij.catalog.selection import resolve_profile
    from aij.cli import setup_check as sc
    from aij.opencode.render import render_opencode

    proj_home = Path(os.getenv("PROJ_HOME") or Path.home() / "work")
    if not proj_home.is_dir():
        return [
            sc.bad(
                "workspace",
                f"{proj_home} does not exist",
                f"mkdir -p {proj_home} and clone the repositories into it, "
                "or set PROJ_HOME",
            )
        ]
    stored = _stored_profile(proj_home)
    results = [
        sc.ok(
            "workspace",
            f"{proj_home}; profile {profile}"
            + ("" if stored in (None, profile) else f" (the workspace runs {stored})"),
        )
    ]
    catalog = Catalog.load(podman.aij_home / "components")
    results.extend(_catalog_checks(catalog))
    results.extend(_broken_links(proj_home / ".aij" / "rendered"))
    try:
        selection = resolve_profile(catalog, profile)
    except (CycleError, ResolutionError) as exc:
        return [*results, sc.bad("profile", str(exc), "aij ls lists the components")]
    if selection.errors:
        return results
    env = {"AIJ_HOME": str(podman.aij_home), **_known_env(selection, proj_home)}
    local_oc, local_env = proj_home / LOCAL_OPENCODE, proj_home / LOCAL_PROJ_ENV
    with tempfile.TemporaryDirectory(prefix="aij-check-") as tmp_name:
        tmp = Path(tmp_name)
        quiet = logging.getLogger("aij.opencode")
        level = quiet.level
        quiet.setLevel(logging.ERROR)
        try:
            rendered = render_opencode(selection, tmp / "oc", local_oc, env)
            env_file = render_proj_env(
                selection, local_env, tmp / "oc" / "proj_env.yaml"
            )
            team_file = render_proj_env(selection, tmp / "none", tmp / "team.yaml")
        except (ValueError, TypeError) as exc:
            return [
                *results,
                sc.bad("configuration", str(exc), "fix the file named; aij config"),
            ]
        finally:
            quiet.setLevel(level)
        mine = [
            p.name
            for p in (local_oc, local_env, proj_home / LOCAL_ACCESS)
            if p.is_file()
        ]
        results.append(
            sc.ok(
                "configuration",
                "renders; your overrides: " + (", ".join(mine) or "none"),
            )
        )
        oc_text = rendered.opencode_json.read_text() if rendered.opencode_json else "{}"
        config = cast("dict[str, object]", json.loads(oc_text))
        results += sc.agents(config, rendered.opencode_dir)
        results += sc.models(config)
        if offline:
            results.append(sc.ok("network", "skipped (--offline)"))
        else:
            results += _network_checks(selection, config, env)
        if env_file is not None:
            proj_env = load_yaml_mapping(env_file)
            team_env = load_yaml_mapping(team_file) if team_file else {}
            results += sc.repositories(proj_env, proj_home)
            results += sc.tools(proj_env, team_env)
        results += _running_checks(
            podman, proj_home, selection, tmp / "oc", offline=offline
        )
    return results


def _network_checks(
    selection: Selection, config: dict[str, object], env: dict[str, str]
) -> list[CheckResult]:
    """Ask the model gateways and the remote MCP servers."""
    import json

    from aij.cli import setup_check as sc
    from aij.opencode.render import drop_unset_servers

    fragments: dict[str, object] = {}
    for m in selection.mcp_servers:
        with contextlib.suppress(OSError, ValueError):
            fragments[m.name] = json.loads((m.path / "mcp.json").read_text())
    left_out = dict(drop_unset_servers({"mcp": {"servers": fragments}}, env))
    return [
        *sc.gateways(config, env, sc.http),
        *sc.remote_servers(config, left_out, env, sc.http),
    ]


def _server_check() -> CheckResult:
    from aij.cli import setup_check as sc

    status, _ = sc.http("GET", OPENCODE_URL, {}, None)
    if status is None:
        return sc.bad(
            "opencode server",
            f"no answer at {OPENCODE_URL}",
            "aij podman logs opencode-opencode; then aij up --force",
        )
    return sc.ok("opencode server", f"answers at {OPENCODE_URL}")


def _render_drift(live: Path, expected_dir: Path) -> list[CheckResult]:
    from aij.cli import setup_check as sc

    results: list[CheckResult] = []
    for name in ("opencode.json", "proj_env.yaml"):
        expected = expected_dir / name
        actual = live / name
        if actual.is_file() != expected.is_file() or (
            expected.is_file() and actual.read_bytes() != expected.read_bytes()
        ):
            results.append(
                sc.warn(
                    "configuration", f"{name} changed since the last aij up", "aij up"
                )
            )
    return results


def _broken_links(live: Path) -> list[CheckResult]:
    from aij.cli import setup_check as sc

    results: list[CheckResult] = []
    for link in (live / ".opencode").rglob("*"):
        if link.is_symlink() and not link.exists():
            results.append(
                sc.bad(
                    "configuration",
                    f"broken rendered symlink: {link}",
                    "aij up --force",
                )
            )
    return results


def _running_checks(
    podman: Podman,
    proj_home: Path,
    selection: Selection,
    expected_dir: Path,
    *,
    offline: bool,
) -> list[CheckResult]:
    """Whether the pods run what the configuration says now."""
    from aij.cli import setup_check as sc
    from aij.podman.kube import pod_names, pod_states

    live = proj_home / ".aij" / "rendered"
    kube_yaml = live / "kube.yaml"
    if not (proj_home / ".aij" / "up.json").is_file() or not kube_yaml.is_file():
        return [sc.warn("pods", "not started", "aij up (or aij opencode)")]
    if podman.installed_version() is None:
        return [sc.warn("pods", "aij's Podman is not installed", "aij up installs it")]
    states = pod_states(podman, pod_names(kube_yaml))
    foreign = _foreign_pods(podman, proj_home, states)
    if foreign:
        workspace = next(iter(foreign.values())).get("workspace", "?")
        return [
            sc.bad(
                "pods",
                f"{', '.join(foreign)} run for another workspace, {workspace}",
                f"PROJ_HOME={workspace} aij down, then aij up here",
            )
        ]
    down = [f"{n} {s}" for n, s in states.items() if s != "Running"]
    if down:
        return [sc.bad("pods", "not running: " + ", ".join(down), "aij up")]
    results = [sc.ok("pods", "running: " + ", ".join(states))]
    if OPENCODE_POD in states:
        _write_access_instruction(expected_dir / "opencode.json", proj_home)
        if not offline:
            results.append(_server_check())
    results.extend(_render_drift(live, expected_dir))
    env_file = expected_dir / "proj_env.yaml"
    if env_file.is_file():
        the_plan = _access_plan(selection, proj_home, podman.aij_home, env_file)
        drift = _running_drift(podman, the_plan, proj_home) or []
        if drift:
            results.append(
                sc.warn(
                    "access",
                    "the running opencode's file access differs: " + "; ".join(drift),
                    "aij up",
                )
            )
    return results


@app.command()
def ls(
    path: Annotated[
        str | None,
        typer.Option("--path", help="Path to the components directory"),
    ] = None,
) -> None:
    """List all components and their direct dependencies (pods first)."""
    with _command_span("ls", path=path or ""):
        from aij.catalog.catalog import Catalog

        catalog = Catalog.load(Path(path) if path else None)
        if not catalog.components:
            logger.error("no components found in %s", catalog.components_dir)
            raise typer.Exit(code=1)
        for comp in [*catalog.pods(), *catalog.others()]:
            typer.echo(comp.identity)
            for dep in sorted(comp.dependencies):
                typer.echo(f"  \u2192 {dep}")
        for err in catalog.errors:
            logger.warning("%s: %s", err.identity, err.message)


def _ask(question: str, *, default: bool = True) -> bool:
    """Yes/no prompt; ``AIJ_ASSUME_YES`` answers yes, no tty answers no."""
    if os.getenv("AIJ_ASSUME_YES"):
        logger.info("%s [auto-yes] (AIJ_ASSUME_YES)", question)
        return True
    if not sys.stdin.isatty():
        logger.info("%s [auto-no] (no tty)", question)
        return False
    return typer.confirm(question, default=default)


_SECRET_WORDS = ("KEY", "PASSWORD", "TOKEN", "SECRET")


@dataclass(frozen=True)
class _Ready:
    podman: Podman
    proj_home: Path
    selection: Selection
    env: dict[str, str]


def _setup(profile_name: str) -> _Ready:
    """Everything ``up`` needs, installing and asking for what is missing.

    Downloads Podman, fixes host prerequisites with sudo after one
    confirmation, creates the workspace, and asks once for each unset variable
    the profile declares (saved under ``$PROJ_HOME/.aij/secrets``).
    """
    from aij.catalog.catalog import Catalog
    from aij.catalog.resolver import CycleError, ResolutionError
    from aij.catalog.selection import resolve_profile
    from aij.podman.env import Podman

    podman = Podman()
    try:
        podman.ensure()
    except (FileNotFoundError, RuntimeError, OSError) as exc:
        logger.error("%s", exc)
        logger.error("see docs/guide/install.md for setup instructions")
        raise typer.Exit(code=1) from exc
    if not podman.setup_host(_ask):
        logger.error("the host is not ready for rootless podman (see above)")
        logger.error("see docs/guide/install.md for setup instructions")
        raise typer.Exit(code=1)

    proj_home = Path(os.getenv("PROJ_HOME") or Path.home() / "work")
    if not proj_home.is_dir():
        if not _ask(f"Create the workspace {proj_home}?"):
            logger.error("workspace %s does not exist (set PROJ_HOME)", proj_home)
            raise typer.Exit(code=1)
        proj_home.mkdir(parents=True)

    _carry_over_legacy(proj_home, podman.aij_home / "components")

    catalog = Catalog.load(podman.aij_home / "components")
    try:
        selection = resolve_profile(catalog, profile_name)
    except (ResolutionError, CycleError) as exc:
        logger.error("%s", exc)
        raise typer.Exit(code=1) from exc
    if selection.errors:
        for err in selection.errors:
            logger.error("%s", err)
        raise typer.Exit(code=1)

    env = _resolve_env(selection, proj_home / ".aij")
    return _Ready(podman, proj_home, selection, env)


def _carry_over_legacy(proj_home: Path, components: Path) -> None:
    """Once per workspace: carry a compiler-agents setup's local changes over.

    ``proj_env.yaml`` changes become ``proj_env.local.yaml`` (after asking);
    ``opencode.json`` changes (OpenCode 1.x format) are shown for the user to
    move into ``opencode.local.json`` by hand.
    """
    from aij.cli.legacy import as_json, as_yaml, find_changes

    marker = proj_home / ".aij" / "legacy-checked"
    if marker.exists():
        return
    found = find_changes(proj_home, components)
    if found.proj_env is None and found.opencode is None:
        return
    logger.info("found a compiler-agents setup in %s", proj_home)
    if found.proj_env is not None:
        local = proj_home / LOCAL_PROJ_ENV
        if not found.proj_env:
            logger.info("proj_env.yaml: no local changes; nothing to carry over")
        elif local.exists():
            logger.info("proj_env.yaml: changes found, but %s exists; kept", local)
        else:
            logger.info(
                "proj_env.yaml: your changes against the compiler-agents template:\n%s",
                as_yaml(found.proj_env).rstrip(),
            )
            if _ask(f"Save them as {local}?"):
                local.write_text(
                    "# Your changes to the team's proj_env.yaml"
                    " (carried over from compiler-agents).\n" + as_yaml(found.proj_env)
                )
                logger.log(SUCCESS_LEVEL, "wrote %s", local)
    if found.opencode is not None:
        if not found.opencode:
            logger.info("opencode.json: no local changes; nothing to carry over")
        else:
            logger.warning(
                "opencode.json (OpenCode 1.x, not used by aij): your changes "
                "against the compiler-agents template:\n%s\nMove what you still "
                "need into %s (OpenCode 2.x format; see docs/guide/customize.md)",
                as_json(found.opencode),
                proj_home / LOCAL_OPENCODE,
            )
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text("compiler-agents files compared; see aij config\n")


def _resolve_env(selection: Selection, state: Path) -> dict[str, str]:
    """Resolve declared variables, asking once for each unset one (tty only)."""
    from aij.catalog.env import declared_env, resolve_env, store_value

    declared = declared_env(selection)
    env, missing = resolve_env(declared, os.environ, state)
    if missing and sys.stdin.isatty():
        for var in missing:
            hide = any(w in var.name for w in _SECRET_WORDS)
            hint = f" ({var.obtain})" if var.obtain else ""
            value = typer.prompt(f"{var.name}{hint}", hide_input=hide).strip()
            if value:
                store_value(state, var.name, value)
        env, missing = resolve_env(declared, os.environ, state)
    if missing:
        for var in missing:
            logger.error("%s is not set: %s", var.name, var.obtain or "set it")
        raise typer.Exit(code=1)
    return env


def _known_env(selection: Selection, proj_home: Path) -> dict[str, str]:
    """Return the declared variables that are set, without asking for the others."""
    from aij.catalog.env import declared_env, resolve_env

    env, _ = resolve_env(
        declared_env(selection), os.environ, proj_home / ".aij", generate=False
    )
    return env


@app.command()
def setup(
    profile: Annotated[str | None, typer.Argument(help="Profile name")] = None,
) -> None:
    """Install and configure everything a profile needs (asks once for sudo)."""
    with _command_span("setup", profile=profile or ""):
        ready = _setup(_pick_profile(profile))
        logger.log(
            SUCCESS_LEVEL,
            "ready: workspace %s; next: aij up, then aij opencode",
            ready.proj_home,
        )


@dataclass(frozen=True)
class _Up:
    ready: _Ready
    restarted: bool
    since: str


_SHOWN = 5


def _restart_reason(
    old: dict[str, object] | None,
    digests: dict[str, str],
    states: dict[str, str],
    drift: list[str] | None = None,
) -> str | None:
    """Why the pods must be (re)started, or ``None`` when they need not be."""
    from aij.podman.kube import changed

    if old is None:
        return "first start"
    old_digests = old.get("digests")
    diff = changed(
        cast("dict[str, str]", old_digests) if isinstance(old_digests, dict) else {},
        digests,
    )
    if diff:
        shown = ", ".join(diff[:_SHOWN])
        if len(diff) > _SHOWN:
            shown += f" and {len(diff) - _SHOWN} more"
        return f"changed: {shown}"
    down = [f"{n} {st}" for n, st in states.items() if st != "Running"]
    if down:
        return "not running: " + ", ".join(down)
    if drift:
        return "the running opencode's file access differs from the rules"
    return None


def _server_password(proj_home: Path) -> str | None:
    value = os.getenv("OPENCODE_SERVER_PASSWORD")
    if value:
        return value
    stored = proj_home / ".aij" / "secrets" / "OPENCODE_SERVER_PASSWORD"
    return stored.read_text().strip() if stored.is_file() else None


def _api_get(path: str, password: str | None) -> object:
    """GET ``path`` from the opencode server as JSON; ``None`` on any failure."""
    import base64
    import json
    import urllib.request

    request = urllib.request.Request(OPENCODE_URL + path)  # noqa: S310 (fixed local URL)
    if password:
        token = base64.b64encode(f"opencode:{password}".encode()).decode()
        request.add_header("Authorization", f"Basic {token}")
    try:
        with urllib.request.urlopen(request, timeout=3) as response:  # noqa: S310
            return json.loads(response.read())
    except OSError, ValueError:
        return None


def _data(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        return {}
    inner = cast("dict[str, object]", value).get("data")
    return cast("dict[str, object]", inner) if isinstance(inner, dict) else {}


def _in_use(podman: Podman, proj_home: Path) -> list[str]:
    """List what restarting opencode would interrupt: sessions, open TUIs."""
    found: list[str] = []
    password = _server_password(proj_home)
    active = _api_get("/api/session/active", password)
    if not isinstance(active, dict) or not isinstance(
        cast("dict[str, object]", active).get("data"), dict
    ):
        found.append("could not determine active sessions")
    for sid in _data(cast("object", active)):
        title = _data(_api_get(f"/api/session/{sid}", password)).get("title")
        found.append(f"running session: {title if isinstance(title, str) else sid}")
    result = podman.cmd(
        "container",
        "inspect",
        "--format",
        "{{len .ExecIDs}}",
        OPENCODE_CONTAINER,
        capture_output=True,
    )
    attached = result.stdout.strip() if result.returncode == 0 else ""
    if not attached.isdigit():
        found.append("could not determine attached terminals")
    elif int(attached) > 0:
        found.append(f"attached terminals (aij opencode): {attached}")
    return found


def _announce_restart(
    podman: Podman, proj_home: Path, reason: str, drift: list[str], *, force: bool
) -> None:
    logger.info("starting pods (%s)", reason)
    for line in drift:
        logger.info("  access %s", line)
    if not force:
        _confirm_restart(podman, proj_home)


def _confirm_restart(podman: Podman, proj_home: Path) -> None:
    """Ask before a restart would interrupt work; exit 1 when the answer is no."""
    _confirm_stop(
        podman,
        proj_home,
        "Restart now?",
        "not restarted: opencode keeps its old configuration. Run aij up again "
        "when it is idle, or aij up --force to restart now.",
    )


def _confirm_stop(podman: Podman, proj_home: Path, question: str, refused: str) -> None:
    """Ask before stopping opencode would interrupt work; exit 1 on no."""
    if not _opencode_running(podman):
        return
    in_use = _in_use(podman, proj_home)
    if not in_use:
        return
    logger.warning("opencode is in use; stopping it interrupts:")
    for line in in_use:
        logger.warning("  %s", line)
    if not _ask(question, default=False):
        logger.error("%s", refused)
        raise typer.Exit(code=1)


def _fail(podman: Podman, step: str, detail: str) -> NoReturn:
    from aij.podman.kube import container_log_tail

    logger.error("%s failed: %s", step, detail)
    tail = container_log_tail(podman, OPENCODE_CONTAINER)
    if tail:
        logger.error("last lines of %s's log:\n%s", OPENCODE_CONTAINER, tail)
    logger.error("full log: aij podman logs %s", OPENCODE_CONTAINER)
    raise typer.Exit(code=1)


def _render_and_build(
    ready: _Ready, rendered: Path
) -> tuple[Path, Plan | None, list[str]]:
    """Render the profile into ``.aij/rendered`` and build its images.

    Returns the ``kube.yaml``, the access plan and the image tags.
    """
    from aij.catalog.projenv import render_proj_env
    from aij.opencode.render import render_opencode
    from aij.podman.kube import ImageBuildSpec, build_images, render_kube_yaml

    podman, proj_home, selection = ready.podman, ready.proj_home, ready.selection
    env = {"AIJ_HOME": str(podman.aij_home), **ready.env}
    try:
        render_opencode(selection, rendered, proj_home / LOCAL_OPENCODE, env)
        render_proj_env(
            selection, proj_home / LOCAL_PROJ_ENV, rendered / "proj_env.yaml"
        )
    except (ValueError, TypeError) as exc:
        logger.error("%s", exc)
        raise typer.Exit(code=1) from exc
    kube_yaml = rendered / "kube.yaml"
    render_kube_yaml(selection.native_k8s_manifest_paths, proj_home, kube_yaml, env)
    the_plan = _apply_access(
        selection, proj_home, podman.aij_home, kube_yaml, ready.env
    )
    specs = [ImageBuildSpec(f"localhost/{c.name}", c.path) for c in selection.images]
    try:
        build_images(podman, specs)
    except RuntimeError as exc:
        _fail(podman, "image build", str(exc))
    return kube_yaml, the_plan, [s.tag for s in specs]


def _lifecycle_states(podman: Podman, names: list[str]) -> dict[str, str]:
    from aij.podman.kube import pod_states

    states = pod_states(podman, names)
    unknown = [name for name, state in states.items() if state == "unknown"]
    if unknown:
        logger.error("could not inspect pods: %s", ", ".join(unknown))
        raise typer.Exit(code=1)
    return states


def _stop_left_over(podman: Podman, proj_home: Path, names: list[str]) -> None:
    """Remove this workspace's pods that the new profile does not have."""
    states = _lifecycle_states(podman, names)
    foreign = _foreign_pods(podman, proj_home, states)
    mine = [n for n, s in states.items() if s != "missing" and n not in foreign]
    for name in mine:
        logger.info("stopping pod %s: not in this profile", name)
        if podman.cmd("pod", "rm", "--force", name).returncode != 0:
            logger.error("could not remove pod %s", name)
            raise typer.Exit(code=1)
        _set_owners(podman, [name], None)


def _mark_started(
    proj_home: Path,
    profile_name: str,
    digests: dict[str, str],
) -> str:
    """Record the successful start time, rendered digests and active profile."""
    import datetime
    import json

    stamp = proj_home / ".aij" / "up.json"
    now = datetime.datetime.now().astimezone().isoformat(timespec="seconds")
    stamp.write_text(
        json.dumps({"time": now, "profile": profile_name, "digests": digests}, indent=1)
        + "\n"
    )
    (proj_home / ".aij" / "profile").write_text(profile_name + "\n")
    return now


def _up(profile_name: str, *, force: bool = False) -> _Up:
    """Render, build and (re)start a profile's pods when needed (after setup)."""
    from aij.podman.env import Podman

    with _lifecycle_lock(Podman()):
        return _up_locked(profile_name, force=force)


def _up_locked(profile_name: str, *, force: bool) -> _Up:
    ready = _setup(profile_name)
    previous = _stored_profile(ready.proj_home)
    if previous and previous != profile_name:
        logger.info(
            "switching this workspace from profile %s to %s", previous, profile_name
        )
    state = ready.proj_home / ".aij"
    state.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="candidate-", dir=state) as candidate:
        return _start_candidate(ready, profile_name, Path(candidate), force=force)


def _previous_pods(podman: Podman, proj_home: Path) -> set[str]:
    from aij.podman.kube import pod_names

    kube = proj_home / ".aij" / "rendered" / "kube.yaml"
    names: set[str] = set(pod_names(kube)) if kube.is_file() else set()
    return names.union(
        name
        for name, owner in _owners(podman).items()
        if Path(owner["workspace"]).resolve() == proj_home.resolve()
    )


def _start_candidate(
    ready: _Ready, profile_name: str, candidate: Path, *, force: bool
) -> _Up:
    import json

    from aij.catalog import access
    from aij.podman.kube import fingerprints, play, pod_names, pod_states

    podman, proj_home, selection = ready.podman, ready.proj_home, ready.selection
    rendered = proj_home / ".aij" / "rendered"
    old_names = _previous_pods(podman, proj_home)
    kube_yaml, the_plan, tags = _render_and_build(ready, candidate)
    stamp = proj_home / ".aij" / "up.json"
    old: dict[str, object] | None = None
    if stamp.is_file():
        with contextlib.suppress(ValueError):
            old = cast("dict[str, object]", json.loads(stamp.read_text()))
    inputs = {
        "rendered config": candidate,
        LOCAL_OPENCODE: proj_home / LOCAL_OPENCODE,
        LOCAL_PROJ_ENV: proj_home / LOCAL_PROJ_ENV,
        LOCAL_ACCESS: proj_home / LOCAL_ACCESS,
    }
    inputs.update({ident: c.path for ident, c in selection.components.items()})
    digests = fingerprints(podman, inputs, tags)
    names = pod_names(kube_yaml)
    states = _lifecycle_states(podman, names)
    foreign = _foreign_pods(podman, proj_home, states)
    if foreign:
        _refuse_foreign(foreign)
    drift = _access_drift(podman, the_plan, kube_yaml)
    old_profile = old.get("profile") if old else None
    if force:
        reason: str | None = "forced"
    elif old is not None and old_profile not in (None, profile_name):
        reason = f"profile changed: {old_profile} -> {profile_name}"
    else:
        reason = _restart_reason(old, digests, states, drift)
    if reason is None and _live_render_changed(candidate, rendered):
        reason = "live configuration changed"
    if reason is None and old is not None:
        (proj_home / ".aij" / "profile").write_text(profile_name + "\n")
        return _Up(ready, restarted=False, since=str(old.get("time", "?")))

    _announce_restart(
        podman,
        proj_home,
        f"{reason}",
        drift,
        force=force or OPENCODE_POD not in old_names.union(names),
    )
    if the_plan:
        access.create_missing_dirs(
            _access_plan(
                selection, proj_home, podman.aij_home, candidate / "proj_env.yaml"
            ),
            proj_home,
        )
        (candidate / ".opencode").mkdir(exist_ok=True)
    _publish_candidate(candidate, rendered)
    kube_yaml = rendered / "kube.yaml"
    stamp.unlink(missing_ok=True)
    _stop_left_over(podman, proj_home, sorted(old_names.difference(names)))
    _set_owners(
        podman, names, {"workspace": str(proj_home.resolve()), "profile": profile_name}
    )
    try:
        play(podman, kube_yaml)
    except RuntimeError as exc:
        _fail(podman, "pod start", str(exc))
    states = pod_states(podman, names)
    down = [f"{n} {st}" for n, st in states.items() if st != "Running"]
    if down:
        _fail(podman, "pod start", "not running: " + ", ".join(down))
    now = _mark_started(proj_home, profile_name, digests)
    return _Up(ready, restarted=True, since=now)


def _live_render_changed(candidate: Path, live: Path) -> bool:
    """Compare generated files and links while allowing OpenCode runtime files."""
    for expected in candidate.rglob("*"):
        actual = live / expected.relative_to(candidate)
        if expected.is_symlink():
            if not actual.is_symlink() or actual.readlink() != expected.readlink():
                return True
        elif expected.is_file():
            if (
                actual.is_symlink()
                or not actual.is_file()
                or actual.read_bytes() != expected.read_bytes()
            ):
                return True
        elif not actual.is_dir() or actual.is_symlink():
            return True
    return False


def _publish_candidate(candidate: Path, rendered: Path) -> None:
    """Move the approved tree into place, preserving relative symlink targets."""
    with tempfile.TemporaryDirectory(dir=rendered.parent) as tmp:
        previous = Path(tmp) / "previous"
        if rendered.exists():
            rendered.rename(previous)
        try:
            candidate.rename(rendered)
        except OSError:
            if previous.exists():
                previous.rename(rendered)
            raise


def _access_plan(
    selection: Selection, proj_home: Path, aij_home: Path, env_file: Path
) -> Plan:
    from aij.catalog import access
    from aij.catalog.projenv import load_yaml_mapping

    proj_env = load_yaml_mapping(env_file) if env_file.is_file() else {}
    return access.plan(
        proj_home=proj_home,
        aij_home=aij_home,
        proj_env=proj_env,
        team=access.team_file(selection),
        local=proj_home / LOCAL_ACCESS,
    )


def _apply_access(
    selection: Selection,
    proj_home: Path,
    aij_home: Path,
    kube_yaml: Path,
    env: dict[str, str],
) -> Plan | None:
    """Mount what the access rules allow into the opencode container."""
    from aij.catalog import access
    from aij.catalog.env import declared_env
    from aij.podman.kube import pod_names

    if "opencode" not in pod_names(kube_yaml):
        return None
    rendered = kube_yaml.parent
    try:
        the_plan = access.planned_dirs(
            _access_plan(selection, proj_home, aij_home, rendered / "proj_env.yaml"),
            proj_home,
        )
    except ValueError as exc:
        logger.error("%s", exc)
        raise typer.Exit(code=1) from exc
    for rule in the_plan.missing:
        logger.info("not mounted (does not exist): %s (%s)", rule.path, rule.source)
    container_env = {
        name: env[name]
        for name, spec in declared_env(selection).items()
        if "pod_opencode" in spec.pods
    }
    access.apply_to_kube(kube_yaml, *_OPENCODE, the_plan.mounts, container_env)
    note = rendered / "access.md"
    note.write_text(access.describe(the_plan))
    _write_access_instruction(rendered / "opencode.json", proj_home)
    return the_plan


def _write_access_instruction(config: Path, proj_home: Path) -> None:
    import json

    if config.is_file():
        data = cast("dict[str, object]", json.loads(config.read_text()))
        listed = data.get("instructions")
        instructions = (
            [str(i) for i in cast("list[object]", listed)]
            if isinstance(listed, list)
            else []
        )
        live_note = str(proj_home / ".aij" / "rendered" / "access.md")
        if live_note not in instructions:
            data["instructions"] = [*instructions, live_note]
            config.write_text(json.dumps(data, indent=2) + "\n")


def _running_access(podman: Podman, kube_yaml: Path) -> dict[str, str] | None:
    """Return the opencode container's mounts as modes (``None``: no container)."""
    from aij.catalog.access import own_mounts, running_mounts

    result = podman.cmd(
        "container",
        "inspect",
        "--format",
        "{{json .Mounts}}",
        OPENCODE_CONTAINER,
        capture_output=True,
    )
    if result.returncode != 0:
        return None
    try:
        return running_mounts(result.stdout, ignore=own_mounts(kube_yaml, *_OPENCODE))
    except ValueError:
        return None


def _access_drift(podman: Podman, the_plan: Plan | None, kube_yaml: Path) -> list[str]:
    """How the running opencode's mounts differ from ``the_plan``."""
    from aij.catalog.access import differences

    if the_plan is None:
        return []
    running = _running_access(podman, kube_yaml)
    return [] if running is None else differences(the_plan, running)


def _opencode_running(podman: Podman) -> bool:
    result = podman.cmd(
        "container",
        "inspect",
        "--format",
        "{{.State.Running}}",
        OPENCODE_CONTAINER,
        capture_output=True,
    )
    running = result.stdout.strip()
    if result.returncode == 0 and running in ("true", "false"):
        return running == "true"
    exists = podman.cmd("container", "exists", OPENCODE_CONTAINER, capture_output=True)
    if exists.returncode == 1:
        return False
    logger.error("could not determine whether %s is running", OPENCODE_CONTAINER)
    raise typer.Exit(code=1)


def _wait_for_server(timeout: float = 60.0) -> bool:
    """Wait until the opencode server answers (any HTTP status counts)."""
    import time
    import urllib.error
    import urllib.request

    deadline = time.monotonic() + timeout
    while True:
        try:
            urllib.request.urlopen(OPENCODE_URL, timeout=2).close()
        except urllib.error.HTTPError:
            return True
        except OSError:
            if time.monotonic() > deadline:
                return False
            time.sleep(0.5)
        else:
            return True


def _with_server(args: list[str]) -> list[str]:
    """Return ``args`` for the TUI on the pod's server when they are only flags."""
    if args and not args[0].startswith("-"):
        return args
    chosen = any(
        a in ("--server", "--standalone") or a.startswith("--server=") for a in args
    )
    return args if chosen else ["--server", OPENCODE_URL, *args]


def _attach(podman: Podman, proj_home: Path, args: list[str]) -> None:
    # Resolve the identity under the same lock as replacement. The interactive
    # exec can then release the lock without attaching to a later name reuse.
    with _lifecycle_lock(podman):
        foreign = _foreign_pods(podman, proj_home, {OPENCODE_POD: "Running"})
        if foreign:
            _refuse_foreign(foreign)
        inspected = podman.cmd(
            "container",
            "inspect",
            "--format",
            "{{.Id}}",
            OPENCODE_CONTAINER,
            capture_output=True,
        )
        container_id = inspected.stdout.strip()
        if inspected.returncode or not container_id:
            logger.error(
                "could not resolve container %s for attach", OPENCODE_CONTAINER
            )
            raise typer.Exit(code=1)
    tty = ["-t"] if sys.stdin.isatty() and sys.stdout.isatty() else []
    result = podman.cmd(
        "exec", "-i", *tty, "-w", str(proj_home), container_id, "opencode", *args
    )
    if result.returncode != 0:
        raise typer.Exit(code=result.returncode)


@app.command()
def up(
    profile: Annotated[str | None, typer.Argument(help="Profile name")] = None,
    *,
    force: Annotated[
        bool,
        typer.Option("--force", "-f", help="Restart the pods even when unchanged"),
    ] = False,
) -> None:
    """Make sure the profile's pods run and opencode serves (setup when needed)."""
    with _command_span("up", profile=profile or ""):
        _up_and_serve(_pick_profile(profile), force=force)


def _up_and_serve(name: str, *, force: bool) -> None:
    """``aij up`` (and ``aij sync``): start what changed, wait for the server."""
    result = _up(name, force=force)
    ready = result.ready
    serves = any(c.name == "opencode" for c in ready.selection.pods)
    if serves and not _wait_for_server():
        _fail(ready.podman, "opencode server", f"no answer at {OPENCODE_URL}")
    pods = ", ".join(c.name for c in ready.selection.pods)
    if result.restarted:
        logger.log(SUCCESS_LEVEL, "profile %s (re)started: %s", name, pods)
    else:
        logger.log(
            SUCCESS_LEVEL,
            "profile %s is up, unchanged since %s: %s",
            name,
            result.since,
            pods,
        )
    if serves:
        logger.info(
            "opencode serves at %s (user opencode, password "
            "$OPENCODE_SERVER_PASSWORD or, when aij generated it, %s); "
            "TUI: aij opencode",
            OPENCODE_URL,
            ready.proj_home / ".aij" / "secrets" / "OPENCODE_SERVER_PASSWORD",
        )


@app.command()
def config(
    what: Annotated[
        str | None,
        typer.Argument(help="opencode | proj-env: print that effective file"),
    ] = None,
    profile: Annotated[
        str | None,
        typer.Option("--profile", "-p", help="Profile (default: the workspace's)"),
    ] = None,
) -> None:
    """Show the effective configuration and your local overrides."""
    with _command_span("config", what=what or ""):
        from aij.catalog.catalog import Catalog
        from aij.catalog.projenv import render_proj_env
        from aij.catalog.selection import resolve_profile
        from aij.opencode.render import render_opencode
        from aij.podman.env import Podman

        if what is not None:
            # The file goes to stdout (e.g. into jq): keep progress logs out.
            logging.getLogger("aij").setLevel(logging.WARNING)
        proj_home = _proj_home()
        selection = resolve_profile(
            Catalog.load(Podman().aij_home / "components"), _pick_profile(profile)
        )
        local_oc, local_env = proj_home / LOCAL_OPENCODE, proj_home / LOCAL_PROJ_ENV
        # Render into a scratch directory: the live one is the running pod's.
        with tempfile.TemporaryDirectory(prefix="aij-preview-") as tmp:
            try:
                oc = render_opencode(
                    selection, Path(tmp), local_oc, _known_env(selection, proj_home)
                ).opencode_json
                env = render_proj_env(selection, local_env, Path(tmp) / "proj_env.yaml")
            except (ValueError, TypeError) as exc:
                logger.error("%s", exc)
                raise typer.Exit(code=1) from exc
            files = {"opencode": oc, "proj-env": env}
            if what is not None:
                path = files.get(what)
                if path is None:
                    logger.error("unknown or missing: %s (opencode | proj-env)", what)
                    raise typer.Exit(code=1)
                typer.echo(path.read_text(), nl=False)
                return
        for local in (local_oc, local_env):
            state = "your overrides" if local.is_file() else "none (team defaults)"
            typer.echo(f"{local}: {state}")
        typer.echo(
            "print the effective file: aij config opencode | aij config proj-env"
        )


_ACCESS_MODES = ("read", "write", "hide", "reset")


def _preview_access(profile: str) -> tuple[Path, Podman, Plan]:
    """Compute the access plan from the current files, not touching the live pod."""
    from aij.catalog.catalog import Catalog
    from aij.catalog.projenv import render_proj_env
    from aij.catalog.selection import resolve_profile
    from aij.podman.env import Podman

    proj_home = _proj_home()
    podman = Podman()
    selection = resolve_profile(Catalog.load(podman.aij_home / "components"), profile)
    with tempfile.TemporaryDirectory(prefix="aij-preview-") as tmp:
        env_file = Path(tmp) / "proj_env.yaml"
        try:
            render_proj_env(selection, proj_home / LOCAL_PROJ_ENV, env_file)
            the_plan = _access_plan(selection, proj_home, podman.aij_home, env_file)
        except (ValueError, TypeError) as exc:
            logger.error("%s", exc)
            raise typer.Exit(code=1) from exc
    return proj_home, podman, the_plan


def _live_kube(proj_home: Path) -> Path:
    return proj_home / ".aij" / "rendered" / "kube.yaml"


def _running_drift(podman: Podman, the_plan: Plan, proj_home: Path) -> list[str] | None:
    """Drift of the running opencode from ``the_plan``; ``None``: not running."""
    if not podman.bin.is_file():
        return None
    try:
        podman.ensure()
    except FileNotFoundError, RuntimeError, OSError:
        return None
    if not _opencode_running(podman):
        return None
    return _access_drift(podman, the_plan, _live_kube(proj_home))


@app.command()
def access(
    path: Annotated[
        str | None, typer.Argument(help="A host path: show or set its access")
    ] = None,
    mode: Annotated[
        str | None,
        typer.Argument(help="read | write | hide | reset (drop your rule)"),
    ] = None,
    profile: Annotated[
        str | None,
        typer.Option("--profile", "-p", help="Profile (default: the workspace's)"),
    ] = None,
) -> None:
    """Show or change what the agents' pod can see and write."""
    with _command_span("access", mode=mode or ""):
        from aij.catalog import access as acc

        logging.getLogger("aij").setLevel(logging.WARNING)
        if mode is not None:
            if path is None or mode not in _ACCESS_MODES:
                typer.echo(f"mode must be one of: {', '.join(_ACCESS_MODES)}", err=True)
                raise typer.Exit(code=2)
            local = _proj_home() / LOCAL_ACCESS
            key = os.path.abspath(os.path.expanduser(path))  # noqa: PTH100, PTH111
            acc.set_local_rule(local, key, None if mode == "reset" else mode)
            typer.echo(f"{local}: {key}: {mode}")
        proj_home, podman, the_plan = _preview_access(_pick_profile(profile))
        if path is not None and mode is None:
            target = os.path.abspath(os.path.expanduser(path))  # noqa: PTH100, PTH111
            rule = the_plan.lookup(target)
            if rule is None or rule.mode == "hide":
                typer.echo(f"{target}: not visible to the agents")
            else:
                typer.echo(
                    f"{target}: {rule.mode} (rule {rule.path}, from {rule.source})"
                )
        elif mode is None:
            for rule in the_plan.rules:
                note = (
                    " (does not exist: not mounted)" if rule in the_plan.missing else ""
                )
                typer.echo(f"{rule.mode:5}  {rule.path}  [{rule.source}]{note}")
            typer.echo("Anything else on the host is not visible to the agents.")
            local = proj_home / LOCAL_ACCESS
            state = "your rules" if local.is_file() else "none"
            typer.echo(
                f"{local}: {state}. Change: aij access <path> read|write|hide|reset"
            )
        _report_drift(_running_drift(podman, the_plan, proj_home))


def _opencode_drift(podman: Podman) -> list[str]:
    """Access drift of the running opencode; empty when it cannot be told."""
    from aij.catalog.resolver import CycleError, ResolutionError

    try:
        proj_home, _, the_plan = _preview_access(_pick_profile(None))
    except (typer.Exit, ResolutionError, CycleError, OSError) as exc:
        logger.debug("access rules not checked: %s", exc)
        return []
    return _access_drift(podman, the_plan, _live_kube(proj_home))


def _report_drift(drift: list[str] | None) -> None:
    if drift is None:
        typer.echo("opencode is not running: the rules apply when it starts.")
    elif not drift:
        typer.echo("The running opencode has these rules in effect.")
    else:
        typer.echo("The running opencode does not have these rules yet:")
        for line in drift:
            typer.echo(f"  {line}")
        typer.echo(
            "Apply them: aij up (restarts opencode; runs in progress are interrupted)."
        )


@app.command()
def down(
    *,
    force: Annotated[
        bool,
        typer.Option("--force", "-f", help="Stop even when opencode is in use"),
    ] = False,
) -> None:
    """Stop and remove the pods ``aij up`` started in this workspace.

    Sessions, settings and secrets stay in ``$PROJ_HOME/.aij``; images and the
    network stay too, so the next ``aij up`` starts in seconds.
    """
    with _command_span("down", force=force):
        from aij.podman.env import Podman

        podman = Podman()
        with _lifecycle_lock(podman):
            _down_locked(podman, force=force)


def _down_locked(podman: Podman, *, force: bool) -> None:
    from aij.podman.kube import pod_names

    proj_home = _proj_home()
    kube_yaml = proj_home / ".aij" / "rendered" / "kube.yaml"
    if not kube_yaml.is_file():
        logger.log(
            SUCCESS_LEVEL, "nothing to stop: aij up has not run in %s", proj_home
        )
        return
    if podman.installed_version() is None:
        logger.log(SUCCESS_LEVEL, "nothing to stop: aij's Podman is not installed")
        return
    states = _lifecycle_states(podman, pod_names(kube_yaml))
    foreign = _foreign_pods(podman, proj_home, states)
    for name, owner in foreign.items():
        logger.info(
            "left running: pod %s of workspace %s", name, owner.get("workspace")
        )
    running = [n for n, st in states.items() if st != "missing" and n not in foreign]
    if not running:
        logger.log(SUCCESS_LEVEL, "nothing to stop: no pods of this workspace")
        return
    if not force:
        _confirm_stop(
            podman,
            proj_home,
            "Stop now?",
            "not stopped: run aij down again when opencode is idle, "
            "or aij down --force to stop now.",
        )
    if foreign:
        result = podman.cmd("pod", "rm", "--force", *running)
    else:
        result = podman.cmd("kube", "down", str(kube_yaml))
    if result.returncode != 0:
        logger.error("pod removal failed (exit %s)", result.returncode)
        raise typer.Exit(code=1)
    (proj_home / ".aij" / "up.json").unlink(missing_ok=True)
    _set_owners(podman, running, None)
    logger.log(
        SUCCESS_LEVEL,
        "stopped: %s; sessions and settings kept in %s; start again: aij up",
        ", ".join(running),
        proj_home / ".aij",
    )


@app.command()
def sync(
    profile: Annotated[str | None, typer.Argument(help="Profile name")] = None,
    *,
    force: Annotated[
        bool,
        typer.Option("--force", "-f", help="Restart the pods even when unchanged"),
    ] = False,
) -> None:
    """Do what aij up does: re-render, restart only what changed, say what."""
    with _command_span("sync", profile=profile or ""):
        _up_and_serve(_pick_profile(profile), force=force)


@app.command()
def checkout() -> None:
    """Populate working-directory git submodules."""
    with _command_span("checkout"):
        _not_implemented()


@app.command(
    context_settings={
        "ignore_unknown_options": True,
        "allow_extra_args": True,
    },
)
def opencode(
    args: Annotated[
        list[str] | None,
        typer.Argument(help="Arguments forwarded to opencode"),
    ] = None,
) -> None:
    """Run opencode in its pod (starting the pods first when they are not running).

    With no arguments, open its TUI against the pod's server. With only flags
    (e.g. ``--continue``, ``--session <id>``), the same TUI with those flags:
    ``--server`` is added unless given (or ``--standalone``). A subcommand
    (``session list``, ``run …``) is passed as it is.
    """
    forwarded = _with_server(args or [])
    with _command_span("opencode", args_count=len(args or [])):
        from aij.podman.env import Podman

        podman = Podman()
        try:
            podman.ensure()
        except (FileNotFoundError, RuntimeError, OSError) as exc:
            logger.error("%s", exc)
            logger.error("see docs/guide/install.md for setup instructions")
            raise typer.Exit(code=1) from exc
        if _opencode_running(podman):
            proj_home = _proj_home()
            foreign = _foreign_pods(podman, proj_home, {OPENCODE_POD: "Running"})
            if foreign:
                _refuse_foreign(foreign)
            drift = _opencode_drift(podman)
            if drift:
                logger.warning(
                    "the running opencode does not have the current access rules:"
                )
                for line in drift:
                    logger.warning("  %s", line)
                for line in _in_use(podman, proj_home):
                    logger.warning("  a restart interrupts %s", line)
                if _ask("Restart opencode to apply them?", default=False):
                    _up(_pick_profile(None), force=True)
                    if not _wait_for_server():
                        _fail(podman, "opencode server", f"no answer at {OPENCODE_URL}")
        else:
            name = _pick_profile(None)
            logger.info("opencode is not running; starting profile %s", name)
            proj_home = _up(name).ready.proj_home
            if not _wait_for_server():
                _fail(podman, "opencode server", f"no answer at {OPENCODE_URL}")
        _attach(podman, proj_home, forwarded)


@app.command(
    context_settings={
        "ignore_unknown_options": True,
        "allow_extra_args": True,
    },
)
def podman(
    args: Annotated[
        list[str] | None,
        typer.Argument(help="Arguments forwarded to the isolated podman"),
    ] = None,
) -> None:
    """Run an isolated podman command (auto-installs podman first)."""
    forwarded = args or []
    with _command_span("podman", args=" ".join(forwarded)):
        from aij.podman.env import Podman

        podman = Podman()
        try:
            with _command_span("podman.ensure"):
                podman.ensure()
        except (FileNotFoundError, RuntimeError) as exc:
            logger.error("%s", exc)
            logger.error("see docs/guide/install.md for setup instructions")
            raise typer.Exit(code=1) from exc
        with _command_span("podman.cmd"):
            result = podman.cmd(*forwarded)
        if result.returncode != 0:
            raise typer.Exit(code=result.returncode)


def main() -> None:
    """Run the aij CLI."""
    app()
