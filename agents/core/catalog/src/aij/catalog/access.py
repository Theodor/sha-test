"""What the agents' pod can see and write: the access rules.

The pod sees host paths only through bind mounts, at the same paths as on the
host. aij builds those mounts from rules, each a host path and a mode:

- ``read``: visible, read-only;
- ``write``: visible and writable;
- ``hide``: an empty directory over it (e.g. aij's own state in the workspace).

The deepest rule containing a path decides; a path no rule contains does not
exist in the pod. Rules come from, later ones winning for the same path:

1. ``proj_env.yaml``: every repo's ``home`` and its existing git worktrees are
   ``write``; every ``tools`` path that exists on the host is ``read``;
2. the team's ``access.yaml`` (in a selected component), merged with the
   user's ``$PROJ_HOME/access.local.yaml`` (``aij.core.merge``: a key per path,
   ``null`` drops a team rule);
3. aij's own: ``$AIJ_HOME`` read, ``$PROJ_HOME/.aij`` hidden, its
   ``rendered`` directory read and ``rendered/.opencode`` write (OpenCode
   writes its service state there).

Keys may start with ``~`` or use ``${PROJ_HOME}`` / ``${HOME}``.
"""

from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, cast

import yaml

from aij.core.merge import merge_overrides

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping, Sequence

    from aij.catalog.selection import Selection

TEAM_FILE = "access.yaml"
LOCAL_FILE = "access.local.yaml"
MODES = ("read", "write", "hide")
_VOLUME_PREFIX = "access-"


@dataclass(frozen=True)
class Rule:
    """One access rule: an absolute host path, its mode and where it came from."""

    path: str
    mode: str
    source: str


@dataclass(frozen=True)
class Plan:
    """The rules, and which of them become mounts."""

    rules: tuple[Rule, ...]
    mounts: tuple[Rule, ...]
    """Rules that need their own mount, parents first."""
    missing: tuple[Rule, ...]
    """Rules for paths that do not exist on the host (not mounted)."""

    def lookup(self, path: str) -> Rule | None:
        """Return the rule deciding ``path`` (``None``: the pod does not see it)."""
        return _deepest(self.rules, os.path.normpath(path))


def expand(key: str, proj_home: Path, home: Path) -> str:
    """Expand a rule's path; raise ``ValueError`` unless it ends up absolute."""
    text = key.replace("${PROJ_HOME}", str(proj_home)).replace(
        "$PROJ_HOME", str(proj_home)
    )
    text = text.replace("${HOME}", str(home)).replace("$HOME", str(home))
    if text == "~" or text.startswith("~/"):
        text = str(home) + text[1:]
    if not text.startswith("/"):
        msg = f"access rule {key!r}: the path must be absolute (or start with ~)"
        raise ValueError(msg)
    return os.path.normpath(text)


def team_file(selection: Selection) -> Path | None:
    """Return the selected components' ``access.yaml``, if any."""
    for comp in selection.components.values():
        path = comp.path / TEAM_FILE
        if path.is_file():
            return path
    return None


def load_rules_file(path: Path) -> dict[str, object]:
    """Load an access file: a mapping of path to mode (empty file: ``{}``)."""
    try:
        data = yaml.safe_load(path.read_text())
    except yaml.YAMLError as exc:
        msg = f"{path.name}: invalid YAML: {exc}"
        raise ValueError(msg) from exc
    if data is None:
        return {}
    if not isinstance(data, dict):
        msg = f"{path.name} must map paths to read, write or hide"
        raise ValueError(msg)  # noqa: TRY004 (a user file error, like bad YAML)
    return cast("dict[str, object]", data)


def plan(  # noqa: PLR0913 (all inputs of one decision)
    *,
    proj_home: Path,
    aij_home: Path,
    proj_env: Mapping[str, object],
    team: Path | None,
    local: Path,
    home: Path | None = None,
) -> Plan:
    """Combine every rule source into a :class:`Plan`."""
    home = home if home is not None else Path.home()
    rules: dict[str, Rule] = {}
    for rule in _from_proj_env(proj_env, proj_home, home):
        rules[rule.path] = rule
    for rule in _explicit(team, local, proj_home, home):
        if rule.mode == "drop":
            rules.pop(rule.path, None)
        else:
            rules[rule.path] = rule
    aij_state = os.path.normpath(proj_home / ".aij")
    for path, mode in (
        (os.path.normpath(aij_home), "read"),
        (aij_state, "hide"),
        (str(proj_home / ".aij" / "rendered"), "read"),
        # OpenCode's client commands write their service state (service.json)
        # into the config directory; aij re-renders it at every start.
        (str(proj_home / ".aij" / "rendered" / ".opencode"), "write"),
    ):
        rules[path] = Rule(path, mode, "aij")
    ordered = tuple(sorted(rules.values(), key=lambda r: r.path))
    return _mounts(ordered)


def _explicit(
    team: Path | None, local: Path, proj_home: Path, home: Path
) -> list[Rule]:
    team_data = load_rules_file(team) if team is not None else {}
    local_data = load_rules_file(local) if local.is_file() else {}
    merged = merge_overrides(team_data, local_data)
    found: list[Rule] = []
    for key in set(team_data) | set(local_data):
        path = expand(str(key), proj_home, home)
        mode = merged.get(key)
        source = local.name if key in local_data else "team"
        if mode is None:
            found.append(Rule(path, "drop", source))
            continue
        if mode not in MODES:
            msg = f"access rule {key!r}: {mode!r} is not one of {', '.join(MODES)}"
            raise ValueError(msg)
        found.append(Rule(path, str(mode), source))
    # A team key and a local key may expand to the same path: the local wins.
    return sorted(found, key=lambda r: r.source != "team")


def _from_proj_env(
    proj_env: Mapping[str, object], proj_home: Path, home: Path
) -> list[Rule]:
    found: list[Rule] = []
    repos = proj_env.get("repos")
    if isinstance(repos, dict):
        for name, spec in cast("dict[str, object]", repos).items():
            if not isinstance(spec, dict):
                continue
            repo_home = cast("dict[str, object]", spec).get("home")
            if not isinstance(repo_home, str):
                continue
            path = _expand_or_none(repo_home, proj_home, home)
            if path is None:
                continue
            found.append(Rule(path, "write", f"repo {name}"))
            found.extend(
                Rule(wt, "write", f"repo {name} worktree")
                for wt in _worktrees(path)
                if wt != path
            )
    tools = proj_env.get("tools")
    if isinstance(tools, dict):
        for name, value in cast("dict[str, object]", tools).items():
            for item in _strings(value):
                path = _expand_or_none(item, proj_home, home)
                if path is not None and os.path.exists(path):  # noqa: PTH110
                    found.append(Rule(path, "read", f"tool {name}"))
    return found


def _strings(value: object) -> Iterable[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [v for v in cast("list[object]", value) if isinstance(v, str)]
    return []


def _expand_or_none(text: str, proj_home: Path, home: Path) -> str | None:
    try:
        return expand(text, proj_home, home)
    except ValueError:
        return None


def _worktrees(repo: str) -> list[str]:
    if not os.path.exists(os.path.join(repo, ".git")):  # noqa: PTH110, PTH118
        return []
    try:
        out = subprocess.run(  # noqa: S603
            ["git", "-C", repo, "worktree", "list", "--porcelain"],  # noqa: S607
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        ).stdout
    except OSError, subprocess.SubprocessError:
        return []
    return [
        os.path.normpath(line[len("worktree ") :])
        for line in out.splitlines()
        if line.startswith("worktree ")
    ]


def _within(path: str, parent: str) -> bool:
    return path == parent or path.startswith(parent.rstrip("/") + "/")


def _deepest(rules: Sequence[Rule], path: str) -> Rule | None:
    best: Rule | None = None
    for rule in rules:
        if _within(path, rule.path) and (
            best is None or len(rule.path) > len(best.path)
        ):
            best = rule
    return best


def _mounts(rules: tuple[Rule, ...], planned: frozenset[str] = frozenset()) -> Plan:
    mounts: list[Rule] = []
    missing: list[Rule] = []
    for rule in rules:  # sorted by path: parents come first
        parent = _deepest(mounts, rule.path)
        if rule.mode == "hide":
            if parent is not None and parent.mode != "hide":
                mounts.append(rule)
            continue
        if parent is not None and parent.mode == rule.mode:
            continue
        if rule.path in planned or os.path.exists(rule.path):  # noqa: PTH110
            mounts.append(rule)
        else:
            missing.append(rule)
    return Plan(rules, tuple(mounts), tuple(missing))


def create_missing_dirs(the_plan: Plan, proj_home: Path) -> Plan:
    """Create missing ``write`` directories the team or the user named.

    Repo homes are not created (an absent repo is just not cloned); an
    explicit ``write`` rule inside the workspace (e.g. ``tasks``) is.
    """
    for path in _workspace_dirs(the_plan, proj_home):
        Path(path).mkdir(parents=True, exist_ok=True)
    return _mounts(the_plan.rules)


def _workspace_dirs(the_plan: Plan, proj_home: Path) -> list[str]:
    return [
        rule.path
        for rule in the_plan.missing
        if rule.mode == "write"
        and not rule.source.startswith("repo ")
        and _within(rule.path, str(proj_home))
    ]


def planned_dirs(the_plan: Plan, proj_home: Path) -> Plan:
    """Preview mounts after creating the workspace's writable directories."""
    planned = {
        parent
        for path in _workspace_dirs(the_plan, proj_home)
        for parent in (path, *(str(p) for p in Path(path).parents))
    }
    return _mounts(the_plan.rules, frozenset(planned))


def apply_to_kube(
    kube_yaml: Path,
    pod: str,
    container: str,
    mounts: Sequence[Rule],
    env: Mapping[str, str] | None = None,
) -> None:
    """Add the mounts to one container of ``kube_yaml`` (rewritten, mode 0600)."""
    docs = [d for d in yaml.safe_load_all(kube_yaml.read_text()) if d is not None]
    target = None
    for doc in docs:
        if doc.get("kind") == "Pod" and doc.get("metadata", {}).get("name") == pod:
            spec = doc.setdefault("spec", {})
            for cont in spec.get("containers", []):
                if cont.get("name") == container:
                    target = (spec, cont)
    if target is None:
        msg = f"{kube_yaml.name}: no container {container} in pod {pod}"
        raise ValueError(msg)
    spec, cont = target
    if env:
        entries = cont.setdefault("env", [])
        explicit = {entry["name"] for entry in entries}
        entries.extend(
            {"name": k, "value": v} for k, v in env.items() if k not in explicit
        )
    volumes = spec.setdefault("volumes", [])
    volume_mounts = cont.setdefault("volumeMounts", [])
    for index, rule in enumerate(mounts):
        name = f"{_VOLUME_PREFIX}{index}"
        if rule.mode == "hide":
            volumes.append({"name": name, "emptyDir": {"medium": "Memory"}})
        else:
            volumes.append({"name": name, "hostPath": {"path": rule.path}})
        volume_mounts.append(
            {"name": name, "mountPath": rule.path, "readOnly": rule.mode == "read"}
        )
    text = yaml.safe_dump_all(docs, sort_keys=False)
    kube_yaml.unlink(missing_ok=True)
    fd = os.open(kube_yaml, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)


def describe(the_plan: Plan) -> str:
    """Return a Markdown note for the agents: what they can write and read."""

    def lines(mode: str) -> list[str]:
        return [f"- `{r.path}`" for r in the_plan.mounts if r.mode == mode]

    parts = [
        "# File access in this environment",
        "",
        "You run in a container. Paths not listed below do not exist here,",
        "except the container's own system files and scratch space (`/tmp`),",
        "which are discarded when the container restarts.",
        "",
        "Writable:",
        *(lines("write") or ["- (nothing)"]),
        "",
        "Read-only:",
        *(lines("read") or ["- (nothing)"]),
        "",
        "A write that fails with `Read-only file system` is blocked on",
        "purpose. Do not work around it (no copies elsewhere, no other",
        "paths): stop and tell the user which path you need to write and why.",
        "They can allow it with `aij access <path> write`.",
        "",
    ]
    return "\n".join(parts)


def set_local_rule(local: Path, key: str, mode: str | None) -> None:
    """Set (or with ``None`` remove) one rule in ``access.local.yaml``.

    Edits the file line by line so the user's comments stay.
    """
    lines = local.read_text().splitlines() if local.is_file() else []
    forms = (f"{key}:", f'"{key}":', f"'{key}':")
    kept = [line for line in lines if not line.lstrip().startswith(forms)]
    if mode is not None:
        if not kept:
            kept.append(LOCAL_HEADER.rstrip("\n"))
        kept.append(f"{key}: {mode}")
    local.write_text("\n".join(kept) + "\n")


def own_mounts(kube_yaml: Path, pod: str, container: str) -> set[str]:
    """Return the destinations a container mounts by its pod definition.

    These are not access rules (e.g. opencode's session data), so a
    comparison with the running container leaves them out.
    """
    if not kube_yaml.is_file():
        return set()
    found: set[str] = set()
    for doc in yaml.safe_load_all(kube_yaml.read_text()):
        for cont in _containers(doc, pod):
            if cont.get("name") != container:
                continue
            for mount in _dicts(cont.get("volumeMounts")):
                if not str(mount.get("name", "")).startswith(_VOLUME_PREFIX):
                    found.add(os.path.normpath(str(mount.get("mountPath"))))
    return found


def _dicts(value: object) -> list[dict[str, object]]:
    items = cast("list[object]", value) if isinstance(value, list) else []
    return [cast("dict[str, object]", i) for i in items if isinstance(i, dict)]


def _containers(doc: object, pod: str) -> list[dict[str, object]]:
    if not isinstance(doc, dict):
        return []
    data = cast("dict[str, object]", doc)
    meta = data.get("metadata")
    name = (
        cast("dict[str, object]", meta).get("name") if isinstance(meta, dict) else None
    )
    spec = data.get("spec")
    if data.get("kind") != "Pod" or name != pod or not isinstance(spec, dict):
        return []
    return _dicts(cast("dict[str, object]", spec).get("containers"))


def running_mounts(inspect_json: str, ignore: Iterable[str] = ()) -> dict[str, str]:
    """Map a container's mounts (``podman inspect`` ``.Mounts`` JSON) to modes.

    A bind mount is ``read`` or ``write``; any other mount (aij's ``hide``
    empty directories) is ``hide``. Destinations in ``ignore`` are left out.
    Raises ``ValueError`` on unreadable JSON.
    """
    data: object = json.loads(inspect_json or "[]")
    skipped = {os.path.normpath(p) for p in ignore}
    found: dict[str, str] = {}
    for item in cast("list[object]", data) if isinstance(data, list) else []:
        if not isinstance(item, dict):
            continue
        mount = cast("dict[str, object]", item)
        dest = mount.get("Destination")
        if not isinstance(dest, str) or os.path.normpath(dest) in skipped:
            continue
        if mount.get("Type") == "bind":
            mode = "write" if mount.get("RW") else "read"
        else:
            mode = "hide"
        found[os.path.normpath(dest)] = mode
    return found


def differences(the_plan: Plan, running: Mapping[str, str]) -> list[str]:
    """List how the running mounts differ from the plan, one line each.

    ``+ read /p``: planned, not in effect; ``- write /p``: in effect, no longer
    planned; ``~ /p: read -> write``: in effect with another mode.
    """
    planned = {r.path: r.mode for r in the_plan.mounts}
    lines: list[str] = []
    for path in sorted(set(planned) | set(running)):
        new, old = planned.get(path), running.get(path)
        if new == old:
            continue
        if old is None:
            lines.append(f"+ {new} {path}")
        elif new is None:
            lines.append(f"- {old} {path}")
        else:
            lines.append(f"~ {path}: {old} -> {new}")
    return lines


LOCAL_HEADER = """\
# What the agents' pod can see and write, over the team's rules.
# path: read | write | hide   (null drops a team rule)
# The deepest rule containing a path decides. See: aij access
"""
