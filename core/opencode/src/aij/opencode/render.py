"""Render ``opencode.json`` and the ``.opencode/`` symlink tree.

Given a resolved :class:`~aij.catalog.selection.Selection`, produce the opencode
side of ``.local/rendered/``:

- ``opencode.json`` — the selected ``opencode-config_$name`` base config with
  each selected ``mcp_$name`` server fragment merged into its ``mcp`` section
  (keyed by the component ``$name``). Always a real file so the merge is
  explicit (ADR-004).
- a local override file (``$PROJ_HOME/opencode.local.json``), when given, is
  merged over the result (:func:`merge_local`): the user's own changes on top
  of the team's config, so template updates still reach them.
- with the pod's environment given, a remote MCP server whose ``url`` names an
  unset ``{env:VAR}`` is left out (:func:`drop_unset_servers`): OpenCode 2.x
  treats an empty URL as an invalid config and then loads none of the
  project's agents, without an error.
- ``.opencode/`` — relative symlinks to the source files/dirs of selected
  agents, skills, commands, plugins, and tools. Symlink targets are computed
  via :func:`os.path.relpath` so they are correct by construction regardless of
  tree depth (ADR-004). The tree is rebuilt on every render (safe remove +
  recreate) so stale symlinks from a previous selection cannot linger.
"""

from __future__ import annotations

import copy
import json
import os
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, cast

from aij.core.logging import get_logger
from aij.core.merge import merge_overrides

if TYPE_CHECKING:
    from pathlib import Path

    from aij.catalog.component import Component
    from aij.catalog.selection import Selection

logger = get_logger("aij.opencode")

_FILE_CANDIDATES: dict[str, tuple[tuple[str, str], ...]] = {
    "agent": (("agent.md", ".md"), ("agent.json", ".json")),
    "command": (("command.md", ".md"), ("command.json", ".json")),
    "tool": (("tool.md", ".md"), ("tool.ts", ".ts")),
}
_CATEGORY_DIR = {
    "agent": "agents",
    "command": "commands",
    "tool": "tools",
    "skill": "skills",
    "opencode-plugin": "plugins",
}


@dataclass(frozen=True)
class RenderResult:
    """Paths written by :func:`render_opencode` (``None`` when skipped)."""

    opencode_json: Path | None
    opencode_dir: Path | None


def render_opencode(
    selection: Selection,
    out_dir: Path,
    local: Path | None = None,
    env: dict[str, str] | None = None,
) -> RenderResult:
    """Render ``opencode.json`` and ``.opencode/`` into ``out_dir``.

    ``out_dir`` is ``$PROJ_HOME/.aij/rendered``; ``local`` is the user's
    override file, merged over the config when it exists; ``env`` is the
    pod's environment, used to leave out remote MCP servers whose URL is not
    set (``None``: keep every server). The ``.opencode/`` tree is
    rebuilt idempotently (safe remove + recreate). ``opencode.json`` is written
    when there is a base config or any MCP servers; otherwise it is skipped.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    opencode_json = _render_config(selection, out_dir, local, env)
    opencode_dir = _render_tree(selection, out_dir)
    return RenderResult(opencode_json=opencode_json, opencode_dir=opencode_dir)


def _render_config(
    selection: Selection,
    out_dir: Path,
    local: Path | None,
    env: dict[str, str] | None,
) -> Path | None:
    base: dict[str, object] = {}
    if selection.opencode_config is not None:
        base_path = selection.opencode_config.path / "opencode.json"
        base = _load_json(base_path, selection.opencode_config.identity)
    mcp_raw = base.get("mcp")
    mcp_section: dict[str, object] = (
        cast("dict[str, object]", mcp_raw) if isinstance(mcp_raw, dict) else {}
    )
    mcp_section = dict(mcp_section)
    servers_raw = mcp_section.get("servers")
    servers: dict[str, object] | None = (
        dict(cast("dict[str, object]", servers_raw))
        if isinstance(servers_raw, dict)
        else None
    )
    for mcp in selection.mcp_servers:
        fragment_path = mcp.path / "mcp.json"
        fragment = _load_json(fragment_path, mcp.identity)
        if servers is not None:
            servers[mcp.name] = fragment
        else:
            mcp_section[mcp.name] = fragment
        logger.info("merged mcp server %s", mcp.identity)
    if servers is not None:
        mcp_section["servers"] = servers
    if selection.opencode_config is None and not mcp_section:
        return None
    if mcp_section:
        base["mcp"] = mcp_section
    if local is not None and local.is_file():
        base = merge_local(base, _load_json(local, local.name))
        logger.info("merged local overrides from %s", local)
    if env is not None:
        for name, var in drop_unset_servers(base, env):
            logger.warning("MCP server %s left out: %s is not set", name, var)
    out_path = out_dir / "opencode.json"
    out_path.write_text(json.dumps(base, indent=2) + "\n")
    logger.info("rendered %s", out_path)
    return out_path


_ENV_REF = re.compile(r"\{env:([A-Za-z_][A-Za-z0-9_]*)\}")


def drop_unset_servers(
    config: dict[str, object], env: dict[str, str]
) -> list[tuple[str, str]]:
    """Remove remote MCP servers whose ``url`` names an unset variable.

    Looks in ``mcp.servers`` (2.x) and directly under ``mcp`` (1.x); returns
    ``(server, variable)`` for each server removed. Changes ``config`` in place.
    """
    mcp = config.get("mcp")
    if not isinstance(mcp, dict):
        return []
    mcp_d = cast("dict[str, object]", mcp)
    servers = mcp_d.get("servers")
    tables = [mcp_d]
    if isinstance(servers, dict):
        tables.append(cast("dict[str, object]", servers))
    dropped: list[tuple[str, str]] = []
    for table in tables:
        for name, spec in list(table.items()):
            if not isinstance(spec, dict):
                continue
            url = cast("dict[str, object]", spec).get("url")
            if not isinstance(url, str):
                continue
            unset = [v for v in _ENV_REF.findall(url) if not env.get(v)]
            if unset:
                del table[name]
                dropped.append((name, unset[0]))
    return dropped


def merge_local(base: dict[str, object], local: dict[str, object]) -> dict[str, object]:
    """Merge the user's overrides over the team config.

    The rules are :func:`aij.core.merge.merge_overrides`'s.

    Changing ``model`` re-points every agent that used the team's default
    model (keeping its variant, e.g. ``#t02``) unless the overrides set that
    agent's model too; when the new model is defined without variants, it
    gets the old default model's variants, so the agents' temperatures carry
    over.
    """
    merged = copy.deepcopy(merge_overrides(base, local))
    old, new = base.get("model"), local.get("model")
    if isinstance(old, str) and isinstance(new, str) and old != new:
        _repoint_agents(merged, local, old, new)
        _copy_variants(merged, old, new)
    return merged


def _repoint_agents(
    merged: dict[str, object], local: dict[str, object], old: str, new: str
) -> None:
    agents = merged.get("agents")
    if not isinstance(agents, dict):
        return
    local_agents = local.get("agents")
    pinned = (
        cast("dict[str, object]", local_agents)
        if isinstance(local_agents, dict)
        else {}
    )
    for name, spec in cast("dict[str, object]", agents).items():
        if not isinstance(spec, dict):
            continue
        spec_d = cast("dict[str, object]", spec)
        own = pinned.get(name)
        if isinstance(own, dict) and "model" in own:
            continue
        model = spec_d.get("model")
        if isinstance(model, str) and (model == old or model.startswith(old + "#")):
            spec_d["model"] = new + model[len(old) :]


def _copy_variants(merged: dict[str, object], old: str, new: str) -> None:
    """Give the new model the old one's variants, unless it has its own.

    A model the user did not define (e.g. a provider's built-in one) gets an
    entry holding only the variants; OpenCode merges it with the model's own
    definition.
    """
    old_def = _model_def(merged, old)
    if old_def is None or "variants" not in old_def:
        return
    new_def = _model_def(merged, new, create=True)
    if new_def is not None and "variants" not in new_def:
        new_def["variants"] = old_def["variants"]


def _model_def(
    config: dict[str, object], ref: str, *, create: bool = False
) -> dict[str, object] | None:
    provider, _, model = ref.partition("/")
    if not provider or not model:
        return None
    node: dict[str, object] = config
    for key in ("providers", provider, "models", model):
        child = node.get(key)
        if child is None and create:
            child = node[key] = {}
        if not isinstance(child, dict):
            return None
        node = cast("dict[str, object]", child)
    return node


def _render_tree(selection: Selection, out_dir: Path) -> Path | None:
    links = 0
    opencode_dir = out_dir / ".opencode"
    if opencode_dir.exists() or opencode_dir.is_symlink():
        _remove_tree(opencode_dir)
    opencode_dir.mkdir(parents=True, exist_ok=True)
    for kind, candidates in _FILE_CANDIDATES.items():
        category_dir = opencode_dir / _CATEGORY_DIR[kind]
        components = _components_by_kind(selection, kind)
        for comp in components:
            for file_name, ext in candidates:
                source = comp.path / file_name
                if source.exists():
                    _symlink(category_dir / f"{comp.name}{ext}", source)
                    links += 1
                    break
    for comp in selection.skills:
        _symlink(opencode_dir / "skills" / comp.name, comp.path)
        links += 1
    for comp in selection.plugins:
        _symlink(opencode_dir / "plugins" / comp.name, comp.path)
        links += 1
    if links == 0:
        opencode_dir.rmdir()
        return None
    logger.info("rendered %s (%d links)", opencode_dir, links)
    return opencode_dir


def _components_by_kind(selection: Selection, kind: str) -> tuple[Component, ...]:
    if kind == "agent":
        return selection.agents
    if kind == "command":
        return selection.commands
    if kind == "tool":
        return selection.tools
    return ()


def _symlink(link: Path, target: Path) -> None:
    link.parent.mkdir(parents=True, exist_ok=True)
    rel = os.path.relpath(target, link.parent)
    link.symlink_to(rel)


def _load_json(path: Path, identity: str) -> dict[str, object]:
    try:
        text = path.read_text()
    except OSError as exc:
        msg = f"{identity}: cannot read {path.name}: {exc}"
        raise FileNotFoundError(msg) from exc
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        msg = f"{identity}: invalid JSON in {path.name}: {exc}"
        raise ValueError(msg) from exc
    if not isinstance(data, dict):
        msg = f"{identity}: {path.name} must be a JSON object"
        raise TypeError(msg)
    return cast("dict[str, object]", data)


def _remove_tree(path: Path) -> None:
    """Remove a tree without following symlinks (safe for dir-symlinks)."""
    if not path.exists() and not path.is_symlink():
        return
    if path.is_symlink() or path.is_file():
        path.unlink()
        return
    for child in path.iterdir():
        _remove_tree(child)
    path.rmdir()
