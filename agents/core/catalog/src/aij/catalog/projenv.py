"""Render ``proj_env.yaml``: the team's template, its repositories, your overrides.

The template is ``proj_env.yaml.template`` in exactly one selected component
(a team's ``opencode-config_*``). Its ``repos:`` section is written from the
selected ``repo_*`` components, one source per repository: each spec without
``dependencies``, which become repository names. The user's
``$PROJ_HOME/proj_env.local.yaml`` holds only what differs and is merged over
it with :func:`aij.core.merge.merge_overrides`. The result is written to the
rendered directory, where the MCP server reads it (``PROJ_ENV_FILE``).
"""

from __future__ import annotations

from typing import TYPE_CHECKING, cast

import yaml

from aij.catalog.selection import manifest_path
from aij.core.merge import merge_overrides

if TYPE_CHECKING:
    from pathlib import Path

    from aij.catalog.selection import Selection

TEMPLATE = "proj_env.yaml.template"


def team_template(selection: Selection) -> Path | None:
    """Return the selected components' ``proj_env.yaml.template``, if any.

    Raises :class:`ValueError` when more than one selected component has one.
    """
    found = [
        comp.path / TEMPLATE
        for comp in selection.components.values()
        if (comp.path / TEMPLATE).is_file()
    ]
    if len(found) > 1:
        names = ", ".join(sorted(p.parent.name for p in found))
        msg = f"more than one {TEMPLATE} in the profile: {names}; keep one"
        raise ValueError(msg)
    return found[0] if found else None


def repositories(selection: Selection) -> dict[str, object]:
    """Return the ``repos:`` section from the selected ``repo_*`` components."""
    repos: dict[str, object] = {}
    for comp in sorted(selection.components.values(), key=lambda c: c.name):
        if comp.kind != "repo":
            continue
        spec = load_yaml_mapping(manifest_path(comp)).get("spec")
        fields = dict(cast("dict[str, object]", spec)) if isinstance(spec, dict) else {}
        deps = fields.pop("dependencies", [])
        names = [str(d).removeprefix("repo_") for d in cast("list[object]", deps or [])]
        repos[comp.name] = {**fields, "dependencies": names}
    return repos


def load_yaml_mapping(path: Path) -> dict[str, object]:
    """Load a YAML file that must hold a mapping (empty file: ``{}``)."""
    try:
        data = yaml.safe_load(path.read_text())
    except yaml.YAMLError as exc:
        msg = f"{path.name}: invalid YAML: {exc}"
        raise ValueError(msg) from exc
    if data is None:
        return {}
    if not isinstance(data, dict):
        msg = f"{path.name} must be a mapping"
        raise TypeError(msg)
    return cast("dict[str, object]", data)


def render_proj_env(selection: Selection, local: Path, out: Path) -> Path | None:
    """Write the merged ``proj_env.yaml`` to ``out``; ``None`` without a template."""
    template = team_template(selection)
    if template is None:
        return None
    data = load_yaml_mapping(template)
    repos = repositories(selection)
    if repos:
        data["repos"] = merge_overrides(
            cast("dict[str, object]", data.get("repos") or {}), repos
        )
    if local.is_file():
        data = merge_overrides(data, load_yaml_mapping(local))
    out.parent.mkdir(parents=True, exist_ok=True)
    header = (
        "# Rendered by aij: the team's proj_env.yaml.template, the repos of the\n"
        f"# selected repo_* components, and {local}. Edit that file, not this one.\n"
    )
    out.write_text(header + yaml.safe_dump(data, sort_keys=False))
    return out
