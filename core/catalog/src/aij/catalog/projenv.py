"""Render ``proj_env.yaml``: the team's template with the user's overrides.

The template is ``proj_env.yaml.template`` in a selected component (the
``mcp_proj`` component ships it). The user's ``$PROJ_HOME/proj_env.local.yaml``
holds only what differs and is merged over it with
:func:`aij.core.merge.merge_overrides`. The result is written to the rendered
directory, where the MCP server reads it (``PROJ_ENV_FILE``).
"""

from __future__ import annotations

from typing import TYPE_CHECKING, cast

import yaml

from aij.core.merge import merge_overrides

if TYPE_CHECKING:
    from pathlib import Path

    from aij.catalog.selection import Selection

TEMPLATE = "proj_env.yaml.template"


def team_template(selection: Selection) -> Path | None:
    """Return the selected components' ``proj_env.yaml.template``, if any."""
    for comp in selection.components.values():
        path = comp.path / TEMPLATE
        if path.is_file():
            return path
    return None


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
    if local.is_file():
        data = merge_overrides(data, load_yaml_mapping(local))
    out.parent.mkdir(parents=True, exist_ok=True)
    header = (
        "# Rendered by aij: the team's proj_env.yaml.template merged with\n"
        f"# {local}. Edit that file, not this one.\n"
    )
    out.write_text(header + yaml.safe_dump(data, sort_keys=False))
    return out
