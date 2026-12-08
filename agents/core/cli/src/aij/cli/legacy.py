"""Find what a compiler-agents workspace changed locally, for moving to aij.

compiler-agents' ``setup.sh`` copied two templates into the workspace and
people edited the copies: ``$PROJ_HOME/proj_env.yaml`` and
``$PROJ_HOME/opencode.json``. aij uses neither (the pod ignores a workspace
``opencode.json``; the MCP server reads aij's rendered ``proj_env.yaml``).
This module compares each copy with the compiler-agents template it came
from (kept in ``opencode-config_compiler/legacy/``) and returns only the
local changes.

- ``proj_env.yaml`` has the same format in aij, so its changes are exactly
  the content of a ``proj_env.local.yaml``.
- ``opencode.json`` is OpenCode 1.x format; its changes are reported for the
  user to carry over by hand into ``opencode.local.json`` (2.x format).
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import TYPE_CHECKING, cast

import yaml

from aij.core.merge import overrides_between

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

    _Loader = Callable[[str], dict[str, object]]

LEGACY_DIR = ("opencode-config_compiler", "legacy")
PROJ_ENV_TEMPLATE = "compiler-agents-proj_env.yaml.template"
OPENCODE_TEMPLATE = "compiler-agents-opencode.json.template"


@dataclass(frozen=True)
class LegacyChanges:
    """Local changes found in a compiler-agents workspace."""

    proj_env: dict[str, object] | None
    """Changes in ``proj_env.yaml`` (``None``: no such file)."""
    opencode: dict[str, object] | None
    """Changes in ``opencode.json`` (``None``: no such file)."""


def find_changes(proj_home: Path, components: Path) -> LegacyChanges:
    """Return the local changes in ``proj_home``'s compiler-agents copies."""
    legacy = components.joinpath(*LEGACY_DIR)
    return LegacyChanges(
        proj_env=_changes(
            proj_home / "proj_env.yaml", legacy / PROJ_ENV_TEMPLATE, _load_yaml
        ),
        opencode=_changes(
            proj_home / "opencode.json",
            legacy / OPENCODE_TEMPLATE,
            _load_json,
            proj_home,
        ),
    )


def _changes(
    copy: Path,
    template: Path,
    load: _Loader,
    proj_home: Path | None = None,
) -> dict[str, object] | None:
    if not copy.is_file() or not template.is_file():
        return None
    try:
        current = load(copy.read_text())
        text = template.read_text()
        if proj_home is not None:
            text = text.replace("${PROJ_HOME}", str(proj_home))
        base = load(text)
    except ValueError:
        return {"(unreadable)": str(copy)}
    return overrides_between(base, current)


def _load_yaml(text: str) -> dict[str, object]:
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ValueError(str(exc)) from exc
    return cast("dict[str, object]", data) if isinstance(data, dict) else {}


def _load_json(text: str) -> dict[str, object]:
    data = json.loads(text)
    return cast("dict[str, object]", data) if isinstance(data, dict) else {}


def as_yaml(changes: dict[str, object]) -> str:
    """Render changes as YAML (``proj_env.local.yaml`` content)."""
    return yaml.safe_dump(changes, sort_keys=False)


def as_json(changes: dict[str, object]) -> str:
    """Render changes as indented JSON."""
    return json.dumps(changes, indent=2)
