"""Environment variables that selected ``AijEnv`` components declare for pods.

:func:`declared_env` reads each selected ``aij_$name`` object.
:func:`resolve_env` turns the declarations into values: from the caller's
environment first, then a value saved earlier under ``<state dir>/secrets/``
(see :func:`store_value`); a ``generate: true`` variable that is unset gets a random
value, stored under ``<state dir>/secrets/`` (mode 0600; the state dir is
``$PROJ_HOME/.aij``) so it stays the same across runs; an ``optional: true``
variable that is unset becomes empty. Every other unset variable is reported as
missing, with its ``obtain`` hint.
"""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from typing import TYPE_CHECKING, cast

import yaml

from aij.catalog.models import AijEnvObject, EnvVarSpec, parse_aij_object
from aij.catalog.selection import manifest_path

if TYPE_CHECKING:
    from collections.abc import Mapping
    from pathlib import Path

    from aij.catalog.selection import Selection


@dataclass(frozen=True)
class MissingEnv:
    """A required variable with no value: its name and how to obtain one."""

    name: str
    obtain: str


def declared_env(selection: Selection) -> dict[str, EnvVarSpec]:
    """Return the variables the selected ``AijEnv`` components declare."""
    declared: dict[str, EnvVarSpec] = {}
    for comp in selection.envs:
        data = yaml.safe_load(manifest_path(comp).read_text())
        obj = parse_aij_object(cast("dict[str, object]", data))
        if isinstance(obj, AijEnvObject):
            declared.update(obj.spec.env_vars)
    return declared


def resolve_env(
    declared: Mapping[str, EnvVarSpec],
    environ: Mapping[str, str],
    state_dir: Path,
    *,
    generate: bool = True,
) -> tuple[dict[str, str], list[MissingEnv]]:
    """Return the value of each declared variable, and the missing ones."""
    values: dict[str, str] = {}
    missing: list[MissingEnv] = []
    for name, spec in declared.items():
        value = environ.get(name) or _stored(state_dir, name)
        if value:
            values[name] = value
        elif spec.generate and generate:
            values[name] = _stored_secret(state_dir, name)
        elif spec.optional:
            values[name] = ""
        else:
            missing.append(MissingEnv(name, spec.obtain))
    return values, missing


def store_value(state_dir: Path, name: str, value: str) -> None:
    """Save ``value`` for ``name`` under ``<state dir>/secrets/`` (mode 0600)."""
    path = state_dir / "secrets" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.parent.chmod(0o700)
    path.unlink(missing_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(value + "\n")


def _stored(state_dir: Path, name: str) -> str | None:
    path = state_dir / "secrets" / name
    return path.read_text().strip() if path.is_file() else None


def _stored_secret(state_dir: Path, name: str) -> str:
    value = _stored(state_dir, name)
    if value:
        return value
    value = secrets.token_urlsafe(24)
    store_value(state_dir, name, value)
    return value
