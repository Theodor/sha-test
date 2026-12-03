from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path


def _write_component(base: Path, identity: str, files: dict[str, str]) -> Path:
    """Write a component directory with one or more named files."""
    comp_dir = base / "components" / identity
    comp_dir.mkdir(parents=True)
    for name, content in files.items():
        (comp_dir / name).write_text(content)
    return comp_dir


def _profile_yaml(name: str, deps: list[str]) -> str:
    deps_str = ", ".join(deps)
    return (
        "apiVersion: aij/v1\nkind: Profile\nmetadata:\n  name: "
        + name
        + "\nspec:\n  dependencies: ["
        + deps_str
        + "]\n"
    )


@pytest.fixture
def write_component() -> Callable[..., Path]:
    """Return the :func:`_write_component` helper."""
    return _write_component


@pytest.fixture
def profile_yaml() -> Callable[[str, list[str]], str]:
    """Return the :func:`_profile_yaml` helper."""
    return _profile_yaml
