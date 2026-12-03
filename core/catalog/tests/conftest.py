from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

_FILE_NAMES = {
    "profile": "profile.yaml",
    "repo": "repo.yaml",
    "image": "image.yaml",
    "buildconfig": "buildconfig.yaml",
    "aij": "aij.yaml",
    "pod": "pod.yaml",
    "configmap": "configmap.yaml",
    "pvc": "pvc.yaml",
    "secret": "secret.yaml",
    "deployment": "deployment.yaml",
}


def _write_component(base: Path, identity: str, content: str) -> Path:
    """Write a component directory with a single object file."""
    kind = identity.split("_", 1)[0]
    comp_dir = base / "components" / identity
    comp_dir.mkdir(parents=True)
    if kind == "image":
        (comp_dir / "Containerfile").write_text("FROM ubuntu:22.04\n")
    if kind in _FILE_NAMES:
        (comp_dir / _FILE_NAMES[kind]).write_text(content)
    return comp_dir


@pytest.fixture
def write_component() -> Callable[..., Path]:
    """Return the :func:`_write_component` helper for building fake catalogs."""
    return _write_component
