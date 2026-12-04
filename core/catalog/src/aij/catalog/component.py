"""The :class:`Component` value: one discovered catalog entry and its edges.

A component is identified by its directory name (``$kind_$name``). Its direct
dependencies are the edges in the dependency graph: ``spec.dependencies`` for
profiles and repositories, and implicit k8s manifest references for native
manifests. File-based components (agents, skills, …) are leaves. Dependencies
are filtered to identities that exist in the catalog (a reference to a
non-catalog component creates no edge — ADR-004).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pathlib import Path

    from aij.catalog.kinds import Dispatch


@dataclass(frozen=True)
class Component:
    """One discovered component and its direct (filtered) dependencies."""

    identity: str
    kind: str
    name: str
    path: Path
    dispatch: Dispatch
    dependencies: tuple[str, ...]


@dataclass(frozen=True)
class CatalogError:
    """A per-component error collected during discovery (tolerant load)."""

    identity: str
    message: str
