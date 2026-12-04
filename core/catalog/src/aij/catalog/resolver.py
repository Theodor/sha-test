"""Dependency resolution: transitive closure with cycle detection.

Starting from a profile, walk ``spec.dependencies`` and implicit k8s manifest
references recursively to collect the transitive closure (ADR-004). This is the
shared foundation for ADR-004's RESOLVE step and ADR-007's dependency-aware
expansion: the same graph (profile deps + implicit k8s refs) drives both.

Cycles anywhere in the graph are detected (DFS with a gray/black coloring —
``on_stack`` is the gray set, ``visited`` is the black set) and rejected. The
resolver operates on a loaded :class:`~aij.catalog.catalog.Catalog`; each
component's ``dependencies`` are already filtered to existing identities, so
every edge traversed resolves.

The closure is returned in post-order (leaves first), which makes it suitable
for topological processing (e.g. build images before the pods that use them).
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Sequence

    from aij.catalog.catalog import Catalog
    from aij.catalog.component import Component


class ResolutionError(Exception):
    """The requested start component is not in the catalog."""

    def __init__(self, identity: str) -> None:
        """Format the message from the unknown identity."""
        super().__init__(f"unknown component: {identity}")


class CycleError(Exception):
    """The dependency graph contains a cycle."""

    def __init__(self, path: Sequence[str]) -> None:
        """Format the message from the cyclic path of identities."""
        super().__init__(f"cycle detected: {' -> '.join(path)}")


def resolve(catalog: Catalog, profile: str) -> list[str]:
    """Return the transitive closure of ``profile`` as ordered identities.

    ``profile`` may be a full identity (``"profile_proj"``, ``"repo_llvm"``) or a
    bare profile name (``"proj"`` → ``profile_proj``). A bare name is prefixed
    with ``profile_`` only when the literal identity is not itself a catalog
    component, so non-profile components resolve by their full identity too.
    Raises :class:`ResolutionError` if the start component is unknown, or
    :class:`CycleError` if a cycle is found.
    """
    start = profile if profile in catalog else f"profile_{profile}"
    start_comp = catalog.get(start)
    if start_comp is None:
        raise ResolutionError(start)
    visited: set[str] = set()
    on_stack: set[str] = set()
    order: list[str] = []

    def visit(comp: Component, path: list[str]) -> None:
        if comp.identity in visited:
            return
        if comp.identity in on_stack:
            raise CycleError([*path, comp.identity])
        on_stack.add(comp.identity)
        for dep in comp.dependencies:
            child = catalog.get(dep)
            if child is not None:
                visit(child, [*path, comp.identity])
        on_stack.discard(comp.identity)
        visited.add(comp.identity)
        order.append(comp.identity)

    visit(start_comp, [])
    return order
