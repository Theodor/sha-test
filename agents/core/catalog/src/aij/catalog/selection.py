"""Profile resolution: the transitive closure categorized by kind.

:func:`resolve_profile` builds on :func:`aij.catalog.resolver.resolve` (the
transitive closure with cycle detection) and categorizes the result by kind so
the rendering pipeline can dispatch each component to the right output: native
k8s manifests to ``kube.yaml``, ``image_*`` to ``podman build``, and opencode
file-based components to ``opencode.json`` / ``.opencode/``.

The closure is post-ordered (leaves first), which is the order
:func:`aij.catalog.resolver.resolve` returns; this is preserved in every
category so ``kube.yaml`` lists configmaps/secrets/PVCs before the pods that
reference them (ideal for ``podman kube play``).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from aij.catalog.component import Component
from aij.catalog.kinds import Dispatch, lookup_kind
from aij.catalog.resolver import resolve

if TYPE_CHECKING:
    from pathlib import Path

    from aij.catalog.catalog import Catalog


@dataclass(frozen=True)
class Selection:
    """The resolved profile closure categorized by kind.

    ``closure`` is the full post-ordered identity list (leaves first). The
    categorized tuples are subsets of ``closure`` in the same order. ``errors``
    collects soft validation problems (e.g. more than one opencode-config base)
    that do not abort resolution but should stop the pipeline from running.
    """

    profile: str
    closure: tuple[str, ...]
    components: dict[str, Component] = field(default_factory=dict[str, Component])
    pods: tuple[Component, ...] = ()
    native_k8s: tuple[Component, ...] = ()
    native_k8s_manifest_paths: tuple[Path, ...] = ()
    images: tuple[Component, ...] = ()
    opencode_config: Component | None = None
    mcp_servers: tuple[Component, ...] = ()
    agents: tuple[Component, ...] = ()
    skills: tuple[Component, ...] = ()
    commands: tuple[Component, ...] = ()
    plugins: tuple[Component, ...] = ()
    tools: tuple[Component, ...] = ()
    envs: tuple[Component, ...] = ()
    errors: tuple[str, ...] = ()


def manifest_path(comp: Component) -> Path:
    """Return the object-file path for a parsed component (k8s or aij-custom)."""
    kind_def = lookup_kind(comp.kind)
    file_name = kind_def.object_file if kind_def is not None else None
    if file_name is None:
        msg = f"{comp.identity}: kind {comp.kind!r} has no object file"
        raise ValueError(msg)
    return comp.path / file_name


def resolve_profile(catalog: Catalog, profile: str) -> Selection:
    """Resolve a profile to a categorized :class:`Selection`.

    ``profile`` may be a full identity (``"profile_proj"``) or a bare name
    (``"proj"``); a bare name is prefixed with ``profile_`` only when the
    literal identity is not itself a catalog component. Raises
    :class:`ResolutionError` if the start component is unknown or
    :class:`CycleError` if a cycle is found (both from
    :func:`aij.catalog.resolver.resolve`).
    """
    closure = resolve(catalog, profile)
    start = profile if profile in catalog else f"profile_{profile}"
    components: dict[str, Component] = {}
    for identity in closure:
        comp = catalog.get(identity)
        if comp is not None:
            components[identity] = comp
    native_k8s: list[Component] = []
    buckets: dict[str, list[Component]] = {
        "pods": [],
        "images": [],
        "opencode_configs": [],
        "mcp_servers": [],
        "agents": [],
        "skills": [],
        "commands": [],
        "plugins": [],
        "tools": [],
        "envs": [],
    }
    for identity in closure:
        comp = components.get(identity)
        if comp is None:
            continue
        if comp.dispatch is Dispatch.NATIVE_K8S:
            native_k8s.append(comp)
        bucket = _KIND_BUCKETS.get(comp.kind)
        if bucket is not None:
            buckets[bucket].append(comp)
    errors = [
        f"{e.identity}: {e.message}" for e in catalog.errors if e.identity in components
    ]
    opencode_configs = buckets["opencode_configs"]
    if not opencode_configs and "pod_opencode" in components:
        errors.append("pod_opencode needs one opencode-config component")
    if len(opencode_configs) > 1:
        names = ", ".join(c.identity for c in opencode_configs)
        errors.append(f"multiple opencode-config components selected: {names}")
    opencode_config = opencode_configs[0] if opencode_configs else None
    manifest_paths = tuple(manifest_path(c) for c in native_k8s)
    return Selection(
        profile=start,
        closure=tuple(closure),
        components=components,
        pods=tuple(buckets["pods"]),
        native_k8s=tuple(native_k8s),
        native_k8s_manifest_paths=manifest_paths,
        images=tuple(buckets["images"]),
        opencode_config=opencode_config,
        mcp_servers=tuple(buckets["mcp_servers"]),
        agents=tuple(buckets["agents"]),
        skills=tuple(buckets["skills"]),
        commands=tuple(buckets["commands"]),
        plugins=tuple(buckets["plugins"]),
        tools=tuple(buckets["tools"]),
        envs=tuple(buckets["envs"]),
        errors=tuple(errors),
    )


_KIND_BUCKETS: dict[str, str] = {
    "pod": "pods",
    "image": "images",
    "opencode-config": "opencode_configs",
    "mcp": "mcp_servers",
    "agent": "agents",
    "skill": "skills",
    "command": "commands",
    "opencode-plugin": "plugins",
    "tool": "tools",
    "aij": "envs",
}
