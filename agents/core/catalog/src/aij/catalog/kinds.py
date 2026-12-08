"""Kind registry: maps a component directory prefix to its dispatch path.

Every component directory under ``components/`` is named ``$kind_$name``. The
kind (everything before the first underscore) determines what aij does with the
component when it is selected. This module is the one piece of central knowledge
aij carries about kinds — a component whose kind is not in the registry is
rejected by ``aij check`` (see ADR-004).

Kinds fall into three dispatch groups:

- ``AIJ_CUSTOM`` — a k8s-style YAML object (``apiVersion: aij/v1`` + ``kind:``)
  parsed by the pydantic discriminated union in :mod:`aij.catalog.models`. The
  object file carries ``spec.dependencies`` (for profiles and repositories).
- ``NATIVE_K8S`` — a native Kubernetes YAML manifest loaded with PyYAML. Its
  structural dependencies are parsed implicitly from standard reference fields
  (image, configMap, secret, PVC, envFrom, env.valueFrom); see
  :mod:`aij.catalog.k8s`.
- ``FILE_BASED`` — a self-contained opencode component (agent, skill, command,
  …) with no object to parse for dependencies. These are leaves in the
  dependency graph.

The native kinds are limited to those ``podman kube play`` supports (Pod,
Deployment, PersistentVolumeClaim, ConfigMap, Secret, DaemonSet, Job);
``Service`` and ``NetworkPolicy`` are excluded (ADR-006). New aij-custom kinds
are added by defining a pydantic model in :mod:`aij.catalog.models` and
registering the prefix here.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class Dispatch(StrEnum):
    """How aij consumes a component when it is selected."""

    AIJ_CUSTOM = "aij-custom"
    NATIVE_K8S = "native-k8s"
    FILE_BASED = "file-based"


@dataclass(frozen=True)
class KindDef:
    """Registry entry for a directory-prefix kind.

    ``object_file`` is the YAML file aij parses for ``AIJ_CUSTOM`` and
    ``NATIVE_K8S`` kinds (``None`` for file-based). For ``image_*`` the object
    file (``image.yaml``) is optional — a directory with only a ``Containerfile``
    is a valid image component. ``model_kind`` is the YAML ``kind:`` value the
    discriminated union dispatches on (``None`` for non-custom kinds).
    """

    prefix: str
    dispatch: Dispatch
    object_file: str | None
    model_kind: str | None
    object_file_required: bool = True


# Candidate payloads are ordered as the renderer selects them.
LINK_FILES: dict[str, tuple[str, ...]] = {
    "agent": ("agent.md", "agent.json"),
    "command": ("command.md", "command.json"),
    "tool": ("tool.md", "tool.ts"),
}
FILE_PAYLOADS = {
    **LINK_FILES,
    "skill": ("SKILL.md",),
    "opencode-config": ("opencode.json",),
    "opencode-plugin": ("package.json",),
    "mcp": ("mcp.json",),
}


_KINDS: dict[str, KindDef] = {
    # aij-custom kinds (parsed by the pydantic discriminated union)
    "profile": KindDef("profile", Dispatch.AIJ_CUSTOM, "profile.yaml", "Profile"),
    "repo": KindDef("repo", Dispatch.AIJ_CUSTOM, "repo.yaml", "Repository"),
    "image": KindDef(
        "image",
        Dispatch.AIJ_CUSTOM,
        "image.yaml",
        "Image",
        object_file_required=False,
    ),
    "buildconfig": KindDef(
        "buildconfig", Dispatch.AIJ_CUSTOM, "buildconfig.yaml", "BuildConfig"
    ),
    "aij": KindDef("aij", Dispatch.AIJ_CUSTOM, "aij.yaml", "AijEnv"),
    # native k8s kinds (podman kube play supported; ADR-006)
    "pod": KindDef("pod", Dispatch.NATIVE_K8S, "pod.yaml", None),
    "deployment": KindDef("deployment", Dispatch.NATIVE_K8S, "deployment.yaml", None),
    "daemonset": KindDef("daemonset", Dispatch.NATIVE_K8S, "daemonset.yaml", None),
    "job": KindDef("job", Dispatch.NATIVE_K8S, "job.yaml", None),
    "configmap": KindDef("configmap", Dispatch.NATIVE_K8S, "configmap.yaml", None),
    "secret": KindDef("secret", Dispatch.NATIVE_K8S, "secret.yaml", None),
    "pvc": KindDef("pvc", Dispatch.NATIVE_K8S, "pvc.yaml", None),
    # file-based opencode kinds (leaves in the dependency graph)
    "agent": KindDef("agent", Dispatch.FILE_BASED, None, None),
    "skill": KindDef("skill", Dispatch.FILE_BASED, None, None),
    "command": KindDef("command", Dispatch.FILE_BASED, None, None),
    "opencode-config": KindDef("opencode-config", Dispatch.FILE_BASED, None, None),
    "opencode-plugin": KindDef("opencode-plugin", Dispatch.FILE_BASED, None, None),
    "tool": KindDef("tool", Dispatch.FILE_BASED, None, None),
    "mcp": KindDef("mcp", Dispatch.FILE_BASED, None, None),
}


def split_identity(dir_name: str) -> tuple[str, str] | None:
    """Split a directory name into ``(kind, name)`` at the first underscore.

    Returns ``None`` if the name contains no underscore (no kind prefix). The
    kind never contains an underscore — multi-word kinds use hyphens — so the
    split at the first ``_`` is unambiguous (ADR-004).
    """
    if "_" not in dir_name:
        return None
    kind, name = dir_name.split("_", 1)
    if not kind or not name:
        return None
    return kind, name


def lookup_kind(prefix: str) -> KindDef | None:
    """Return the registry entry for a kind prefix, or ``None`` if unknown."""
    return _KINDS.get(prefix)


def registered_prefixes() -> frozenset[str]:
    """Return all registered kind prefixes."""
    return frozenset(_KINDS)


def native_k8s_prefixes() -> frozenset[str]:
    """Return the prefixes for native Kubernetes kinds."""
    return frozenset(
        k.prefix for k in _KINDS.values() if k.dispatch is Dispatch.NATIVE_K8S
    )
