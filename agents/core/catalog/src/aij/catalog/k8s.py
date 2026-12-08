"""Implicit dependency extraction from native Kubernetes manifests.

Kubernetes manifests declare their structural dependencies through standard
reference fields (image, configMap, secret, PVC, envFrom, env.valueFrom). AIJ
parses these to build the dependency graph — no separate annotation is needed
(ADR-004). A reference creates an edge only when the referenced name matches a
component in the catalog; the catalog's second pass filters candidate edges to
existing identities, so this module just produces candidate identities.

Both Pod-style manifests (``spec.containers``) and workload manifests with a
template (Deployment, DaemonSet, Job → ``spec.template.spec.containers``) are
handled. Container image references create an ``image_$name`` edge only when
the image is a ``localhost/$name`` reference — a remote registry image
(``docker.io/…``, ``registry.example/…``) creates no edge.

YAML data is untyped at the boundary (``yaml.safe_load`` returns ``Any``), so
this module narrows with ``isinstance`` + ``cast`` to ``dict[str, object]``
which keeps pyright strict mode satisfied.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, cast

if TYPE_CHECKING:
    from collections.abc import Mapping


def _as_list(value: object) -> list[object]:
    """Coerce a YAML scalar/None/list into a list."""
    if value is None:
        return []
    if isinstance(value, list):
        return cast("list[object]", value)
    return [value]


def _as_dict(value: object) -> dict[str, object] | None:
    """Narrow an object to ``dict[str, object]`` or return ``None``."""
    if isinstance(value, dict):
        return cast("dict[str, object]", value)
    return None


def _name_ref(kind: str, ref: object) -> str | None:
    """Extract a ``$kind_$name`` edge from a ref object with a ``name`` field."""
    d = _as_dict(ref)
    if d is not None:
        name = d.get("name")
        if isinstance(name, str):
            return f"{kind}_{name}"
    return None


def _refs_from_env(env: object, refs: list[str]) -> None:
    """Append configMapKeyRef and secretKeyRef references from an env entry."""
    d = _as_dict(env)
    if d is None:
        return
    value_from = _as_dict(d.get("valueFrom"))
    if value_from is None:
        return
    for kind, key in (("configmap", "configMapKeyRef"), ("secret", "secretKeyRef")):
        edge = _name_ref(kind, value_from.get(key))
        if edge is not None:
            refs.append(edge)


def _refs_from_env_from(env_from: object, refs: list[str]) -> None:
    """Append configMapRef and secretRef references from an envFrom entry."""
    d = _as_dict(env_from)
    if d is None:
        return
    for kind, key in (("configmap", "configMapRef"), ("secret", "secretRef")):
        edge = _name_ref(kind, d.get(key))
        if edge is not None:
            refs.append(edge)


def _refs_from_container(container: object, refs: list[str]) -> None:
    """Append image, env, and envFrom references from a single container."""
    d = _as_dict(container)
    if d is None:
        return
    image = d.get("image")
    if isinstance(image, str) and image.startswith("localhost/"):
        name = image.removeprefix("localhost/")
        name = name.split(":", 1)[0].split("@", 1)[0]
        if name:
            refs.append(f"image_{name}")
    for env in _as_list(d.get("env")):
        _refs_from_env(env, refs)
    for env_from in _as_list(d.get("envFrom")):
        _refs_from_env_from(env_from, refs)


def _refs_from_volume(volume: object, refs: list[str]) -> None:
    """Append configMap, secret, and PVC references from a single volume."""
    d = _as_dict(volume)
    if d is None:
        return
    cm_edge = _name_ref("configmap", d.get("configMap"))
    if cm_edge is not None:
        refs.append(cm_edge)
    sec = _as_dict(d.get("secret"))
    if sec is not None and isinstance(sec.get("secretName"), str):
        refs.append(f"secret_{sec['secretName']}")
    pvc = _as_dict(d.get("persistentVolumeClaim"))
    if pvc is not None and isinstance(pvc.get("claimName"), str):
        refs.append(f"pvc_{pvc['claimName']}")


def manifest_error(doc: Mapping[str, object]) -> str | None:
    """Check the workload types and network isolation supported by aij."""
    kind = doc.get("kind")
    if kind not in (
        "Pod",
        "Deployment",
        "DaemonSet",
        "Job",
        "Secret",
        "ConfigMap",
        "PersistentVolumeClaim",
    ):
        return f"unsupported Kubernetes kind {kind!r}"
    spec = _as_dict(doc.get("spec")) or {}
    if kind in ("Deployment", "DaemonSet", "Job"):
        template = _as_dict(spec.get("template")) or {}
        spec = _as_dict(template.get("spec")) or {}
    if spec.get("hostNetwork", False) is not False:
        return "hostNetwork must be false or absent"
    return None


def extract_k8s_refs(doc: Mapping[str, object]) -> list[str]:
    """Extract candidate dependency identities from a native k8s manifest.

    Returns a deduplicated, order-preserving list of ``$kind_$name`` candidate
    identities. The catalog filters these to components that actually exist.
    """
    refs: list[str] = []
    spec = _as_dict(doc.get("spec"))
    if spec is None:
        return refs
    template_spec: dict[str, object] = {}
    template = _as_dict(spec.get("template"))
    if template is not None:
        ts = _as_dict(template.get("spec"))
        if ts is not None:
            template_spec = ts
    for container in _as_list(spec.get("containers")) + _as_list(
        spec.get("initContainers")
    ):
        _refs_from_container(container, refs)
    for container in _as_list(template_spec.get("containers")) + _as_list(
        template_spec.get("initContainers")
    ):
        _refs_from_container(container, refs)
    for volume in _as_list(spec.get("volumes")) + _as_list(
        template_spec.get("volumes")
    ):
        _refs_from_volume(volume, refs)
    return _dedup(refs)


def _dedup(items: list[str]) -> list[str]:
    """Deduplicate a list while preserving order."""
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out
