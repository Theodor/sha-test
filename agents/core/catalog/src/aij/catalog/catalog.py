"""Catalog: scan ``components/`` and build the component registry.

Discovery is a two-pass load (ADR-004):

1. **Discover + parse.** Scan every ``$kind_$name`` subdirectory under
   ``components/``, split the identity, look up the kind, and parse the kind's
   object file to collect *raw* (unfiltered) dependencies.
2. **Filter.** Drop every raw dependency that does not resolve to a component
   in the registry — a reference creates an edge only when the referenced name
   matches a catalog component (ADR-004).

The load is *tolerant*: per-component errors (unknown kind, missing file, parse
or schema failure) are collected rather than aborting the scan, so ``aij ls``
can still list the catalog and ``aij check`` (future) can report every error at
once.

The default ``components/`` directory is resolved relative to this module's
source file (the editable-install source lives inside the repo, so
``components/`` is found by walking up from ``__file__``). Pass an explicit
``components_dir`` to override (e.g. for tests).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import cast

import yaml
from pydantic import ValidationError

from aij.catalog.component import CatalogError, Component
from aij.catalog.k8s import extract_k8s_refs, manifest_error
from aij.catalog.kinds import (
    FILE_PAYLOADS,
    Dispatch,
    KindDef,
    lookup_kind,
    split_identity,
)
from aij.catalog.models import (
    object_dependencies,
    parse_aij_object,
    parse_validation_error,
)


@dataclass(frozen=True)
class _RawComponent:
    """Pass-1 intermediate: a discovered dir with unfiltered deps and errors."""

    identity: str
    kind: str
    name: str
    path: Path
    dispatch: Dispatch
    raw_deps: tuple[str, ...]
    errors: tuple[CatalogError, ...]


@dataclass(frozen=True)
class Catalog:
    """The loaded component registry.

    ``components`` is keyed by identity (``$kind_$name``). ``errors`` collects
    per-component discovery failures (tolerant load). Use :meth:`load` to build
    one; the constructor is for tests that need a hand-built registry.
    """

    components: dict[str, Component] = field(default_factory=dict[str, Component])
    errors: tuple[CatalogError, ...] = ()
    components_dir: Path = field(default_factory=Path)

    def __len__(self) -> int:
        """Return the number of discovered components."""
        return len(self.components)

    def __contains__(self, identity: object) -> bool:
        """Return whether an identity is in the registry."""
        return identity in self.components

    def get(self, identity: str) -> Component | None:
        """Return the component for an identity, or ``None`` if not registered."""
        return self.components.get(identity)

    @property
    def identities(self) -> list[str]:
        """Return all component identities, sorted."""
        return sorted(self.components)

    def pods(self) -> list[Component]:
        """Return all ``pod_*`` components, sorted by identity."""
        return [
            self.components[i]
            for i in sorted(self.components)
            if self.components[i].kind == "pod"
        ]

    def others(self) -> list[Component]:
        """Return all non-``pod`` components, sorted by identity."""
        return [
            self.components[i]
            for i in sorted(self.components)
            if self.components[i].kind != "pod"
        ]

    @classmethod
    def load(cls, components_dir: Path | None = None) -> Catalog:
        """Discover and load the catalog from ``components_dir``.

        When ``components_dir`` is ``None``, the default is resolved relative to
        this module's source location (see module docstring).
        """
        base = (
            components_dir if components_dir is not None else _default_components_dir()
        )
        if not base.is_dir():
            return cls(components_dir=base)
        raw: dict[str, _RawComponent] = {}
        errors: list[CatalogError] = []
        for entry in sorted(base.iterdir()):
            if not entry.is_dir():
                continue
            result = _discover_one(entry)
            if result is None:
                continue
            raw[result.identity] = result
            errors.extend(result.errors)
        components: dict[str, Component] = {}
        for identity, rc in raw.items():
            filtered = tuple(d for d in rc.raw_deps if d in raw)
            if rc.dispatch is Dispatch.AIJ_CUSTOM:
                errors.extend(
                    CatalogError(identity, f"unknown dependency: {dep}")
                    for dep in rc.raw_deps
                    if dep not in raw
                )
            components[identity] = Component(
                identity=identity,
                kind=rc.kind,
                name=rc.name,
                path=rc.path,
                dispatch=rc.dispatch,
                dependencies=filtered,
            )
        return cls(
            components=components,
            errors=tuple(errors),
            components_dir=base,
        )


def _discover_one(entry: Path) -> _RawComponent | None:
    """Discover a single component directory; return ``None`` if not a component."""
    split = split_identity(entry.name)
    if split is None:
        return None
    kind_prefix, name = split
    identity = entry.name
    kind_def = lookup_kind(kind_prefix)
    if kind_def is None:
        return _RawComponent(
            identity=identity,
            kind=kind_prefix,
            name=name,
            path=entry,
            dispatch=Dispatch.FILE_BASED,
            raw_deps=(),
            errors=(CatalogError(identity, f"unknown kind: {kind_prefix!r}"),),
        )
    if kind_def.dispatch is Dispatch.FILE_BASED:
        return _RawComponent(
            identity=identity,
            kind=kind_prefix,
            name=name,
            path=entry,
            dispatch=kind_def.dispatch,
            raw_deps=(),
            errors=tuple(_payload_errors(entry, kind_prefix)),
        )
    raw_deps, parse_errors = _parse_object(entry, kind_def)
    return _RawComponent(
        identity=identity,
        kind=kind_prefix,
        name=name,
        path=entry,
        dispatch=kind_def.dispatch,
        raw_deps=tuple(raw_deps),
        errors=tuple(parse_errors),
    )


def _payload_errors(entry: Path, kind: str) -> list[CatalogError]:
    names = FILE_PAYLOADS[kind]
    payload = next((entry / n for n in names if (entry / n).is_file()), None)
    if payload is None:
        return [CatalogError(entry.name, "missing " + " or ".join(names))]
    if payload.suffix == ".json":
        try:
            if not isinstance(json.loads(payload.read_text()), dict):
                return [
                    CatalogError(entry.name, f"{payload.name}: expected a JSON object")
                ]
        except (OSError, ValueError) as exc:
            return [CatalogError(entry.name, f"{payload.name}: {exc}")]
    return []


def _parse_object(
    entry: Path, kind_def: KindDef
) -> tuple[list[str], list[CatalogError]]:
    """Parse a component's object file and return (raw_deps, errors)."""
    if kind_def.object_file is None:
        return [], []
    obj_file = entry / kind_def.object_file
    if not obj_file.is_file():
        if not kind_def.object_file_required:
            return [], []
        return [], [CatalogError(entry.name, f"missing {kind_def.object_file}")]
    try:
        text = obj_file.read_text()
    except OSError as exc:
        msg = f"cannot read {kind_def.object_file}: {exc}"
        return [], [CatalogError(entry.name, msg)]
    if kind_def.dispatch is Dispatch.AIJ_CUSTOM:
        return _parse_aij_custom(text, obj_file.name, entry.name, kind_def.model_kind)
    return _parse_native_k8s(text, obj_file.name, entry.name)


def _parse_aij_custom(
    text: str, file_name: str, identity: str, expected_kind: str | None
) -> tuple[list[str], list[CatalogError]]:
    """Parse an aij-custom YAML object with the discriminated union."""
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        return [], [CatalogError(identity, f"parse error in {file_name}: {exc}")]
    if not isinstance(data, dict):
        return [], [CatalogError(identity, f"{file_name}: expected a mapping")]
    try:
        obj = parse_aij_object(cast("dict[str, object]", data))
    except ValidationError as exc:
        msg = f"{file_name}: {parse_validation_error(exc)}"
        return [], [CatalogError(identity, msg)]
    if obj.kind != expected_kind:
        return [], [
            CatalogError(
                identity, f"{file_name}: expected {expected_kind}, got {obj.kind}"
            )
        ]
    return object_dependencies(obj), []


def _parse_native_k8s(
    text: str, file_name: str, identity: str
) -> tuple[list[str], list[CatalogError]]:
    """Parse a native k8s manifest and extract implicit references."""
    try:
        docs = list(yaml.safe_load_all(text))
    except yaml.YAMLError as exc:
        return [], [CatalogError(identity, f"parse error in {file_name}: {exc}")]
    refs: list[str] = []
    errors: list[CatalogError] = []
    for index, doc in enumerate(docs, 1):
        if doc is None:
            continue
        manifest = cast("dict[str, object]", doc) if isinstance(doc, dict) else {}
        problem = manifest_error(manifest)
        if problem:
            errors.append(
                CatalogError(identity, f"{file_name} document {index}: {problem}")
            )
        else:
            refs.extend(extract_k8s_refs(manifest))
    if not any(doc is not None for doc in docs):
        errors.append(CatalogError(identity, f"{file_name}: empty manifest"))
    return refs, errors


def _default_components_dir() -> Path:
    """Resolve the default ``components/`` dir relative to this source file.

    The editable-install source lives inside the repo, so walking up from
    ``__file__`` finds the repo-root ``components/`` directory.
    """
    here = Path(__file__).resolve()
    for parent in here.parents:
        candidate = parent / "components"
        if candidate.is_dir():
            return candidate
    return here.parents[5] / "components"
