"""Pydantic models for aij-custom component objects (k8s-style YAML).

Each aij-custom kind (Profile, Repository, Image, BuildConfig, AijEnv) maps to
a pydantic model; a discriminated union on ``kind`` dispatches parsing
(ADR-004). The object uses the standard Kubernetes shape: ``apiVersion``
(schema version), ``kind``, ``metadata`` (``name`` required), and ``spec``
(kind-specific fields).

Only the fields needed for dependency resolution are typed strictly
(``spec.dependencies`` on Profile and Repository). All other fields are accepted
permissively (``extra="allow"``) so the catalog stays loadable as the schema
grows; full per-field validation is deferred to ``aij check`` hardening.
``apiVersion`` is accepted as a plain string — migration on a version bump is a
future ``aij check`` concern, not a discovery concern.
"""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, ValidationError


class ObjectMeta(BaseModel):
    """Standard k8s ``metadata`` block (``name`` required, rest permissive)."""

    model_config = ConfigDict(extra="allow")
    name: str


class _BaseSpec(BaseModel):
    """Base for permissive specs: unknown fields are allowed, not rejected."""

    model_config = ConfigDict(extra="allow")


class ProfileSpec(_BaseSpec):
    """Profile spec: ``spec.dependencies`` lists selected component identities."""

    dependencies: list[str] = Field(default_factory=list)


class RepositorySpec(_BaseSpec):
    """Repository spec: ``spec.dependencies`` lists other repos it needs."""

    dependencies: list[str] = Field(default_factory=list)


class ImageSpec(_BaseSpec):
    """Image spec: optional metadata alongside a ``Containerfile`` (no deps)."""


class BuildConfigSpec(_BaseSpec):
    """BuildConfig spec: build-tool configuration (no deps)."""


class EnvVarSpec(_BaseSpec):
    """One environment variable an ``AijEnv`` declares for pods."""

    description: str = ""
    obtain: str = ""
    pods: list[str] = Field(default_factory=list)
    generate: bool = False
    optional: bool = False


class AijEnvSpec(_BaseSpec):
    """AijEnv spec: environment variables for pods (no deps)."""

    env_vars: dict[str, EnvVarSpec] = Field(default_factory=dict)


class _BaseObject(BaseModel):
    """Base for aij-custom objects: the k8s-style envelope."""

    model_config = ConfigDict(extra="allow", populate_by_name=True)
    api_version: Literal["aij/v1"] = Field(alias="apiVersion")
    metadata: ObjectMeta


class ProfileObject(_BaseObject):
    """``kind: Profile`` — the selection DAG entry point."""

    kind: Literal["Profile"]
    spec: ProfileSpec = Field(default_factory=ProfileSpec)


class RepositoryObject(_BaseObject):
    """``kind: Repository`` — a git submodule (``aij checkout``)."""

    kind: Literal["Repository"]
    spec: RepositorySpec = Field(default_factory=RepositorySpec)


class ImageObject(_BaseObject):
    """``kind: Image`` — a buildable container image."""

    kind: Literal["Image"]
    spec: ImageSpec = Field(default_factory=ImageSpec)


class BuildConfigObject(_BaseObject):
    """``kind: BuildConfig`` — build-tool configuration."""

    kind: Literal["BuildConfig"]
    spec: BuildConfigSpec = Field(default_factory=BuildConfigSpec)


class AijEnvObject(_BaseObject):
    """``kind: AijEnv`` — required environment variables."""

    kind: Literal["AijEnv"]
    spec: AijEnvSpec = Field(default_factory=AijEnvSpec)


AijObjectUnion = (
    ProfileObject | RepositoryObject | ImageObject | BuildConfigObject | AijEnvObject
)

AijObject = Annotated[AijObjectUnion, Field(discriminator="kind")]

_object_adapter: TypeAdapter[AijObjectUnion] = TypeAdapter(AijObject)


def parse_aij_object(data: object) -> AijObjectUnion:
    """Parse a raw dict into the right aij-custom model via the ``kind`` field.

    Raises :class:`pydantic.ValidationError` if the ``kind`` is unknown or
    required fields are missing.
    """
    return _object_adapter.validate_python(data)


def object_dependencies(obj: AijObjectUnion) -> list[str]:
    """Return the ``spec.dependencies`` of an object, or ``[]`` for leaves."""
    if isinstance(obj, ProfileObject | RepositoryObject):
        return list(obj.spec.dependencies)
    return []


def parse_validation_error(exc: ValidationError) -> str:
    """Render a pydantic ``ValidationError`` as a concise single-line message."""
    parts: list[str] = []
    for err in exc.errors():
        loc = ".".join(str(p) for p in err["loc"] if p != "")
        parts.append(f"{loc}: {err['msg']}" if loc else err["msg"])
    return "; ".join(parts) if parts else "validation error"
