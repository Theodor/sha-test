from __future__ import annotations

import pytest
from pydantic import ValidationError

from aij.catalog.models import (
    AijEnvObject,
    BuildConfigObject,
    ImageObject,
    ProfileObject,
    RepositoryObject,
    object_dependencies,
    parse_aij_object,
)


def test_parse_profile_dispatches_by_kind() -> None:
    obj = parse_aij_object(
        {
            "apiVersion": "aij/v1",
            "kind": "Profile",
            "metadata": {"name": "proj"},
            "spec": {"dependencies": ["pod_opencode", "image_llvm"]},
        }
    )
    assert isinstance(obj, ProfileObject)
    assert obj.metadata.name == "proj"
    assert obj.spec.dependencies == ["pod_opencode", "image_llvm"]


def test_parse_repository_extracts_dependencies() -> None:
    obj = parse_aij_object(
        {
            "apiVersion": "aij/v1",
            "kind": "Repository",
            "metadata": {"name": "jcomp"},
            "spec": {
                "clone_url": "git@example.com:jcomp.git",
                "default_branch": "master",
                "dependencies": ["repo_llvm"],
            },
        }
    )
    assert isinstance(obj, RepositoryObject)
    assert object_dependencies(obj) == ["repo_llvm"]


def test_parse_image_has_no_dependencies() -> None:
    obj = parse_aij_object(
        {
            "apiVersion": "aij/v1",
            "kind": "Image",
            "metadata": {"name": "opencode"},
            "spec": {"tag": "latest"},
        }
    )
    assert isinstance(obj, ImageObject)
    assert object_dependencies(obj) == []


def test_parse_buildconfig_and_aijenv_are_leaves() -> None:
    buildconfig = parse_aij_object(
        {
            "apiVersion": "aij/v1",
            "kind": "BuildConfig",
            "metadata": {"name": "proj"},
            "spec": {"tools": {"jtreg": "/path/to/jtreg"}},
        }
    )
    aijenv = parse_aij_object(
        {
            "apiVersion": "aij/v1",
            "kind": "AijEnv",
            "metadata": {"name": "env"},
            "spec": {"env_vars": {"API_KEY": {"description": "key"}}},
        }
    )
    assert isinstance(buildconfig, BuildConfigObject)
    assert isinstance(aijenv, AijEnvObject)
    assert object_dependencies(buildconfig) == []
    assert object_dependencies(aijenv) == []


def test_profile_without_spec_defaults_to_empty_dependencies() -> None:
    obj = parse_aij_object(
        {
            "apiVersion": "aij/v1",
            "kind": "Profile",
            "metadata": {"name": "empty"},
        }
    )
    assert isinstance(obj, ProfileObject)
    assert obj.spec.dependencies == []


def test_unknown_kind_raises_validation_error() -> None:
    with pytest.raises(ValidationError):
        parse_aij_object(
            {
                "apiVersion": "aij/v1",
                "kind": "Widget",
                "metadata": {"name": "x"},
                "spec": {},
            }
        )


def test_missing_metadata_name_raises() -> None:
    with pytest.raises(ValidationError):
        parse_aij_object({"apiVersion": "aij/v1", "kind": "Profile", "spec": {}})


def test_extra_fields_are_allowed() -> None:
    obj = parse_aij_object(
        {
            "apiVersion": "aij/v1",
            "kind": "Profile",
            "metadata": {"name": "proj", "labels": {"team": "dev"}},
            "spec": {"dependencies": [], "extra_field": 42},
        }
    )
    assert isinstance(obj, ProfileObject)
    assert obj.spec.dependencies == []
