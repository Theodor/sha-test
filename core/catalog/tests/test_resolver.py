from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from aij.catalog.catalog import Catalog
from aij.catalog.resolver import CycleError, ResolutionError, resolve

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path


def test_transitive_closure_includes_implicit_k8s_refs(
    write_component: Callable[..., Path], tmp_path: Path
) -> None:
    base = tmp_path / "catalog"
    write_component(
        base,
        "profile_test",
        "apiVersion: aij/v1\nkind: Profile\nmetadata:\n  name: test\n"
        "spec:\n  dependencies: [pod_app]\n",
    )
    write_component(
        base,
        "pod_app",
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: app\n"
        "spec:\n  containers:\n    - name: app\n      image: localhost/app\n"
        "  volumes:\n    - name: cfg\n      configMap:\n        name: cfg\n",
    )
    write_component(
        base, "image_app", "apiVersion: aij/v1\nkind: Image\nmetadata:\n  name: app\n"
    )
    write_component(
        base,
        "configmap_cfg",
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cfg\n",
    )
    catalog = Catalog.load(base / "components")

    closure = resolve(catalog, "test")

    assert closure == ["image_app", "configmap_cfg", "pod_app", "profile_test"]


def test_resolve_accepts_full_identity(
    write_component: Callable[..., Path], tmp_path: Path
) -> None:
    base = tmp_path / "catalog"
    write_component(
        base,
        "profile_test",
        "apiVersion: aij/v1\nkind: Profile\nmetadata:\n  name: test\n"
        "spec:\n  dependencies: []\n",
    )
    catalog = Catalog.load(base / "components")
    assert resolve(catalog, "profile_test") == ["profile_test"]
    assert resolve(catalog, "test") == ["profile_test"]


def test_profile_inclusion_recurses(
    write_component: Callable[..., Path], tmp_path: Path
) -> None:
    base = tmp_path / "catalog"
    write_component(
        base,
        "profile_parent",
        "apiVersion: aij/v1\nkind: Profile\nmetadata:\n  name: parent\n"
        "spec:\n  dependencies: [profile_child, pod_x]\n",
    )
    write_component(
        base,
        "profile_child",
        "apiVersion: aij/v1\nkind: Profile\nmetadata:\n  name: child\n"
        "spec:\n  dependencies: [image_y]\n",
    )
    write_component(
        base,
        "pod_x",
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: x\n"
        "spec:\n  containers:\n    - image: localhost/x\n",
    )
    write_component(
        base, "image_x", "apiVersion: aij/v1\nkind: Image\nmetadata:\n  name: x\n"
    )
    write_component(
        base, "image_y", "apiVersion: aij/v1\nkind: Image\nmetadata:\n  name: y\n"
    )
    catalog = Catalog.load(base / "components")

    closure = resolve(catalog, "parent")
    assert set(closure) == {
        "profile_parent",
        "profile_child",
        "pod_x",
        "image_x",
        "image_y",
    }
    assert closure[-1] == "profile_parent"


def test_repo_dependency_recurses(
    write_component: Callable[..., Path], tmp_path: Path
) -> None:
    base = tmp_path / "catalog"
    write_component(
        base,
        "profile_dev",
        "apiVersion: aij/v1\nkind: Profile\nmetadata:\n  name: dev\n"
        "spec:\n  dependencies: [repo_jcomp]\n",
    )
    write_component(
        base,
        "repo_jcomp",
        "apiVersion: aij/v1\nkind: Repository\nmetadata:\n  name: jcomp\n"
        "spec:\n  clone_url: git@example.com:jcomp.git\n  dependencies: [repo_llvm]\n",
    )
    write_component(
        base,
        "repo_llvm",
        "apiVersion: aij/v1\nkind: Repository\nmetadata:\n  name: llvm\n"
        "spec:\n  clone_url: git@example.com:llvm.git\n  dependencies: []\n",
    )
    catalog = Catalog.load(base / "components")
    closure = resolve(catalog, "dev")
    assert set(closure) == {"profile_dev", "repo_jcomp", "repo_llvm"}
    assert closure[-1] == "profile_dev"


def test_cycle_between_profiles_raises(
    write_component: Callable[..., Path], tmp_path: Path
) -> None:
    base = tmp_path / "catalog"
    write_component(
        base,
        "profile_a",
        "apiVersion: aij/v1\nkind: Profile\nmetadata:\n  name: a\n"
        "spec:\n  dependencies: [profile_b]\n",
    )
    write_component(
        base,
        "profile_b",
        "apiVersion: aij/v1\nkind: Profile\nmetadata:\n  name: b\n"
        "spec:\n  dependencies: [profile_a]\n",
    )
    catalog = Catalog.load(base / "components")
    with pytest.raises(CycleError) as exc:
        resolve(catalog, "a")
    assert "cycle" in str(exc.value)


def test_cycle_between_repos_raises(
    write_component: Callable[..., Path], tmp_path: Path
) -> None:
    base = tmp_path / "catalog"
    write_component(
        base,
        "repo_a",
        "apiVersion: aij/v1\nkind: Repository\nmetadata:\n  name: a\n"
        "spec:\n  clone_url: git@a.git\n  dependencies: [repo_b]\n",
    )
    write_component(
        base,
        "repo_b",
        "apiVersion: aij/v1\nkind: Repository\nmetadata:\n  name: b\n"
        "spec:\n  clone_url: git@b.git\n  dependencies: [repo_a]\n",
    )
    catalog = Catalog.load(base / "components")
    with pytest.raises(CycleError):
        resolve(catalog, "repo_a")


def test_self_cycle_raises(
    write_component: Callable[..., Path], tmp_path: Path
) -> None:
    base = tmp_path / "catalog"
    write_component(
        base,
        "profile_loop",
        "apiVersion: aij/v1\nkind: Profile\nmetadata:\n  name: loop\n"
        "spec:\n  dependencies: [profile_loop]\n",
    )
    catalog = Catalog.load(base / "components")
    with pytest.raises(CycleError):
        resolve(catalog, "loop")


def test_unknown_profile_raises_resolution_error(
    write_component: Callable[..., Path], tmp_path: Path
) -> None:
    base = tmp_path / "catalog"
    write_component(
        base,
        "profile_real",
        "apiVersion: aij/v1\nkind: Profile\nmetadata:\n  name: real\n"
        "spec:\n  dependencies: []\n",
    )
    catalog = Catalog.load(base / "components")
    with pytest.raises(ResolutionError):
        resolve(catalog, "nonexistent")


def test_diamond_dependency_not_a_cycle(
    write_component: Callable[..., Path], tmp_path: Path
) -> None:
    base = tmp_path / "catalog"
    write_component(
        base,
        "profile_top",
        "apiVersion: aij/v1\nkind: Profile\nmetadata:\n  name: top\n"
        "spec:\n  dependencies: [profile_left, profile_right]\n",
    )
    write_component(
        base,
        "profile_left",
        "apiVersion: aij/v1\nkind: Profile\nmetadata:\n  name: left\n"
        "spec:\n  dependencies: [image_shared]\n",
    )
    write_component(
        base,
        "profile_right",
        "apiVersion: aij/v1\nkind: Profile\nmetadata:\n  name: right\n"
        "spec:\n  dependencies: [image_shared]\n",
    )
    write_component(
        base,
        "image_shared",
        "apiVersion: aij/v1\nkind: Image\nmetadata:\n  name: shared\n",
    )
    catalog = Catalog.load(base / "components")
    closure = resolve(catalog, "top")
    assert set(closure) == {
        "profile_top",
        "profile_left",
        "profile_right",
        "image_shared",
    }
    assert closure.count("image_shared") == 1
