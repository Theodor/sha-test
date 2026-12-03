from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from aij.catalog.catalog import Catalog
from aij.catalog.resolver import CycleError, ResolutionError
from aij.catalog.selection import resolve_profile

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path


def _profile(
    write_component: Callable[..., Path], base: Path, name: str, deps: str
) -> None:
    write_component(
        base,
        f"profile_{name}",
        f"apiVersion: aij/v1\nkind: Profile\nmetadata:\n  name: {name}\n"
        f"spec:\n  dependencies: [{deps}]\n",
    )


def test_categorizes_pods_images_and_opencode_components(
    write_component: Callable[..., Path], tmp_path: Path
) -> None:
    base = tmp_path / "catalog"
    _profile(
        write_component,
        base,
        "dev",
        "pod_app, image_app, agent_cod, skill_lint, mcp_build, opencode-config_base",
    )
    write_component(
        base,
        "pod_app",
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: app\n"
        "spec:\n  containers:\n    - name: app\n      image: localhost/app\n",
    )
    write_component(
        base, "image_app", "apiVersion: aij/v1\nkind: Image\nmetadata:\n  name: app\n"
    )
    (base / "components" / "agent_cod").mkdir(parents=True)
    (base / "components" / "agent_cod" / "agent.md").write_text("# Cod\n")
    (base / "components" / "skill_lint").mkdir(parents=True)
    (base / "components" / "skill_lint" / "SKILL.md").write_text("# Lint\n")
    (base / "components" / "mcp_build").mkdir(parents=True)
    (base / "components" / "mcp_build" / "mcp.json").write_text('{"type":"stdio"}')
    (base / "components" / "opencode-config_base").mkdir(parents=True)
    (base / "components" / "opencode-config_base" / "opencode.json").write_text("{}")
    catalog = Catalog.load(base / "components")

    selection = resolve_profile(catalog, "dev")

    assert selection.profile == "profile_dev"
    assert [c.identity for c in selection.pods] == ["pod_app"]
    assert [c.identity for c in selection.native_k8s] == ["pod_app"]
    assert [c.identity for c in selection.images] == ["image_app"]
    assert [c.identity for c in selection.agents] == ["agent_cod"]
    assert [c.identity for c in selection.skills] == ["skill_lint"]
    assert [c.identity for c in selection.mcp_servers] == ["mcp_build"]
    assert selection.opencode_config is not None
    assert selection.opencode_config.identity == "opencode-config_base"
    assert selection.errors == ()


def test_native_k8s_manifest_paths_are_precomputed(
    write_component: Callable[..., Path], tmp_path: Path
) -> None:
    base = tmp_path / "catalog"
    _profile(write_component, base, "dev", "pod_app, configmap_cfg")
    write_component(
        base,
        "pod_app",
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: app\n"
        "spec:\n  containers:\n    - image: localhost/app\n",
    )
    write_component(
        base,
        "configmap_cfg",
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cfg\n",
    )
    catalog = Catalog.load(base / "components")

    selection = resolve_profile(catalog, "dev")

    paths = selection.native_k8s_manifest_paths
    assert sorted(p.name for p in paths) == ["configmap.yaml", "pod.yaml"]
    assert all(p.parent.name.startswith(("pod_", "configmap_")) for p in paths)


def test_native_k8s_leaves_before_pods(
    write_component: Callable[..., Path], tmp_path: Path
) -> None:
    base = tmp_path / "catalog"
    _profile(write_component, base, "dev", "pod_app")
    write_component(
        base,
        "pod_app",
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: app\n"
        "spec:\n  containers:\n    - image: localhost/app\n"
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

    selection = resolve_profile(catalog, "dev")

    ids = [c.identity for c in selection.native_k8s]
    assert ids == ["configmap_cfg", "pod_app"]


def test_bare_name_resolves_to_profile_identity(
    write_component: Callable[..., Path], tmp_path: Path
) -> None:
    base = tmp_path / "catalog"
    _profile(write_component, base, "proj", "")
    catalog = Catalog.load(base / "components")

    selection = resolve_profile(catalog, "proj")

    assert selection.profile == "profile_proj"
    assert selection.closure == ("profile_proj",)


def test_full_identity_also_accepted(
    write_component: Callable[..., Path], tmp_path: Path
) -> None:
    base = tmp_path / "catalog"
    _profile(write_component, base, "proj", "")
    catalog = Catalog.load(base / "components")

    selection = resolve_profile(catalog, "profile_proj")

    assert selection.profile == "profile_proj"


def test_multiple_opencode_configs_is_an_error(
    write_component: Callable[..., Path], tmp_path: Path
) -> None:
    base = tmp_path / "catalog"
    _profile(write_component, base, "dev", "opencode-config_a, opencode-config_b")
    for name in ("a", "b"):
        d = base / "components" / f"opencode-config_{name}"
        d.mkdir(parents=True)
        (d / "opencode.json").write_text("{}")
    catalog = Catalog.load(base / "components")

    selection = resolve_profile(catalog, "dev")

    assert selection.errors
    assert "opencode-config_a" in selection.errors[0]
    assert "opencode-config_b" in selection.errors[0]


def test_no_opencode_config_is_allowed(
    write_component: Callable[..., Path], tmp_path: Path
) -> None:
    base = tmp_path / "catalog"
    _profile(write_component, base, "dev", "pod_app")
    write_component(
        base,
        "pod_app",
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: app\n"
        "spec:\n  containers:\n    - image: localhost/app\n",
    )
    catalog = Catalog.load(base / "components")

    selection = resolve_profile(catalog, "dev")

    assert selection.opencode_config is None
    assert selection.errors == ()


def test_unknown_profile_raises_resolution_error(
    write_component: Callable[..., Path], tmp_path: Path
) -> None:
    base = tmp_path / "catalog"
    _profile(write_component, base, "real", "")
    catalog = Catalog.load(base / "components")

    with pytest.raises(ResolutionError):
        resolve_profile(catalog, "nope")


def test_cycle_propagates(write_component: Callable[..., Path], tmp_path: Path) -> None:
    base = tmp_path / "catalog"
    _profile(write_component, base, "a", "profile_b")
    _profile(write_component, base, "b", "profile_a")
    catalog = Catalog.load(base / "components")

    with pytest.raises(CycleError):
        resolve_profile(catalog, "a")


def test_repos_and_buildconfigs_are_in_closure_but_uncategorized(
    write_component: Callable[..., Path], tmp_path: Path
) -> None:
    base = tmp_path / "catalog"
    _profile(write_component, base, "dev", "repo_llvm, buildconfig_proj")
    write_component(
        base,
        "repo_llvm",
        "apiVersion: aij/v1\nkind: Repository\nmetadata:\n  name: llvm\n"
        "spec:\n  clone_url: git@x:llvm.git\n  dependencies: []\n",
    )
    write_component(
        base,
        "buildconfig_proj",
        "apiVersion: aij/v1\nkind: BuildConfig\nmetadata:\n  name: proj\n",
    )
    catalog = Catalog.load(base / "components")

    selection = resolve_profile(catalog, "dev")

    assert set(selection.closure) == {"profile_dev", "repo_llvm", "buildconfig_proj"}
    assert selection.pods == ()
    assert selection.images == ()
    assert selection.native_k8s == ()
