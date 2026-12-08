from __future__ import annotations

from typing import TYPE_CHECKING

from aij.catalog.catalog import Catalog
from aij.catalog.kinds import Dispatch, lookup_kind, split_identity
from aij.catalog.selection import resolve_profile

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path


def test_split_identity() -> None:
    assert split_identity("pod_opencode") == ("pod", "opencode")
    assert split_identity("configmap_app-configs") == (
        "configmap",
        "app-configs",
    )
    assert split_identity("mcp_context7") == ("mcp", "context7")
    assert split_identity("no_underscore_here") == ("no", "underscore_here")


def test_split_identity_rejects_no_underscore() -> None:
    assert split_identity("README.md") is None
    assert split_identity("justaname") is None


def test_split_identity_rejects_empty_parts() -> None:
    assert split_identity("_name") is None
    assert split_identity("kind_") is None


def test_lookup_known_and_unknown_kinds() -> None:
    assert lookup_kind("profile") is not None
    assert lookup_kind("pod") is not None
    assert lookup_kind("agent") is not None
    assert lookup_kind("nonexistent") is None


def test_load_discovers_all_component_kinds(
    write_component: Callable[..., Path], tmp_path: Path
) -> None:
    base = tmp_path / "catalog"
    write_component(
        base,
        "profile_proj",
        "apiVersion: aij/v1\nkind: Profile\nmetadata:\n  name: proj\n"
        "spec:\n  dependencies: [pod_opencode, image_llvm]\n",
    )
    write_component(
        base,
        "pod_opencode",
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: opencode\n"
        "spec:\n  containers:\n    - image: localhost/llvm\n",
    )
    write_component(
        base, "image_llvm", "apiVersion: aij/v1\nkind: Image\nmetadata:\n  name: llvm\n"
    )
    write_component(base, "agent_coder", "")
    write_component(base, "skill_review", "")
    base.joinpath("components", "agent_coder", "agent.md").write_text("# Coder\n")
    base.joinpath("components", "skill_review", "SKILL.md").write_text("# Review\n")

    catalog = Catalog.load(base / "components")

    assert len(catalog) == 5
    assert catalog.errors == ()
    profile = catalog.get("profile_proj")
    assert profile is not None
    assert profile.dispatch is Dispatch.AIJ_CUSTOM
    assert set(profile.dependencies) == {"pod_opencode", "image_llvm"}
    pod = catalog.get("pod_opencode")
    assert pod is not None
    assert pod.dispatch is Dispatch.NATIVE_K8S
    assert pod.dependencies == ("image_llvm",)
    agent = catalog.get("agent_coder")
    assert agent is not None
    assert agent.dispatch is Dispatch.FILE_BASED
    assert agent.dependencies == ()


def test_load_filters_deps_to_existing_components(
    write_component: Callable[..., Path], tmp_path: Path
) -> None:
    base = tmp_path / "catalog"
    write_component(
        base,
        "profile_proj",
        "apiVersion: aij/v1\nkind: Profile\nmetadata:\n  name: proj\n"
        "spec:\n  dependencies: [pod_opencode, pod_nonexistent]\n",
    )
    write_component(
        base,
        "pod_opencode",
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: opencode\n"
        "spec:\n  containers: []\n",
    )
    catalog = Catalog.load(base / "components")
    profile = catalog.get("profile_proj")
    assert profile is not None
    assert profile.dependencies == ("pod_opencode",)
    assert "pod_nonexistent" in catalog.errors[0].message
    assert resolve_profile(catalog, "proj").errors


def test_image_without_image_yaml_is_valid(tmp_path: Path) -> None:
    base = tmp_path / "catalog"
    comp_dir = base / "components" / "image_llvm"
    comp_dir.mkdir(parents=True)
    (comp_dir / "Containerfile").write_text("FROM ubuntu:22.04\n")
    catalog = Catalog.load(base / "components")
    image = catalog.get("image_llvm")
    assert image is not None
    assert image.dispatch is Dispatch.AIJ_CUSTOM
    assert image.dependencies == ()
    assert catalog.errors == ()


def test_missing_required_object_file_records_error(tmp_path: Path) -> None:
    base = tmp_path / "catalog"
    (base / "components" / "profile_broken").mkdir(parents=True)
    catalog = Catalog.load(base / "components")
    assert catalog.get("profile_broken") is not None
    assert len(catalog.errors) == 1
    assert catalog.errors[0].identity == "profile_broken"
    assert "missing" in catalog.errors[0].message


def test_unknown_kind_records_error(tmp_path: Path) -> None:
    base = tmp_path / "catalog"
    (base / "components" / "widget_foo").mkdir(parents=True)
    catalog = Catalog.load(base / "components")
    comp = catalog.get("widget_foo")
    assert comp is not None
    assert comp.dependencies == ()
    assert len(catalog.errors) == 1
    assert "unknown kind" in catalog.errors[0].message


def test_invalid_yaml_records_error(tmp_path: Path) -> None:
    base = tmp_path / "catalog"
    comp_dir = base / "components" / "profile_bad"
    comp_dir.mkdir(parents=True)
    (comp_dir / "profile.yaml").write_text("kind: Profile\n  bad: : : indent\n")
    catalog = Catalog.load(base / "components")
    assert catalog.get("profile_bad") is not None
    assert len(catalog.errors) == 1
    assert "parse error" in catalog.errors[0].message


def test_schema_mismatch_records_error(
    write_component: Callable[..., Path], tmp_path: Path
) -> None:
    base = tmp_path / "catalog"
    write_component(
        base,
        "profile_bad",
        "apiVersion: aij/v1\nkind: Widget\nmetadata:\n  name: bad\nspec: {}\n",
    )
    catalog = Catalog.load(base / "components")
    assert catalog.get("profile_bad") is not None
    assert len(catalog.errors) == 1


def test_pods_and_others_split(
    write_component: Callable[..., Path], tmp_path: Path
) -> None:
    base = tmp_path / "catalog"
    write_component(
        base,
        "pod_a",
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: a\nspec:\n  containers: []\n",
    )
    write_component(
        base,
        "pod_b",
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: b\nspec:\n  containers: []\n",
    )
    write_component(base, "agent_x", "")
    base.joinpath("components", "agent_x", "agent.md").write_text("# x\n")
    catalog = Catalog.load(base / "components")
    assert [p.identity for p in catalog.pods()] == ["pod_a", "pod_b"]
    assert [o.identity for o in catalog.others()] == ["agent_x"]


def test_non_directory_entries_are_ignored(tmp_path: Path) -> None:
    base = tmp_path / "components"
    base.mkdir(parents=True)
    (base / "README.md").write_text("not a component")
    (base / ".gitkeep").write_text("")
    catalog = Catalog.load(base)
    assert len(catalog) == 0


def test_missing_dir_returns_empty_catalog(tmp_path: Path) -> None:
    catalog = Catalog.load(tmp_path / "nonexistent")
    assert len(catalog) == 0
    assert catalog.errors == ()


def test_repo_dependencies_are_extracted(
    write_component: Callable[..., Path], tmp_path: Path
) -> None:
    base = tmp_path / "catalog"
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
    repo = catalog.get("repo_jcomp")
    assert repo is not None
    assert repo.dependencies == ("repo_llvm",)


def test_invalid_manifests_report_each_document(
    write_component: Callable[..., Path], tmp_path: Path
) -> None:
    write_component(
        tmp_path,
        "profile_old",
        "apiVersion: aij/v9\nkind: Profile\nmetadata: {name: old}",
    )
    write_component(
        tmp_path,
        "pod_bad",
        "---\n".join(
            [
                "kind: Pod\nspec: {hostNetwork: true}\n",
                "kind: Deployment\nspec: {template: {spec: {hostNetwork: true}}}\n",
                "kind: Service\n",
                "kind: NetworkPolicy\n",
            ]
        ),
    )
    issues = Catalog.load(tmp_path / "components").errors
    assert len(issues) == 5
    assert sum("hostNetwork" in e.message for e in issues) == 2
    assert any("apiVersion" in e.message for e in issues)


def test_profile_reports_missing_payload_invalid_fragment_and_missing_base(
    write_component: Callable[..., Path], tmp_path: Path
) -> None:
    write_component(
        tmp_path,
        "profile_demo",
        "apiVersion: aij/v1\nkind: Profile\nmetadata: {name: demo}\n"
        "spec: {dependencies: [pod_opencode, agent_missing, mcp_bad]}",
    )
    write_component(tmp_path, "pod_opencode", "kind: Pod\nmetadata: {name: opencode}")
    write_component(tmp_path, "agent_missing", "")
    (write_component(tmp_path, "mcp_bad", "") / "mcp.json").write_text("[]")
    errors = resolve_profile(Catalog.load(tmp_path / "components"), "demo").errors
    assert len(errors) == 3
    assert any("agent.md" in e for e in errors)
    assert any("mcp.json" in e for e in errors)
    assert any("needs one opencode-config" in e for e in errors)
