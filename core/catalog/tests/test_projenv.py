from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
import yaml

from aij.catalog.catalog import Catalog
from aij.catalog.projenv import render_proj_env
from aij.catalog.selection import resolve_profile

if TYPE_CHECKING:
    from pathlib import Path

    from aij.catalog.selection import Selection

_TEMPLATE = """\
defaults:
  build_concurrency: 8
repos:
  llvm:
    home: ${PROJ_HOME}/llvm
    default_branch: main
"""


def _selection(base: Path, files: dict[str, str]) -> Selection:
    comp = base / "components" / "mcp_proj"
    comp.mkdir(parents=True)
    for name, content in {"mcp.json": "{}", **files}.items():
        (comp / name).write_text(content)
    prof = base / "components" / "profile_dev"
    prof.mkdir()
    (prof / "profile.yaml").write_text(
        "apiVersion: aij/v1\nkind: Profile\nmetadata:\n  name: dev\n"
        "spec:\n  dependencies: [mcp_proj]\n"
    )
    return resolve_profile(Catalog.load(base / "components"), "dev")


def test_template_merged_with_local(
    tmp_path: Path,
) -> None:
    selection = _selection(
        tmp_path / "catalog",
        {"proj_env.yaml.template": _TEMPLATE},
    )
    local = tmp_path / "proj_env.local.yaml"
    local.write_text(
        "defaults: {build_concurrency: 16}\nrepos: {llvm: {home: /data/llvm}}\n"
    )
    out = tmp_path / "rendered" / "proj_env.yaml"
    assert render_proj_env(selection, local, out) == out
    data = yaml.safe_load(out.read_text())
    assert data["defaults"] == {"build_concurrency": 16}
    assert data["repos"]["llvm"] == {"home": "/data/llvm", "default_branch": "main"}
    assert "proj_env.local.yaml" in out.read_text().splitlines()[1]


def test_without_local_file_the_template_is_used(
    tmp_path: Path,
) -> None:
    selection = _selection(
        tmp_path / "catalog",
        {"proj_env.yaml.template": _TEMPLATE},
    )
    out = tmp_path / "proj_env.yaml"
    render_proj_env(selection, tmp_path / "missing.yaml", out)
    assert yaml.safe_load(out.read_text()) == yaml.safe_load(_TEMPLATE)


def test_no_template_renders_nothing(
    tmp_path: Path,
) -> None:
    selection = _selection(tmp_path / "catalog", {})
    out = tmp_path / "proj_env.yaml"
    assert render_proj_env(selection, tmp_path / "x.yaml", out) is None
    assert not out.exists()


def test_invalid_local_yaml_is_reported(
    tmp_path: Path,
) -> None:
    selection = _selection(
        tmp_path / "catalog",
        {"proj_env.yaml.template": _TEMPLATE},
    )
    local = tmp_path / "proj_env.local.yaml"
    local.write_text("defaults: [unclosed\n")
    with pytest.raises(ValueError, match="invalid YAML"):
        render_proj_env(selection, local, tmp_path / "out.yaml")
