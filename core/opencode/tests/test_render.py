from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest

from aij.catalog.catalog import Catalog
from aij.catalog.selection import Selection, resolve_profile
from aij.opencode.render import render_opencode

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path


def _select(
    write_component: Callable[..., Path],
    profile_yaml: Callable[[str, list[str]], str],
    base: Path,
    deps: list[str],
) -> tuple[Catalog, Selection]:
    write_component(base, "profile_dev", {"profile.yaml": profile_yaml("dev", deps)})
    catalog = Catalog.load(base / "components")
    return catalog, resolve_profile(catalog, "dev")


def test_base_config_copied_when_no_mcp(
    write_component: Callable[..., Path],
    profile_yaml: Callable[[str, list[str]], str],
    tmp_path: Path,
) -> None:
    base = tmp_path / "catalog"
    write_component(
        base,
        "opencode-config_base",
        {"opencode.json": json.dumps({"model": "x", "autoupdate": False})},
    )
    _, selection = _select(
        write_component, profile_yaml, base, ["opencode-config_base"]
    )

    out = tmp_path / "rendered"
    result = render_opencode(selection, out)

    assert result.opencode_json == out / "opencode.json"
    data = json.loads((out / "opencode.json").read_text())
    assert data == {"model": "x", "autoupdate": False}
    assert "mcp" not in data


def test_mcp_fragment_merged_under_name(
    write_component: Callable[..., Path],
    profile_yaml: Callable[[str, list[str]], str],
    tmp_path: Path,
) -> None:
    base = tmp_path / "catalog"
    write_component(
        base,
        "opencode-config_base",
        {
            "opencode.json": json.dumps(
                {"model": "x", "mcp": {"existing": {"type": "remote"}}}
            )
        },
    )
    write_component(
        base,
        "mcp_build",
        {"mcp.json": json.dumps({"type": "stdio", "command": "aij-mcp-build"})},
    )
    _, selection = _select(
        write_component, profile_yaml, base, ["opencode-config_base", "mcp_build"]
    )

    out = tmp_path / "rendered"
    render_opencode(selection, out)

    data = json.loads((out / "opencode.json").read_text())
    assert data["mcp"]["existing"] == {"type": "remote"}
    assert data["mcp"]["build"] == {"type": "stdio", "command": "aij-mcp-build"}


def test_mcp_fragment_merged_into_v2_servers(
    write_component: Callable[..., Path],
    profile_yaml: Callable[[str, list[str]], str],
    tmp_path: Path,
) -> None:
    base = tmp_path / "catalog"
    timeout = {"catalog": 600000, "execution": 600000}
    write_component(
        base,
        "opencode-config_base",
        {
            "opencode.json": json.dumps(
                {
                    "mcp": {
                        "timeout": timeout,
                        "servers": {"existing": {"type": "remote"}},
                    }
                }
            )
        },
    )
    write_component(
        base,
        "mcp_build",
        {"mcp.json": json.dumps({"type": "local", "command": ["aij-mcp-build"]})},
    )
    _, selection = _select(
        write_component, profile_yaml, base, ["opencode-config_base", "mcp_build"]
    )

    out = tmp_path / "rendered"
    render_opencode(selection, out)

    data = json.loads((out / "opencode.json").read_text())
    assert data["mcp"] == {
        "timeout": timeout,
        "servers": {
            "existing": {"type": "remote"},
            "build": {"type": "local", "command": ["aij-mcp-build"]},
        },
    }


def test_mcp_without_base_writes_minimal_config(
    write_component: Callable[..., Path],
    profile_yaml: Callable[[str, list[str]], str],
    tmp_path: Path,
) -> None:
    base = tmp_path / "catalog"
    write_component(
        base,
        "mcp_ctx",
        {"mcp.json": json.dumps({"type": "remote", "url": "https://x"})},
    )
    _, selection = _select(write_component, profile_yaml, base, ["mcp_ctx"])

    out = tmp_path / "rendered"
    render_opencode(selection, out)

    data = json.loads((out / "opencode.json").read_text())
    assert data == {"mcp": {"ctx": {"type": "remote", "url": "https://x"}}}


def test_no_base_and_no_mcp_skips_config(
    write_component: Callable[..., Path],
    profile_yaml: Callable[[str, list[str]], str],
    tmp_path: Path,
) -> None:
    base = tmp_path / "catalog"
    write_component(base, "agent_cod", {"agent.md": "# Cod\n"})
    _, selection = _select(write_component, profile_yaml, base, ["agent_cod"])

    out = tmp_path / "rendered"
    result = render_opencode(selection, out)

    assert result.opencode_json is None
    assert not (out / "opencode.json").exists()


def test_agent_symlink_is_relative_and_resolves(
    write_component: Callable[..., Path],
    profile_yaml: Callable[[str, list[str]], str],
    tmp_path: Path,
) -> None:
    base = tmp_path / "catalog"
    write_component(base, "agent_cod", {"agent.md": "# Cod\n"})
    _, selection = _select(write_component, profile_yaml, base, ["agent_cod"])

    out = tmp_path / "rendered"
    render_opencode(selection, out)

    link = out / ".opencode" / "agents" / "cod.md"
    assert link.is_symlink()
    assert not link.readlink().is_absolute()
    assert link.resolve().read_text() == "# Cod\n"


def test_skill_symlinks_directory(
    write_component: Callable[..., Path],
    profile_yaml: Callable[[str, list[str]], str],
    tmp_path: Path,
) -> None:
    base = tmp_path / "catalog"
    write_component(base, "skill_lint", {"SKILL.md": "# Lint\n"})
    _, selection = _select(write_component, profile_yaml, base, ["skill_lint"])

    out = tmp_path / "rendered"
    render_opencode(selection, out)

    link = out / ".opencode" / "skills" / "lint"
    assert link.is_symlink()
    assert link.is_dir()
    assert (link / "SKILL.md").read_text() == "# Lint\n"


def test_command_and_tool_extensions_follow_source(
    write_component: Callable[..., Path],
    profile_yaml: Callable[[str, list[str]], str],
    tmp_path: Path,
) -> None:
    base = tmp_path / "catalog"
    write_component(base, "command_review", {"command.md": "# Review\n"})
    write_component(base, "tool_phil", {"tool.ts": "export const x = 1;\n"})
    _, selection = _select(
        write_component, profile_yaml, base, ["command_review", "tool_phil"]
    )

    out = tmp_path / "rendered"
    render_opencode(selection, out)

    assert (out / ".opencode" / "commands" / "review.md").is_symlink()
    assert (out / ".opencode" / "tools" / "phil.ts").is_symlink()


def test_plugin_symlinks_directory(
    write_component: Callable[..., Path],
    profile_yaml: Callable[[str, list[str]], str],
    tmp_path: Path,
) -> None:
    base = tmp_path / "catalog"
    write_component(
        base,
        "opencode-plugin_ws",
        {"package.json": "{}", "server.ts": "// ws"},
    )
    _, selection = _select(write_component, profile_yaml, base, ["opencode-plugin_ws"])

    out = tmp_path / "rendered"
    render_opencode(selection, out)

    link = out / ".opencode" / "plugins" / "ws"
    assert link.is_symlink()
    assert (link / "package.json").read_text() == "{}"


def test_re_render_is_idempotent_and_links_still_valid(
    write_component: Callable[..., Path],
    profile_yaml: Callable[[str, list[str]], str],
    tmp_path: Path,
) -> None:
    base = tmp_path / "catalog"
    write_component(
        base, "opencode-config_base", {"opencode.json": json.dumps({"model": "x"})}
    )
    write_component(base, "agent_cod", {"agent.md": "# Cod\n"})
    write_component(base, "skill_lint", {"SKILL.md": "# Lint\n"})
    _, selection = _select(
        write_component,
        profile_yaml,
        base,
        ["opencode-config_base", "agent_cod", "skill_lint"],
    )

    out = tmp_path / "rendered"
    render_opencode(selection, out)
    render_opencode(selection, out)

    assert (out / "opencode.json").is_file()
    link = out / ".opencode" / "agents" / "cod.md"
    assert link.is_symlink()
    assert link.resolve().read_text() == "# Cod\n"
    assert (out / ".opencode" / "skills" / "lint").is_dir()


def test_re_render_removes_stale_symlinks(
    write_component: Callable[..., Path],
    profile_yaml: Callable[[str, list[str]], str],
    tmp_path: Path,
) -> None:
    base = tmp_path / "catalog"
    write_component(
        base, "opencode-config_base", {"opencode.json": json.dumps({"model": "x"})}
    )
    write_component(base, "agent_old", {"agent.md": "# Old\n"})
    write_component(base, "agent_new", {"agent.md": "# New\n"})
    out = tmp_path / "rendered"

    write_component(
        base,
        "profile_dev",
        {"profile.yaml": profile_yaml("dev", ["opencode-config_base", "agent_old"])},
    )
    catalog = Catalog.load(base / "components")
    render_opencode(resolve_profile(catalog, "dev"), out)
    assert (out / ".opencode" / "agents" / "old.md").is_symlink()

    (base / "components" / "profile_dev" / "profile.yaml").write_text(
        profile_yaml("dev", ["opencode-config_base", "agent_new"])
    )
    catalog = Catalog.load(base / "components")
    render_opencode(resolve_profile(catalog, "dev"), out)

    assert not (out / ".opencode" / "agents" / "old.md").exists()
    assert (out / ".opencode" / "agents" / "new.md").is_symlink()


def test_malformed_base_json_raises(
    write_component: Callable[..., Path],
    profile_yaml: Callable[[str, list[str]], str],
    tmp_path: Path,
) -> None:
    base = tmp_path / "catalog"
    write_component(base, "opencode-config_base", {"opencode.json": "{not json"})
    _, selection = _select(
        write_component, profile_yaml, base, ["opencode-config_base"]
    )

    with pytest.raises(ValueError, match="invalid JSON"):
        render_opencode(selection, tmp_path / "rendered")
