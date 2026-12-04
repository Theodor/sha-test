"""proj_env — environment navigation tool."""

import json
import os

from projtools import config, worktrees
from projtools.mcp_server import mcp

__all__ = ["proj_env"]


@mcp.tool()
def proj_env(
    repo: str | None = None,
    flavor: str | None = None,
    kind: str | None = None,
    branch: str | None = None,
) -> str:
    """Navigate the project environment configuration. Query repos, flavors,
    directories, dependencies, and named top-level config sections.

    Examples:
    - proj_env() — list all repos and their flavors
    - proj_env(repo="llvm") — all flavors for llvm
    - proj_env(repo="llvm", flavor="debug") — full config for llvm/debug
    - proj_env(repo="llvm", flavor="debug", kind="build_dir") — specific value
    - proj_env(repo="jcomp", kind="dependencies") — jcomp's dependencies
    - proj_env(kind="defaults") — global defaults
    - proj_env(kind="tools") - pre-built tool paths (e.g. jtreg)
    - proj_env(repo="llvm", kind="worktrees") — detected git worktrees
    - proj_env(repo="jcomp", flavor="fastdebug", kind="build_dir",
      branch="feature/x") — worktree build dir

    Any flat top-level section (kind=<section>, values are strings or lists of
    strings, e.g. tools) is returned as JSON with its string values
    path-expanded. Non-flat sections (nested mappings, e.g. repos) are not
    served by this route and return a guard message instead.

    Params:
    - branch: resolve the repo to the git worktree checked out on this
      branch instead of the repo maindir. The build dir / install dir /
      home lookups route into that worktree.
    """
    cfg = config.load_config()

    if repo is None and flavor is None and kind is None:
        lines = ["Repos:"]
        for name, rcfg in cfg.get("repos", {}).items():
            flavors = list(rcfg.get("flavors", {}).keys())
            deps = rcfg.get("dependencies", [])
            lines.append(f"  {name}: flavors={flavors}, dependencies={deps}")
        lines.append(f"\nDefaults: {config.defaults_with_proj_home(cfg)}")
        return "\n".join(lines)

    if kind == "defaults":
        return str(config.defaults_with_proj_home(cfg))

    if repo is None and flavor is None and kind is not None:
        section = config.section(kind)
        if section is not None:
            return json.dumps(section, indent=2)
        if isinstance(cfg.get(kind), dict):
            return (
                f"Section {kind!r} is not a flat string section; "
                "query it per repo or use a flat section kind."
            )

    if repo is None:
        return "Specify repo when providing flavor or kind."

    repo_cfg = cfg["repos"].get(repo)
    if not repo_cfg:
        return f"Unknown repo {repo!r}. Available: {list(cfg['repos'].keys())}"

    if kind == "worktrees":
        detected = worktrees.list_worktrees(config.repo_home(repo))
        return json.dumps(
            [
                {"path": w.path, "head": w.head, "branch": w.branch}
                for w in detected
            ]
        )

    if kind == "dependencies":
        return str(repo_cfg.get("dependencies", []))

    if flavor is None:
        result = {
            "home": repo_cfg.get("home", ""),
            "source_dir": repo_cfg.get("source_dir", ""),
            "dependencies": repo_cfg.get("dependencies", []),
        }
        result["flavors"] = {}
        for fname, fcfg in repo_cfg.get("flavors", {}).items():
            result["flavors"][fname] = {
                "build_dir": fcfg.get("build_dir", ""),
                "install_dir": fcfg.get("install_dir", ""),
                "build_type": fcfg.get("build_type", ""),
            }
        return json.dumps(result, indent=2)

    fc = config.flavor_cfg(repo, flavor)

    if kind is None:
        expanded = {
            "repo": repo,
            "flavor": flavor,
            "home": config.repo_home(repo, branch),
            "build_dir_abs": config.build_dir(repo, flavor, branch=branch),
            "install_dir_abs": config.install_dir(repo, flavor, branch=branch),
            "build_type": fc.get("build_type", ""),
            "dependencies": repo_cfg.get("dependencies", []),
        }
        return json.dumps(expanded, indent=2)

    mapping = {
        "build_dir": config.build_dir(repo, flavor, branch=branch),
        "install_dir": config.install_dir(repo, flavor, branch=branch),
        "home": config.repo_home(repo, branch),
        "build_type": fc.get("build_type", ""),
        "source_dir": os.path.join(config.repo_home(repo, branch), repo_cfg.get("source_dir", ".")),
    }
    if kind in mapping:
        return mapping[kind]
    if kind in fc:
        return str(fc[kind])
    return f"Unknown kind {kind!r} for {repo}/{flavor}"
