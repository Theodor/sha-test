"""Config discovery, loading, caching, and path expansion.

All config is read from proj_env.yaml (at PROJ_HOME, discovered via
_find_config) — the single source of truth.
"""

import os
from pathlib import Path
from typing import Any, cast

import yaml

from projtools import worktrees

__all__ = ["cfg_repo"]

config_cache: dict[str, Any] | None = None


def _find_config() -> Path:
    """Discover proj_env.yaml via 4-tier lookup:
    0. $PROJ_ENV_FILE (set by aij: the team template merged with the user's
       proj_env.local.yaml)
    1. $PROJ_HOME/proj_env.yaml (env var override)
    2. $HOME/work/proj_env.yaml (default workspace)
    3. bundled template at .opencode/mcp/proj-tools/proj_env.yaml.template (fallback)
    """
    # 0. Explicit file (aij)
    explicit = os.environ.get("PROJ_ENV_FILE", "")
    if explicit:
        p = Path(explicit)
        if p.exists():
            return p
        raise FileNotFoundError(f"PROJ_ENV_FILE does not exist: {explicit}")

    # 1. PROJ_HOME env var
    proj_home = os.environ.get("PROJ_HOME", "")
    if proj_home:
        p = Path(proj_home) / "proj_env.yaml"
        if p.exists():
            return p

    # 2. Default workspace: $HOME/work
    home = os.environ.get("HOME", "")
    if home:
        p = Path(home) / "work" / "proj_env.yaml"
        if p.exists():
            return p

    # 3. Bundled template (backward compat, migration)
    bundled = Path(__file__).resolve().parent.parent / "proj_env.yaml.template"
    if bundled.exists():
        return bundled

    raise FileNotFoundError(
        "proj_env.yaml not found. Run setup.sh to create one at PROJ_HOME/proj_env.yaml, "
        "or set PROJ_HOME env var."
    )


def load_config() -> dict[str, Any]:
    global config_cache
    if config_cache is None:
        config_path = _find_config()
        with open(config_path) as f:
            config_cache = yaml.safe_load(f)
    assert config_cache is not None
    return config_cache


def expand_path(s: object) -> str:
    """Expand ``~``, ``${VAR}`` and ``{VAR}`` placeholders in a config value.

    Config values are read from the ``Any``-typed YAML load, so they may be
    non-strings (e.g. a YAML ``OFF`` that PyYAML parses to ``bool False``).
    Coerce to ``str`` first so callers can pass a bool/int without crashing;
    plain strings keep their existing expansion behavior unchanged.
    """
    s = str(s)
    s = s.replace("~", os.environ.get("HOME", ""), 1)
    # Resolve PROJ_HOME from env var, falling back to $HOME/work — the same
    # hardcoded default _find_config uses for tier-2 config discovery, so
    # config location and path expansion always agree.
    if "${PROJ_HOME}" in s:
        proj_home = os.environ.get("PROJ_HOME", "")
        if not proj_home:
            proj_home = os.path.join(os.environ.get("HOME", ""), "work")
        s = s.replace("${PROJ_HOME}", proj_home)
    # Resolve remaining env vars. Process the full ${VAR} form first so a
    # bare {VAR} placeholder does not partially consume it (e.g. ${USER}).
    for var_name, var_val in os.environ.items():
        dollar = "${" + var_name + "}"
        if dollar in s:
            s = s.replace(dollar, var_val)
        placeholder = "{" + var_name + "}"
        if placeholder in s:
            s = s.replace(placeholder, var_val)
    return s


def repo_home(repo: str, branch: str | None = None) -> str:
    cfg = load_config()
    repo_cfg = cfg["repos"].get(repo)
    if not repo_cfg:
        raise ValueError(f"Unknown repo {repo!r}")
    home = repo_cfg.get("home", "")
    if not home:
        env_name = f"PROJ_{repo.upper()}_HOME"
        val = os.environ.get(env_name)
        if not val:
            raise OSError(f"No home for {repo}, set {env_name}")
        main_home = val
    else:
        main_home = expand_path(home)
    if branch:
        wt = worktrees.resolve_worktree(main_home, branch)
        if wt is None:
            raise ValueError(
                f"No git worktree for {repo!r} on branch {branch!r} "
                f"(checked out in {main_home})"
            )
        main_home = wt
    return main_home


def flavor_cfg(repo: str, flavor: str) -> dict[str, Any]:
    cfg = load_config()
    repo_cfg = cfg["repos"][repo]
    flavors = repo_cfg.get("flavors", {})
    if flavor not in flavors:
        available = list(flavors.keys())
        raise ValueError(f"Unknown flavor {flavor!r} for {repo}. Available: {available}")
    return flavors[flavor]


def build_dir(repo: str, flavor: str, branch: str | None = None) -> str:
    home = repo_home(repo, branch)
    fc = flavor_cfg(repo, flavor)
    cfg = load_config()
    build_subdir = cfg["repos"].get(repo, {}).get("build_subdir")
    if build_subdir:
        # Some repos keep all configs under <home>/<build_subdir>/
        return os.path.join(home, build_subdir, fc["build_dir"])
    return os.path.join(home, fc["build_dir"])


def install_dir(repo: str, flavor: str, branch: str | None = None) -> str:
    home = repo_home(repo, branch)
    fc = flavor_cfg(repo, flavor)
    if "install_dir" in fc:
        return os.path.join(home, fc["install_dir"])
    # Fall back to the build directory (handles build_subdir too).
    return build_dir(repo, flavor, branch)


def build_concurrency() -> str:
    cfg = load_config()
    default = cfg.get("defaults", {}).get("build_concurrency", 8)
    return str(os.environ.get("BUILD_CONCURRENCY", default))


def _is_flat_value(val: object) -> bool:
    """True for a value a flat section may hold: a string or a list of strings."""
    if isinstance(val, str):
        return True
    if not isinstance(val, list):
        return False
    return all(isinstance(item, str) for item in cast(list[object], val))


def section(name: str) -> dict[str, Any] | None:
    """Return a named flat top-level config section, string values expanded.

    Only a flat section is served: a top-level mapping whose values are all
    strings or lists of strings (e.g. ``tools``). The string values follow the
    same ``~`` / ``${ENV_VAR}`` expansion rule as other config values (see
    ``expand_path``); list values are returned unchanged. Returns ``None`` for
    anything else, including a section with nested mappings (e.g. ``repos``),
    which is not flat and is not served by this route.
    """
    cfg = load_config()
    raw: dict[str, Any] | None = cfg.get(name)
    if not isinstance(raw, dict):
        return None
    if not all(_is_flat_value(val) for val in raw.values()):
        return None
    return {
        key: expand_path(val) if isinstance(val, str) else val
        for key, val in raw.items()
    }


def defaults_with_proj_home(cfg: dict[str, Any]) -> dict[str, Any]:
    """Return the config ``defaults`` dict with a resolved ``proj_home``.

    The config does not ship a ``proj_home`` key, but agents discover the
    work root via ``proj_env(kind="defaults")`` expecting a ``proj_home``
    field.  We synthesize it here from the env var (falling back to
    ``$HOME/work``, matching ``_find_config``'s tier-2 default) so the
    documented discovery path keeps working.  ``setdefault`` preserves any
    value a user may still have in their config (backward compat).
    """
    d = dict(cfg.get("defaults", {}))
    d.setdefault(
        "proj_home",
        os.environ.get("PROJ_HOME", "")
        or os.path.join(os.environ.get("HOME", ""), "work"),
    )
    return d


def cfg_repo(repo: str) -> dict[str, Any]:
    return load_config()["repos"][repo]
