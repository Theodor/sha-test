"""Checks of a configured workspace, for ``aij check`` after the installation.

Each check returns :class:`~aij.podman.env.CheckResult` items: what was found,
and for a failure the fix in words (``fix``). Nothing here changes a file or
a pod. Network checks (the model gateway, remote MCP servers such as Jira)
send one small request each and can be skipped.
"""

from __future__ import annotations

import contextlib
import json
import re
import subprocess
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import cast

from aij.podman.env import CheckResult

_ENV_REF = re.compile(r"\{env:([A-Za-z_][A-Za-z0-9_]*)\}")

_OK = 200
_REFUSED = (401, 403)

Http = Callable[[str, str, Mapping[str, str], bytes | None], tuple[int | None, str]]
"""(method, url, headers, body) -> (HTTP status or None when unreachable, text)."""


def http(
    method: str, url: str, headers: Mapping[str, str], body: bytes | None
) -> tuple[int | None, str]:
    """Send one request; the status (any, errors included) and the body's start."""
    if not url.startswith(("http://", "https://")):
        return None, f"not an http(s) URL: {url}"
    request = urllib.request.Request(  # noqa: S310 (scheme checked above)
        url, data=body, method=method, headers=dict(headers)
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:  # noqa: S310
            return response.status, response.read(200_000).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, ""
    except (OSError, ValueError) as exc:
        return None, str(getattr(exc, "reason", exc))


def ok(label: str, detail: str) -> CheckResult:
    """Return a passed check."""
    return CheckResult(label=label, ok=True, detail=detail)


def bad(label: str, detail: str, fix: str) -> CheckResult:
    """Return a failed check with its fix."""
    return CheckResult(label=label, ok=False, detail=f"{detail}\n    fix: {fix}")


def warn(label: str, detail: str, fix: str = "") -> CheckResult:
    """Return a warning, with a fix when one is known."""
    text = f"{detail}\n    fix: {fix}" if fix else detail
    return CheckResult(label=label, ok=False, detail=text, severity="warning")


def _expand(value: str, env: Mapping[str, str]) -> str:
    return _ENV_REF.sub(lambda m: env.get(m.group(1), ""), value)


def _dict(value: object) -> dict[str, object]:
    return cast("dict[str, object]", value) if isinstance(value, dict) else {}


# --- agents and models -------------------------------------------------------


def agents(
    config: Mapping[str, object], opencode_dir: Path | None
) -> list[CheckResult]:
    """Check that the agent cards resolve and the default agent has one."""
    found: set[str] = set()
    broken: list[str] = []
    agents_dir = opencode_dir / "agents" if opencode_dir else None
    if agents_dir and agents_dir.is_dir():
        for card in sorted(agents_dir.iterdir()):
            if card.exists():
                found.add(card.stem)
            else:
                broken.append(card.name)
    if broken:
        return [
            bad(
                "agents",
                "cards point to missing files: " + ", ".join(broken),
                "update the aij clone (git status in $AIJ_HOME), then aij up",
            )
        ]
    default = config.get("default_agent")
    if isinstance(default, str) and default not in found:
        return [
            bad(
                "agents",
                f"default agent {default} has no card ({len(found)} cards)",
                "check the profile's agent_* components; aij config opencode",
            )
        ]
    names = ", ".join(sorted(found)) or "none"
    return [ok("agents", f"{len(found)}: {names}")]


def _model_refs(config: Mapping[str, object]) -> dict[str, str]:
    """Who uses which model reference (``provider/model#variant``)."""
    refs: dict[str, str] = {}
    if isinstance(config.get("model"), str):
        refs["model"] = cast("str", config["model"])
    for name, agent in _dict(config.get("agents")).items():
        model = _dict(agent).get("model")
        if isinstance(model, str):
            refs[f"agent {name}"] = model
    return refs


def models(config: Mapping[str, object]) -> list[CheckResult]:
    """Check that each model reference names a defined provider, model, variant."""
    providers = _dict(config.get("providers"))
    problems: list[str] = []
    for who, ref in _model_refs(config).items():
        base, _, variant = ref.partition("#")
        provider, _, model = base.partition("/")
        p = _dict(providers.get(provider))
        known = _dict(p.get("models"))
        m = _dict(known.get(model))
        if provider not in providers:
            problems.append(f"{who}: provider {provider} is not defined")
        elif model not in known:
            problems.append(f"{who}: model {model} is not defined under {provider}")
        elif variant:
            ids = {
                _dict(v).get("id")
                for v in cast("list[object]", m.get("variants") or [])
            }
            if variant not in ids:
                problems.append(f"{who}: variant {variant} of {base} is not defined")
    if problems:
        return [
            bad(
                "models",
                "; ".join(problems),
                "define them under providers in opencode.local.json "
                "(docs/guide/customize.md)",
            )
        ]
    used = sorted({r.partition("#")[0] for r in _model_refs(config).values()})
    return [ok("models", "defined: " + ", ".join(used))]


def gateways(
    config: Mapping[str, object], env: Mapping[str, str], send: Http
) -> list[CheckResult]:
    """Ask each provider with a base URL for ``GET <url>/models``, with its key."""
    results: list[CheckResult] = []
    used = {r.partition("#")[0] for r in _model_refs(config).values()}
    for name, provider in _dict(config.get("providers")).items():
        settings = _dict(_dict(provider).get("settings"))
        raw_url = settings.get("baseURL")
        if not isinstance(raw_url, str):
            continue
        label = f"model gateway {name}"
        missing = [
            v
            for v in _ENV_REF.findall(raw_url + str(settings.get("apiKey", "")))
            if not env.get(v)
        ]
        if missing:
            results.append(
                bad(
                    label,
                    "not set: " + ", ".join(missing),
                    "aij up asks for them, or export them",
                )
            )
            continue
        url = _expand(raw_url, env).rstrip("/") + "/models"
        headers = {"Accept": "application/json"}
        key = settings.get("apiKey")
        if isinstance(key, str) and _expand(key, env):
            headers["Authorization"] = f"Bearer {_expand(key, env)}"
        status, text = send("GET", url, headers, None)
        if status is None:
            results.append(
                bad(
                    label,
                    f"{url} unreachable: {text}",
                    "check LLM_BASE_URL and the network or proxy",
                )
            )
            continue
        if status in _REFUSED:
            results.append(
                bad(
                    label,
                    f"key rejected (HTTP {status})",
                    "delete $PROJ_HOME/.aij/secrets/LLM_API_KEY, then aij up "
                    "asks for it again",
                )
            )
            continue
        if status != _OK:
            results.append(
                warn(
                    label, f"{url} answered HTTP {status}; the models were not checked"
                )
            )
            continue
        listed: set[str] = set()
        with contextlib.suppress(ValueError):
            data = cast("list[object]", _dict(json.loads(text)).get("data") or [])
            listed = {str(_dict(m).get("id")) for m in data}
        wanted = sorted(
            m for m in _dict(_dict(provider).get("models")) if f"{name}/{m}" in used
        )
        absent = [m for m in wanted if listed and m not in listed]
        if absent:
            results.append(
                warn(
                    label,
                    "answers, but does not list " + ", ".join(absent),
                    "use the gateway's model names in opencode.local.json "
                    "(docs/guide/customize.md)",
                )
            )
        else:
            shown = ", ".join(wanted) or "-"
            results.append(
                ok(label, f"answers; listed: {shown}" if listed else "answers")
            )
    return results


def remote_servers(
    config: Mapping[str, object],
    declared: Mapping[str, str],
    env: Mapping[str, str],
    send: Http,
) -> list[CheckResult]:
    """Send ``initialize`` to each remote MCP server of the effective config.

    ``declared`` maps a left-out server's name to the unset variable that left
    it out (the renderer drops a remote server whose URL needs one).
    """
    results = [
        ok(f"MCP {name}", f"not configured ({var} unset; optional)")
        for name, var in declared.items()
    ]
    servers = _dict(_dict(config.get("mcp")).get("servers")) or {
        k: v
        for k, v in _dict(config.get("mcp")).items()
        if _dict(v).get("type") == "remote"
    }
    body = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "aij-check", "version": "1"},
            },
        }
    ).encode()
    for name, server in servers.items():
        s = _dict(server)
        if s.get("type") != "remote" or not isinstance(s.get("url"), str):
            continue
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        for k, v in _dict(s.get("headers")).items():
            value = _expand(str(v), env)
            if value:
                headers[k] = value
        url = _expand(cast("str", s["url"]), env)
        status, text = send("POST", url, headers, body)
        label = f"MCP {name}"
        if status is None:
            results.append(
                bad(
                    label, f"{url} unreachable: {text}", "check its URL and the network"
                )
            )
        elif status in _REFUSED:
            results.append(
                bad(
                    label,
                    f"refused (HTTP {status})",
                    "check the token in its Authorization header",
                )
            )
        elif status == _OK:
            results.append(ok(label, f"{url} answers"))
        else:
            results.append(
                bad(
                    label,
                    f"{url} answered HTTP {status}",
                    "check its URL (streamable HTTP, usually /mcp)",
                )
            )
    return results


# --- workspace -----------------------------------------------------------------


def _git_has_branch(repo: Path, branch: str) -> bool:
    for ref in (f"refs/heads/{branch}", f"refs/remotes/origin/{branch}"):
        done = subprocess.run(  # noqa: S603
            ["git", "-C", str(repo), "rev-parse", "--verify", "--quiet", ref],  # noqa: S607
            capture_output=True,
            check=False,
        )
        if done.returncode == 0:
            return True
    return False


def repositories(proj_env: Mapping[str, object], proj_home: Path) -> list[CheckResult]:
    """Check that each repository of proj_env.yaml is a clone with its branch."""
    results: list[CheckResult] = []
    for name, repo in _dict(proj_env.get("repos")).items():
        r = _dict(repo)
        home = Path(str(r.get("home", "")).replace("${PROJ_HOME}", str(proj_home)))
        label = f"repository {name}"
        if not (home / ".git").exists():
            results.append(
                bad(
                    label,
                    f"no git clone at {home}",
                    f"git clone <{name} URL> {home}, or set repos.{name}.home "
                    "in proj_env.local.yaml",
                )
            )
            continue
        branch = str(r.get("default_branch", ""))
        if branch and not _git_has_branch(home, branch):
            results.append(
                warn(
                    label,
                    f"{home}: no branch {branch}",
                    f"set repos.{name}.default_branch in proj_env.local.yaml",
                )
            )
            continue
        results.append(ok(label, f"{home} ({branch or 'no default branch set'})"))
    return results


def tools(
    proj_env: Mapping[str, object], team_env: Mapping[str, object]
) -> list[CheckResult]:
    """Check that tools moved off the image's paths exist on this machine."""
    results: list[CheckResult] = []
    team = _dict(team_env.get("tools"))
    for name, value in _dict(proj_env.get("tools")).items():
        path = str(value)
        if team.get(name) == value:
            results.append(ok(f"tool {name}", f"{path} (in the image)"))
        elif Path(path).exists():
            results.append(ok(f"tool {name}", path))
        else:
            results.append(
                bad(
                    f"tool {name}",
                    f"{path} does not exist on this machine",
                    f"fix tools.{name} in proj_env.local.yaml, and let the agents "
                    f"see it: aij access {path} read",
                )
            )
    return results
