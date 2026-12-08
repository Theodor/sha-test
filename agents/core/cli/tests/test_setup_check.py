from __future__ import annotations

import json
import subprocess
from typing import TYPE_CHECKING

from aij.cli import setup_check as sc

if TYPE_CHECKING:
    from collections.abc import Mapping
    from pathlib import Path

CONFIG: dict[str, object] = {
    "model": "gw/coder",
    "default_agent": "lead",
    "providers": {
        "gw": {
            "settings": {
                "baseURL": "{env:LLM_BASE_URL}",
                "apiKey": "{env:LLM_API_KEY}",
            },
            "models": {"coder": {"variants": [{"id": "t01"}]}, "other": {}},
        }
    },
    "agents": {"lead": {"model": "gw/coder#t01"}},
    "mcp": {
        "servers": {
            "jira": {
                "type": "remote",
                "url": "{env:JIRA_URL}",
                "headers": {"Authorization": "{env:JIRA_AUTH}"},
            },
            "local": {"type": "local", "command": ["x"]},
        }
    },
}
ENV = {"LLM_BASE_URL": "https://gw/v1", "LLM_API_KEY": "k", "JIRA_URL": "https://j/mcp"}


class Fake:
    """Answers by URL; records each request."""

    def __init__(self, answers: Mapping[str, tuple[int | None, str]]) -> None:
        self.answers = answers
        self.sent: list[tuple[str, str, dict[str, str]]] = []

    def __call__(
        self, method: str, url: str, headers: Mapping[str, str], body: bytes | None
    ) -> tuple[int | None, str]:
        del body
        self.sent.append((method, url, dict(headers)))
        return self.answers.get(url, (None, "refused"))


def _models(*ids: str) -> str:
    return json.dumps({"data": [{"id": i} for i in ids]})


def test_models_defined() -> None:
    assert all(r.ok for r in sc.models(CONFIG))


def test_models_undefined_variant_and_model() -> None:
    config = {
        **CONFIG,
        "agents": {"a": {"model": "gw/coder#t09"}, "b": {"model": "gw/none"}},
    }
    (result,) = sc.models(config)
    assert not result.ok
    assert "variant t09" in result.detail
    assert "model none" in result.detail
    assert "opencode.local.json" in result.detail


def test_gateway_lists_the_models() -> None:
    send = Fake({"https://gw/v1/models": (200, _models("coder", "x"))})
    (result,) = sc.gateways(CONFIG, ENV, send)
    assert result.ok and "coder" in result.detail
    assert send.sent[0][2]["Authorization"] == "Bearer k"


def test_gateway_without_the_model_warns() -> None:
    send = Fake({"https://gw/v1/models": (200, _models("x"))})
    (result,) = sc.gateways(CONFIG, ENV, send)
    assert not result.ok and result.severity == "warning"
    assert "does not list coder" in result.detail


def test_gateway_rejects_the_key() -> None:
    send = Fake({"https://gw/v1/models": (401, "")})
    (result,) = sc.gateways(CONFIG, ENV, send)
    assert result.severity == "error" and "key rejected" in result.detail


def test_gateway_unset_variable_sends_nothing() -> None:
    send = Fake({})
    (result,) = sc.gateways(CONFIG, {"LLM_BASE_URL": "https://gw/v1"}, send)
    assert not result.ok and "LLM_API_KEY" in result.detail
    assert send.sent == []


def test_remote_server_answers_and_left_out_ones_are_listed() -> None:
    send = Fake({"https://j/mcp": (200, "{}")})
    results = sc.remote_servers(
        CONFIG, {"wiki": "WIKI_URL"}, {**ENV, "JIRA_AUTH": "Token t"}, send
    )
    assert [r.ok for r in results] == [True, True]
    assert "WIKI_URL unset" in results[0].detail
    method, url, headers = send.sent[0]
    assert (method, url, headers["Authorization"]) == (
        "POST",
        "https://j/mcp",
        "Token t",
    )


def test_remote_server_refuses_the_token() -> None:
    send = Fake({"https://j/mcp": (403, "")})
    (result,) = sc.remote_servers(CONFIG, {}, ENV, send)
    assert result.severity == "error" and "refused" in result.detail
    assert "Authorization" not in send.sent[0][2]


def test_agents(tmp_path: Path) -> None:
    agents = tmp_path / "agents"
    agents.mkdir()
    (tmp_path / "lead.md").write_text("x")
    (agents / "lead.md").symlink_to(tmp_path / "lead.md")
    assert sc.agents(CONFIG, tmp_path)[0].ok
    (agents / "gone.md").symlink_to(tmp_path / "gone-target.md")
    (result,) = sc.agents(CONFIG, tmp_path)
    assert not result.ok and "gone.md" in result.detail


def test_agents_default_without_card(tmp_path: Path) -> None:
    (tmp_path / "agents").mkdir()
    (result,) = sc.agents(CONFIG, tmp_path)
    assert not result.ok and "default agent lead" in result.detail


def _repo(path: Path, branch: str) -> None:
    git = ["git", "-c", "user.name=t", "-c", "user.email=t@t"]
    subprocess.run([*git, "init", "-q", "-b", branch, str(path)], check=True)  # noqa: S603
    subprocess.run(  # noqa: S603
        [*git, "-C", str(path), "commit", "-q", "--allow-empty", "-m", "x"], check=True
    )


def test_repositories(tmp_path: Path) -> None:
    _repo(tmp_path / "a", "main")
    _repo(tmp_path / "b", "dev")
    env = {
        "repos": {
            "a": {"home": "${PROJ_HOME}/a", "default_branch": "main"},
            "b": {"home": "${PROJ_HOME}/b", "default_branch": "main"},
            "c": {"home": "${PROJ_HOME}/c"},
        }
    }
    a, b, c = sc.repositories(env, tmp_path)
    assert a.ok
    assert b.severity == "warning" and "no branch main" in b.detail
    assert c.severity == "error" and "repos.c.home" in c.detail


def test_tools(tmp_path: Path) -> None:
    team = {"tools": {"jdk": "/opt/jdk", "jtreg": "/opt/jtreg"}}
    mine = {"tools": {"jdk": "/opt/jdk", "jtreg": str(tmp_path / "nope")}}
    jdk, jtreg = sc.tools(mine, team)
    assert jdk.ok and "in the image" in jdk.detail
    assert not jtreg.ok and "aij access" in jtreg.detail


def test_http_refuses_other_schemes() -> None:
    assert sc.http("GET", "file:///etc/passwd", {}, None)[0] is None
