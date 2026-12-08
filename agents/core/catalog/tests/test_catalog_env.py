from __future__ import annotations

from typing import TYPE_CHECKING

from aij.catalog.env import resolve_env, store_value
from aij.catalog.models import EnvVarSpec

if TYPE_CHECKING:
    from pathlib import Path


def test_environment_wins_over_stored_value(tmp_path: Path) -> None:
    store_value(tmp_path, "KEY", "stored")
    values, missing = resolve_env({"KEY": EnvVarSpec()}, {"KEY": "env"}, tmp_path)
    assert values == {"KEY": "env"}
    assert missing == []


def test_stored_value_used_when_unset(tmp_path: Path) -> None:
    store_value(tmp_path, "KEY", "stored")
    values, missing = resolve_env({"KEY": EnvVarSpec()}, {}, tmp_path)
    assert values == {"KEY": "stored"}
    assert missing == []
    path = tmp_path / "secrets" / "KEY"
    assert path.stat().st_mode & 0o777 == 0o600


def test_missing_reported_with_hint(tmp_path: Path) -> None:
    spec = EnvVarSpec(obtain="ask the admin")
    values, missing = resolve_env({"KEY": spec}, {}, tmp_path)
    assert values == {}
    assert [(m.name, m.obtain) for m in missing] == [("KEY", "ask the admin")]


def test_generated_value_is_stable(tmp_path: Path) -> None:
    spec = EnvVarSpec(generate=True)
    first, _ = resolve_env({"PW": spec}, {}, tmp_path)
    second, _ = resolve_env({"PW": spec}, {}, tmp_path)
    assert first["PW"]
    assert first == second


def test_store_value_overwrites(tmp_path: Path) -> None:
    store_value(tmp_path, "KEY", "a")
    store_value(tmp_path, "KEY", "b")
    assert (tmp_path / "secrets" / "KEY").read_text() == "b\n"
