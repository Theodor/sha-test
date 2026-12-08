# pyright: basic, reportPrivateUsage=false
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from projtools import config


def test_proj_env_file_wins(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    explicit = tmp_path / "rendered.yaml"
    explicit.write_text("repos: {}\n")
    (tmp_path / "proj_env.yaml").write_text("repos: {}\n")
    monkeypatch.setenv("PROJ_ENV_FILE", str(explicit))
    monkeypatch.setenv("PROJ_HOME", str(tmp_path))
    assert config._find_config() == explicit


def test_missing_proj_env_file_is_an_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PROJ_ENV_FILE", str(tmp_path / "nope.yaml"))
    with pytest.raises(FileNotFoundError, match="PROJ_ENV_FILE"):
        config._find_config()
