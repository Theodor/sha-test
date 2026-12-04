from __future__ import annotations

import logging

import pytest

from aij.core.logging import (
    LOGGER_NAME,
    SUCCESS_LEVEL,
    TRACE_LEVEL,
    ColorFormatter,
    StdoutHandler,
    configure_logging,
    get_logger,
)


def _record(level: int, msg: str) -> logging.LogRecord:
    return logging.LogRecord(
        name=LOGGER_NAME,
        level=level,
        pathname=__file__,
        lineno=1,
        msg=msg,
        args=(),
        exc_info=None,
    )


def test_get_logger_returns_child() -> None:
    assert get_logger("aij.core") is logging.getLogger("aij.core")
    assert get_logger() is logging.getLogger(LOGGER_NAME)


def test_configure_logging_installs_single_stdout_handler() -> None:
    logger = configure_logging(logging.INFO)
    handlers = [h for h in logger.handlers if isinstance(h, StdoutHandler)]
    assert len(handlers) == 1
    assert logger.propagate is False
    assert logger.level == logging.INFO
    assert handlers[0].level == logging.INFO


def test_configure_logging_is_idempotent() -> None:
    configure_logging(logging.INFO)
    configure_logging(logging.DEBUG)
    logger = logging.getLogger(LOGGER_NAME)
    handlers = [h for h in logger.handlers if isinstance(h, StdoutHandler)]
    assert len(handlers) == 1
    assert logger.level == logging.DEBUG


def test_accepts_level_name() -> None:
    logger = configure_logging("WARNING")
    assert logger.level == logging.WARNING


def test_trace_level_name_resolves() -> None:
    logger = configure_logging("TRACE")
    assert logger.level == TRACE_LEVEL


def test_unknown_level_raises() -> None:
    with pytest.raises(ValueError, match="Unknown log level"):
        configure_logging("NOPE")


def test_color_formatter_error() -> None:
    out = ColorFormatter(use_color=True).format(_record(logging.ERROR, "boom"))
    assert out == "\033[31m\u274c boom\033[0m"


def test_color_formatter_warning() -> None:
    out = ColorFormatter(use_color=True).format(_record(logging.WARNING, "careful"))
    assert out == "\033[33m\u26a0\ufe0f careful\033[0m"


def test_color_formatter_info_is_plain() -> None:
    out = ColorFormatter(use_color=True).format(_record(logging.INFO, "hello"))
    assert out == "hello"


def test_color_formatter_debug_is_gray() -> None:
    out = ColorFormatter(use_color=True).format(_record(logging.DEBUG, "dbg"))
    assert out == "\033[90mdbg\033[0m"


def test_color_formatter_trace_is_gray() -> None:
    out = ColorFormatter(use_color=True).format(_record(TRACE_LEVEL, "tr"))
    assert out == "\033[90mtr\033[0m"


def test_color_formatter_success() -> None:
    out = ColorFormatter(use_color=True).format(_record(SUCCESS_LEVEL, "ok"))
    assert out == "\033[32m\u2705 ok\033[0m"


def test_color_formatter_success_no_color() -> None:
    out = ColorFormatter(use_color=False).format(_record(SUCCESS_LEVEL, "ok"))
    assert out == "\u2705 ok"


def test_color_disabled_strips_ansi() -> None:
    fmt = ColorFormatter(use_color=False)
    assert fmt.format(_record(logging.ERROR, "boom")) == "\u274c boom"
    assert fmt.format(_record(logging.WARNING, "w")) == "\u26a0\ufe0f w"
    assert fmt.format(_record(logging.INFO, "i")) == "i"
    assert fmt.format(_record(logging.DEBUG, "d")) == "d"


def test_info_writes_plain_message_to_stdout(
    capsys: pytest.CaptureFixture[str],
) -> None:
    logger = configure_logging(logging.INFO)
    logger.info("hello world")
    out, err = capsys.readouterr()
    assert out == "hello world\n"
    assert err == ""


def test_error_and_warning_go_to_stdout_not_stderr(
    capsys: pytest.CaptureFixture[str],
) -> None:
    logger = configure_logging(logging.INFO)
    logger.error("boom")
    logger.warning("careful")
    out, err = capsys.readouterr()
    assert "\u274c boom" in out
    assert "\u26a0\ufe0f careful" in out
    assert err == ""


def test_trace_level_emitted_when_enabled(
    capsys: pytest.CaptureFixture[str],
) -> None:
    logger = configure_logging(TRACE_LEVEL)
    logger.log(TRACE_LEVEL, "deep trace")
    out, _ = capsys.readouterr()
    assert "deep trace" in out


def test_debug_filtered_at_info_level(
    capsys: pytest.CaptureFixture[str],
) -> None:
    logger = configure_logging(logging.INFO)
    logger.debug("hidden")
    out, _ = capsys.readouterr()
    assert out == ""


def test_success_emitted_at_info_level(
    capsys: pytest.CaptureFixture[str],
) -> None:
    logger = configure_logging(logging.INFO)
    logger.log(SUCCESS_LEVEL, "all good")
    out, _ = capsys.readouterr()
    assert "\u2705 all good" in out


def test_success_filtered_at_warning_level(
    capsys: pytest.CaptureFixture[str],
) -> None:
    logger = configure_logging(logging.WARNING)
    logger.log(SUCCESS_LEVEL, "hidden")
    out, _ = capsys.readouterr()
    assert out == ""
