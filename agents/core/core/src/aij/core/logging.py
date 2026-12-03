r"""Human-readable logging to stdout, bridged to OpenTelemetry.

A single ``aij`` logger (with PEP 420 namespace children ``aij.core``,
``aij.cli``) emits plain messages to stdout with minimal coloring:

- success     green, prefixed with the ``\u2705`` emoji
- info        plain text
- error       red, prefixed with the ``\u274c`` emoji
- warning     yellow, prefixed with the ``\u26a0\ufe0f`` emoji
- debug/trace gray

Color is applied only when stdout is a tty, so captured or piped output stays
machine-readable. The handler re-resolves :data:`sys.stdout` at emit time so
records flow through whatever stdout a test runner (capsys, ``CliRunner``)
has installed. Logger propagation is disabled so records never reach the root
logger. The OpenTelemetry ``LoggingHandler`` (see :mod:`aij.core.telemetry`)
is the machine view; this stdout handler is the human view.
"""

from __future__ import annotations

import logging
import sys
from typing import IO, Final

LOGGER_NAME: Final = "aij"
TRACE_LEVEL: Final[int] = 5
TRACE_LEVEL_NAME: Final = "TRACE"
SUCCESS_LEVEL: Final[int] = 25
SUCCESS_LEVEL_NAME: Final = "SUCCESS"

_GRAY: Final = "\033[90m"
_GREEN: Final = "\033[32m"
_RED: Final = "\033[31m"
_YELLOW: Final = "\033[33m"
_RESET: Final = "\033[0m"

logging.addLevelName(TRACE_LEVEL, TRACE_LEVEL_NAME)
logging.addLevelName(SUCCESS_LEVEL, SUCCESS_LEVEL_NAME)


def _level_style(level: int) -> tuple[str, str | None]:
    """Return (emoji, ansi_color) for a logging level, or ("", None)."""
    if level >= logging.ERROR:
        return "\u274c", _RED
    if level >= logging.WARNING:
        return "\u26a0\ufe0f", _YELLOW
    if level == SUCCESS_LEVEL:
        return "\u2705", _GREEN
    if level <= TRACE_LEVEL:
        return "", _GRAY
    if level <= logging.DEBUG:
        return "", _GRAY
    return "", None


class ColorFormatter(logging.Formatter):
    """Formatter that prints just the message, colored by level.

    No timestamp, level prefix, or logger name is added: stdout is a human
    view, kept deliberately terse. The OpenTelemetry logging bridge is the
    machine view.
    """

    def __init__(self, *, use_color: bool) -> None:
        """Store whether ANSI color should be applied to output."""
        super().__init__()
        self._use_color = use_color

    def format(self, record: logging.LogRecord) -> str:
        """Return just the message, colored by level (no timestamp or prefix)."""
        emoji, color = _level_style(record.levelno)
        message = record.getMessage()
        text = f"{emoji} {message}" if emoji else message
        if self._use_color and color is not None:
            return f"{color}{text}{_RESET}"
        return text


class StdoutHandler(logging.StreamHandler[IO[str]]):
    """Stream handler that writes to the *current* :data:`sys.stdout`.

    The stream is re-pointed to :data:`sys.stdout` before every emit so output
    is captured by whatever stdout the active test runner has installed,
    rather than the stdout captured at construction time.
    """

    def __init__(self) -> None:
        """Initialize; the stream is re-resolved to stdout on each emit."""
        super().__init__(sys.stdout)

    def emit(self, record: logging.LogRecord) -> None:
        """Emit a record to the current :data:`sys.stdout`."""
        self.stream = sys.stdout
        super().emit(record)


def _stdout_is_tty() -> bool:
    try:
        return sys.stdout.isatty()
    except AttributeError, ValueError:
        return False


def _resolve_level(level: int | str) -> int:
    if isinstance(level, int):
        return level
    value = logging.getLevelNamesMapping().get(level.upper())
    if value is not None:
        return value
    msg = f"Unknown log level: {level!r}"
    raise ValueError(msg)


def configure_logging(level: int | str = logging.INFO) -> logging.Logger:
    """Configure the ``aij`` logger with a stdout color handler.

    Idempotent: replaces any existing stdout handler. Propagation is disabled
    so records never reach the root logger. Returns the configured logger.
    """
    resolved = _resolve_level(level)
    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(resolved)
    logger.propagate = False
    for handler in list(logger.handlers):
        if isinstance(handler, StdoutHandler):
            logger.removeHandler(handler)
    handler = StdoutHandler()
    handler.setLevel(resolved)
    handler.setFormatter(ColorFormatter(use_color=_stdout_is_tty()))
    logger.addHandler(handler)
    return logger


def get_logger(name: str | None = None) -> logging.Logger:
    """Return the ``aij`` logger or a child (e.g. ``aij.cli``)."""
    return logging.getLogger(name if name is not None else LOGGER_NAME)
