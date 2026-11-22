"""Logging configuration for the platform's own diagnostic output."""

import json
import logging
import sys
from typing import Any, TextIO

from honeypot.common.text import escape_control
from honeypot.config.models import LoggingConfig


class TextFormatter(logging.Formatter):
    """Plain text formatter that escapes control characters in every message."""

    def __init__(self) -> None:
        super().__init__("%(asctime)s %(levelname)-7s %(name)s: %(message)s")

    def formatMessage(self, record: logging.LogRecord) -> str:
        return escape_control(super().formatMessage(record))


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        entry: dict[str, Any] = {
            "time": self.formatTime(record, "%Y-%m-%dT%H:%M:%S%z"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        if record.exc_info:
            entry["exception"] = self.formatException(record.exc_info)
        return json.dumps(entry, ensure_ascii=True)


def configure_logging(config: LoggingConfig, stream: TextIO | None = None) -> None:
    """Route the ``honeypot`` logger hierarchy to a single stream handler."""
    handler = logging.StreamHandler(stream or sys.stderr)
    handler.setFormatter(JsonFormatter() if config.format == "json" else TextFormatter())
    root = logging.getLogger("honeypot")
    for existing in list(root.handlers):
        root.removeHandler(existing)
        existing.close()
    root.addHandler(handler)
    root.setLevel(config.level)
    root.propagate = False
    # asyncio reports unexpected loop errors through its own logger.
    logging.getLogger("asyncio").setLevel(logging.WARNING)
