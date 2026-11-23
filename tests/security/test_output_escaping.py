"""Attacker-controlled text must never reach a terminal or log line unescaped."""

import io
import json
import logging
from collections.abc import Iterator
from pathlib import Path
from typing import Literal

import pytest

from honeypot.cli import main
from honeypot.config.models import LoggingConfig
from honeypot.core.logsetup import configure_logging
from honeypot.storage.sqlite import SqliteStore
from honeypot.telemetry.events import Event, EventType
from honeypot.telemetry.sinks.console import format_event
from honeypot.telemetry.sinks.jsonl import JsonlSink
from tests.helpers import make_event

HOSTILE = "/x\x1b[2J\x1b]0;owned\x07\r\nFAKE LOG LINE\u2028\u202eevil\x9b31m"
CONTROL = ["\x1b", "\x07", "\r", "\u2028", "\u202e", "\x9b"]


def hostile_event() -> Event:
    return make_event(
        EventType.REQUEST_RECEIVED, data={"method": "GET", "target": HOSTILE, "path": HOSTILE}
    )


def assert_clean(text: str) -> None:
    for character in CONTROL:
        assert character not in text


@pytest.fixture
def restore_logging() -> Iterator[None]:
    logger = logging.getLogger("honeypot")
    saved = (list(logger.handlers), logger.level, logger.propagate)
    yield
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
    handlers, level, propagate = saved
    for handler in handlers:
        logger.addHandler(handler)
    logger.setLevel(level)
    logger.propagate = propagate


def test_console_lines_are_escaped() -> None:
    line = format_event(hostile_event())
    assert "\n" not in line
    assert_clean(line)
    assert "\\x1b[2J" in line


@pytest.mark.usefixtures("restore_logging")
@pytest.mark.parametrize("log_format", ["text", "json"])
def test_log_records_are_escaped(log_format: Literal["text", "json"]) -> None:
    stream = io.StringIO()
    configure_logging(LoggingConfig(level="INFO", format=log_format), stream=stream)
    logging.getLogger("honeypot.test").warning("request for %s", HOSTILE)
    output = stream.getvalue()
    assert output.count("\n") == 1
    assert_clean(output)
    if log_format == "json":
        assert json.loads(output)["message"] == f"request for {HOSTILE}"


async def test_jsonl_records_are_ascii_and_one_per_line(tmp_path: Path) -> None:
    sink = JsonlSink(tmp_path / "events.jsonl")
    await sink.open()
    await sink.write([hostile_event()])
    await sink.close()
    raw = (tmp_path / "events.jsonl").read_bytes()
    assert raw.count(b"\n") == 1
    assert raw.isascii()
    assert json.loads(raw)["data"]["target"] == HOSTILE


def test_cli_output_is_escaped(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    database = tmp_path / "honeypot.db"
    store = SqliteStore(database)
    store.open_for_writing()
    store.write_events([hostile_event()])
    store.close()
    assert main(["events", "list", "--database", str(database)]) == 0
    output = capsys.readouterr().out
    assert output.count("\n") == 1
    assert_clean(output)
