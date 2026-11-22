"""Append events to a JSON Lines file, one event per line."""

import asyncio
import json
import os
from collections.abc import Sequence
from pathlib import Path

from honeypot.telemetry.events import Event
from honeypot.telemetry.sinks.base import EventSink


class JsonlSink(EventSink):
    """Writes events as ASCII-only JSON lines.

    The file is reopened for every batch so that external log rotation works
    without signalling the process.
    """

    def __init__(self, path: Path) -> None:
        self.path = path
        self.name = f"jsonl:{path}"

    async def open(self) -> None:
        await asyncio.to_thread(self._prepare)

    async def write(self, events: Sequence[Event]) -> None:
        lines = "".join(
            json.dumps(event.to_record(), ensure_ascii=True, separators=(",", ":")) + "\n"
            for event in events
        )
        await asyncio.to_thread(self._append, lines)

    def _prepare(self) -> None:
        self.path.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o640)
        os.close(fd)

    def _append(self, lines: str) -> None:
        with self.path.open("a", encoding="ascii") as handle:
            handle.write(lines)
            handle.flush()
