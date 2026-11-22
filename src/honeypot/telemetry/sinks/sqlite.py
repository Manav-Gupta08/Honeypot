"""Persist events and session summaries to SQLite."""

import asyncio
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import TypeVar

from honeypot.storage.sqlite import SqliteStore
from honeypot.telemetry.events import Event
from honeypot.telemetry.sinks.base import EventSink

_R = TypeVar("_R")


class SqliteSink(EventSink):
    """Writes events through a single dedicated thread that owns the connection."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.name = f"sqlite:{path}"
        self._store = SqliteStore(path)
        self._executor: ThreadPoolExecutor | None = None

    async def open(self) -> None:
        self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="sqlite-sink")
        try:
            await self._run(self._store.open_for_writing)
        except BaseException:
            self._executor.shutdown(wait=False)
            self._executor = None
            raise

    async def write(self, events: Sequence[Event]) -> None:
        batch = list(events)
        await self._run(lambda: self._store.write_events(batch))

    async def close(self) -> None:
        if self._executor is None:
            return
        try:
            await self._run(self._store.close)
        finally:
            self._executor.shutdown(wait=True)
            self._executor = None

    async def _run(self, function: Callable[[], _R]) -> _R:
        if self._executor is None:
            raise RuntimeError("sink is not open")
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(self._executor, function)
