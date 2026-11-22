"""Asynchronous event pipeline.

Honeypots hand events to :meth:`EventPipeline.emit`, which never blocks: events are
placed on a bounded queue and a single worker task deduplicates, enriches and
delivers them in batches to every configured sink. When the queue is full new events
are dropped and counted, so a flood of activity cannot exhaust memory or stall the
protocol handlers.
"""

import asyncio
import logging
import time
import uuid
from collections import OrderedDict
from collections.abc import Sequence
from contextlib import suppress
from dataclasses import dataclass, field
from typing import Final

from honeypot.telemetry.enrichment import DEFAULT_ENRICHERS, Enricher
from honeypot.telemetry.events import Event
from honeypot.telemetry.sinks.base import EventSink

logger = logging.getLogger(__name__)

_STOP: Final = object()
_DROP_WARNING_INTERVAL = 10.0


@dataclass
class PipelineStats:
    accepted: int = 0
    dropped: int = 0
    duplicates: int = 0
    failed: int = 0
    delivered: dict[str, int] = field(default_factory=dict)

    def as_dict(self) -> dict[str, object]:
        return {
            "accepted": self.accepted,
            "dropped": self.dropped,
            "duplicates": self.duplicates,
            "failed": self.failed,
            "delivered": dict(self.delivered),
        }


class EventPipeline:
    def __init__(
        self,
        sinks: Sequence[EventSink],
        *,
        queue_size: int = 10_000,
        batch_size: int = 200,
        retry_attempts: int = 3,
        retry_backoff_seconds: float = 0.5,
        dedup_cache_size: int = 10_000,
        shutdown_timeout_seconds: float = 10.0,
        enrichers: Sequence[Enricher] = DEFAULT_ENRICHERS,
    ) -> None:
        if not sinks:
            raise ValueError("at least one sink is required")
        names = [sink.name for sink in sinks]
        if len(names) != len(set(names)):
            raise ValueError("sink names must be unique")
        if retry_attempts < 1:
            raise ValueError("retry_attempts must be at least 1")
        self._sinks = tuple(sinks)
        self._queue: asyncio.Queue[object] = asyncio.Queue(maxsize=queue_size)
        self._batch_size = batch_size
        self._retry_attempts = retry_attempts
        self._retry_backoff = retry_backoff_seconds
        self._dedup_cache_size = dedup_cache_size
        self._seen: OrderedDict[uuid.UUID, None] = OrderedDict()
        self._shutdown_timeout = shutdown_timeout_seconds
        self._enrichers = tuple(enrichers)
        self._worker: asyncio.Task[None] | None = None
        self._accepting = False
        self._last_drop_warning = 0.0
        self._drops_since_warning = 0
        self.stats = PipelineStats(delivered={sink.name: 0 for sink in self._sinks})

    @property
    def running(self) -> bool:
        return self._accepting and self._worker is not None and not self._worker.done()

    @property
    def queue_depth(self) -> int:
        return self._queue.qsize()

    async def start(self) -> None:
        if self._worker is not None:
            raise RuntimeError("pipeline already started")
        opened: list[EventSink] = []
        try:
            for sink in self._sinks:
                await sink.open()
                opened.append(sink)
        except BaseException:
            for sink in reversed(opened):
                await self._close_sink(sink)
            raise
        self._accepting = True
        self._worker = asyncio.create_task(self._run(), name="event-pipeline")

    def emit(self, event: Event) -> bool:
        """Queue an event for delivery. Returns ``False`` if it was dropped."""
        if not self._accepting:
            self._record_drop("pipeline is not accepting events")
            return False
        try:
            self._queue.put_nowait(event)
        except asyncio.QueueFull:
            self._record_drop("event queue is full")
            return False
        self.stats.accepted += 1
        return True

    async def stop(self) -> None:
        """Stop accepting events, deliver everything queued, then close the sinks."""
        worker = self._worker
        if worker is None:
            return
        self._accepting = False
        try:
            async with asyncio.timeout(self._shutdown_timeout):
                await self._queue.put(_STOP)
                await worker
        except TimeoutError:
            remaining = self._queue.qsize()
            worker.cancel()
            with suppress(asyncio.CancelledError):
                await worker
            self.stats.dropped += remaining
            logger.error(
                "event pipeline did not drain within %.1fs; %d queued events were dropped",
                self._shutdown_timeout,
                remaining,
            )
        finally:
            for sink in self._sinks:
                await self._close_sink(sink)

    async def _run(self) -> None:
        while True:
            item = await self._queue.get()
            if item is _STOP:
                return
            batch = [item]
            stop_after_batch = False
            while len(batch) < self._batch_size:
                try:
                    item = self._queue.get_nowait()
                except asyncio.QueueEmpty:
                    break
                if item is _STOP:
                    stop_after_batch = True
                    break
                batch.append(item)
            await self._process([event for event in batch if isinstance(event, Event)])
            if stop_after_batch:
                return

    async def _process(self, batch: list[Event]) -> None:
        events: list[Event] = []
        for event in batch:
            if self._is_duplicate(event.event_id):
                self.stats.duplicates += 1
                continue
            events.append(self._enrich(event))
        if events:
            await asyncio.gather(*(self._deliver(sink, events) for sink in self._sinks))

    def _is_duplicate(self, event_id: uuid.UUID) -> bool:
        if self._dedup_cache_size == 0:
            return False
        if event_id in self._seen:
            self._seen.move_to_end(event_id)
            return True
        self._seen[event_id] = None
        if len(self._seen) > self._dedup_cache_size:
            self._seen.popitem(last=False)
        return False

    def _enrich(self, event: Event) -> Event:
        for enricher in self._enrichers:
            try:
                event = enricher(event)
            except Exception:
                logger.exception("enricher %r failed; event delivered without it", enricher)
        return event

    async def _deliver(self, sink: EventSink, events: list[Event]) -> None:
        for attempt in range(1, self._retry_attempts + 1):
            try:
                await sink.write(events)
            except Exception as exc:
                if attempt == self._retry_attempts:
                    self.stats.failed += len(events)
                    logger.error(
                        "sink %s failed after %d attempts; %d events were not delivered to it",
                        sink.name,
                        attempt,
                        len(events),
                        exc_info=exc,
                    )
                    return
                delay = self._retry_backoff * 2 ** (attempt - 1)
                logger.warning(
                    "sink %s write failed (attempt %d of %d): %s; retrying in %.1fs",
                    sink.name,
                    attempt,
                    self._retry_attempts,
                    exc,
                    delay,
                )
                await asyncio.sleep(delay)
            else:
                self.stats.delivered[sink.name] += len(events)
                return

    def _record_drop(self, reason: str) -> None:
        self.stats.dropped += 1
        self._drops_since_warning += 1
        now = time.monotonic()
        if now - self._last_drop_warning >= _DROP_WARNING_INTERVAL:
            logger.warning(
                "dropped %d event(s): %s (total dropped: %d)",
                self._drops_since_warning,
                reason,
                self.stats.dropped,
            )
            self._last_drop_warning = now
            self._drops_since_warning = 0

    @staticmethod
    async def _close_sink(sink: EventSink) -> None:
        try:
            await sink.close()
        except Exception:
            logger.exception("failed to close sink %s", sink.name)
