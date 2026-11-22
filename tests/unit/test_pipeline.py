import asyncio
import logging
from collections.abc import Sequence

import pytest

from honeypot.telemetry.events import Event
from honeypot.telemetry.pipeline import EventPipeline
from honeypot.telemetry.sinks.base import EventSink
from tests.helpers import RecordingSink, make_event, wait_for


class FlakySink(EventSink):
    def __init__(self, failures: int) -> None:
        self.name = "flaky"
        self.failures = failures
        self.attempts = 0
        self.events: list[Event] = []

    async def write(self, events: Sequence[Event]) -> None:
        self.attempts += 1
        if self.attempts <= self.failures:
            raise OSError("disk unavailable")
        self.events.extend(events)


class BlockingSink(EventSink):
    name = "blocking"

    def __init__(self) -> None:
        self.release = asyncio.Event()

    async def write(self, events: Sequence[Event]) -> None:
        await self.release.wait()


class FailingOpenSink(EventSink):
    name = "failing-open"

    async def open(self) -> None:
        raise OSError("cannot open")

    async def write(self, events: Sequence[Event]) -> None:
        raise AssertionError("never called")


async def test_events_are_delivered_to_every_sink() -> None:
    first, second = RecordingSink("a"), RecordingSink("b")
    pipeline = EventPipeline([first, second], enrichers=())
    await pipeline.start()
    events = [make_event() for _ in range(5)]
    for event in events:
        assert pipeline.emit(event)
    await pipeline.stop()
    assert first.events == events
    assert second.events == events
    assert first.opened
    assert first.closed
    assert pipeline.stats.delivered == {"a": 5, "b": 5}


async def test_duplicates_are_dropped() -> None:
    sink = RecordingSink()
    pipeline = EventPipeline([sink], enrichers=())
    await pipeline.start()
    event = make_event()
    pipeline.emit(event)
    pipeline.emit(event)
    await pipeline.stop()
    assert sink.events == [event]
    assert pipeline.stats.duplicates == 1


async def test_dedup_cache_is_bounded() -> None:
    sink = RecordingSink()
    pipeline = EventPipeline([sink], enrichers=(), dedup_cache_size=2)
    await pipeline.start()
    first = make_event()
    for event in (first, make_event(), make_event(), first):
        pipeline.emit(event)
    await pipeline.stop()
    assert len(sink.events) == 4


async def test_enrichers_are_applied_and_failures_isolated(
    caplog: pytest.LogCaptureFixture,
) -> None:
    def broken(event: Event) -> Event:
        raise RuntimeError("enricher bug")

    def tagger(event: Event) -> Event:
        return event.model_copy(update={"tags": ("enriched",)})

    sink = RecordingSink()
    pipeline = EventPipeline([sink], enrichers=(broken, tagger))
    await pipeline.start()
    pipeline.emit(make_event())
    await pipeline.stop()
    assert sink.events[0].tags == ("enriched",)
    assert "enricher" in caplog.text


async def test_sink_failures_are_retried() -> None:
    sink = FlakySink(failures=2)
    pipeline = EventPipeline([sink], enrichers=(), retry_attempts=3, retry_backoff_seconds=0.01)
    await pipeline.start()
    pipeline.emit(make_event())
    await pipeline.stop()
    assert sink.attempts == 3
    assert len(sink.events) == 1
    assert pipeline.stats.failed == 0


async def test_persistent_sink_failure_is_counted_and_logged(
    caplog: pytest.LogCaptureFixture,
) -> None:
    flaky = FlakySink(failures=100)
    healthy = RecordingSink()
    pipeline = EventPipeline(
        [flaky, healthy], enrichers=(), retry_attempts=2, retry_backoff_seconds=0.01
    )
    await pipeline.start()
    pipeline.emit(make_event())
    await pipeline.stop()
    assert pipeline.stats.failed == 1
    assert len(healthy.events) == 1
    assert "sink flaky failed after 2 attempts" in caplog.text


async def test_full_queue_drops_instead_of_blocking(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.WARNING)
    sink = BlockingSink()
    pipeline = EventPipeline([sink], enrichers=(), queue_size=2, batch_size=1)
    await pipeline.start()
    assert pipeline.emit(make_event())
    await wait_for(lambda: pipeline.queue_depth == 0)
    assert pipeline.emit(make_event())
    assert pipeline.emit(make_event())
    assert not pipeline.emit(make_event())
    assert pipeline.stats.dropped == 1
    assert "event queue is full" in caplog.text
    sink.release.set()
    await pipeline.stop()


async def test_emit_after_stop_is_dropped() -> None:
    pipeline = EventPipeline([RecordingSink()], enrichers=())
    await pipeline.start()
    await pipeline.stop()
    assert not pipeline.emit(make_event())
    assert pipeline.stats.dropped == 1


async def test_stop_gives_up_after_timeout(caplog: pytest.LogCaptureFixture) -> None:
    sink = BlockingSink()
    pipeline = EventPipeline([sink], enrichers=(), shutdown_timeout_seconds=0.2, batch_size=1)
    await pipeline.start()
    pipeline.emit(make_event())
    pipeline.emit(make_event())
    await pipeline.stop()
    assert "did not drain" in caplog.text
    assert pipeline.stats.dropped >= 1


async def test_open_failure_closes_already_opened_sinks() -> None:
    opened = RecordingSink()
    pipeline = EventPipeline([opened, FailingOpenSink()], enrichers=())
    with pytest.raises(OSError, match="cannot open"):
        await pipeline.start()
    assert opened.closed


def test_constructor_validation() -> None:
    with pytest.raises(ValueError, match="at least one sink"):
        EventPipeline([])
    with pytest.raises(ValueError, match="unique"):
        EventPipeline([RecordingSink("x"), RecordingSink("x")])


async def test_batches_respect_batch_size() -> None:
    batches: list[int] = []

    class CountingSink(EventSink):
        name = "counting"

        async def write(self, events: Sequence[Event]) -> None:
            batches.append(len(events))

    pipeline = EventPipeline([CountingSink()], enrichers=(), batch_size=3)
    await pipeline.start()
    for _ in range(7):
        pipeline.emit(make_event())
    await pipeline.stop()
    assert sum(batches) == 7
    assert max(batches) <= 3
