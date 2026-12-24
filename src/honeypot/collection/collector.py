"""Collects files while the honeypots run.

Honeypots hand over content through their session and never wait: a file is put on a
bounded queue, and one task takes it from there to the quarantine and through the analysis.
Files that find no room are counted and dropped, as are events when telemetry is
overloaded. Every collected file ends in one ``sample.collected`` event, including files
that are known already.
"""

import asyncio
import hashlib
import logging
import time
import uuid
from collections import Counter, deque
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any, TypeVar

from honeypot.collection.index import SampleIndex, SampleRecord
from honeypot.collection.quarantine import Quarantine
from honeypot.common.errors import StorageError
from honeypot.common.timeutil import utc_now
from honeypot.config.models import CollectionConfig
from honeypot.malware_analysis.report import AnalysisReport
from honeypot.malware_analysis.runner import AnalysisError, AnalysisLimits, SampleAnalyzer
from honeypot.malware_analysis.scanner import compile_rules
from honeypot.telemetry.events import Event, EventType, SampleCollectedData

logger = logging.getLogger(__name__)

MAX_QUEUED = 256
MAX_QUEUED_PER_SOURCE = 32
"""One busy attacker must not keep out the files of the others."""
MAX_QUEUED_BYTES = 64 * 1024 * 1024
CLEANUP_INTERVAL = 3600.0
STOP_GRACE_SECONDS = 3.0
"""How long a running analysis may take when the platform stops."""
STOP_TIMEOUT_SECONDS = 15.0
WARNING_INTERVAL = 60.0

T = TypeVar("T")


@dataclass
class CollectorStats:
    collected: int = 0
    new: int = 0
    stored: int = 0
    analyzed: int = 0
    failed: int = 0
    not_stored: int = 0
    dropped: int = 0
    expired: int = 0


@dataclass(frozen=True)
class _Delivery:
    event: Event
    data: bytes
    filename: str | None

    @property
    def source(self) -> str:
        return self.event.source.ip if self.event.source else ""


@dataclass
class _Warnings:
    """Logs a problem at most once a minute, with how often it came up."""

    last: dict[str, float] = field(default_factory=dict)
    counts: Counter[str] = field(default_factory=Counter)

    def report(self, reason: str) -> None:
        self.counts[reason] += 1
        now = time.monotonic()
        if now - self.last.get(reason, -WARNING_INTERVAL) >= WARNING_INTERVAL:
            logger.warning("%d sample(s) not kept: %s", self.counts.pop(reason), reason)
            self.last[reason] = now


class Collector:
    def __init__(self, config: CollectionConfig, publish: Callable[[Event], object]) -> None:
        self._config = config
        self._publish = publish
        self._quarantine = Quarantine(config.directory)
        self._index = SampleIndex(config.directory)
        # SQLite and the files are used from one thread, which keeps their order.
        self._executor: ThreadPoolExecutor | None = None
        self._analyzer: SampleAnalyzer | None = None
        self._queue: deque[_Delivery] = deque()
        self._queued_bytes = 0
        self._queued_sources: Counter[str] = Counter()
        self._wake = asyncio.Event()
        self._task: asyncio.Task[None] | None = None
        self._analysis: asyncio.Task[AnalysisReport] | None = None
        self._stopping = False
        self._accepting = False
        self._warnings = _Warnings()
        self.stats = CollectorStats()

    @property
    def running(self) -> bool:
        return self._accepting and self._task is not None and not self._task.done()

    def status(self) -> dict[str, Any]:
        return {**vars(self.stats), "queue_depth": len(self._queue), "running": self.running}

    async def start(self) -> None:
        """Open the quarantine and compile the rules. Raises if either is not possible."""
        settings = self._config.analysis
        if settings.enabled:
            rules = await asyncio.to_thread(compile_rules, settings.rules)
            limits = AnalysisLimits(settings.timeout_seconds, settings.memory_mb * 1024 * 1024)
            self._analyzer = SampleAnalyzer(rules, limits)
            logger.info("analysing collected files with %d YARA rule(s)", rules.count)
        self._executor = ThreadPoolExecutor(1, thread_name_prefix="collection")
        try:
            await self._in_thread(self._quarantine.create)
            await self._in_thread(lambda: self._index.open(create=True))
        except BaseException:
            self._executor.shutdown(wait=False)
            raise
        self._accepting = True
        self._task = asyncio.create_task(self._run(), name="sample-collector")
        logger.info("collecting files in %s", self._config.directory)

    def submit(self, event: Event, data: bytes, filename: str | None) -> None:
        """Queue content that ``event`` describes. Never waits."""
        if not data or not self._accepting:
            return
        reason = ""
        source = event.source.ip if event.source else ""
        if len(data) > self._config.max_sample_bytes:
            reason = "larger than max_sample_bytes"
        elif len(self._queue) >= MAX_QUEUED or (
            # One file larger than this is still taken if nothing else is waiting.
            self._queue and self._queued_bytes + len(data) > MAX_QUEUED_BYTES
        ):
            reason = "too many files are waiting"
        elif self._queued_sources[source] >= MAX_QUEUED_PER_SOURCE:
            reason = "too many files from one source are waiting"
        if reason:
            self.stats.dropped += 1
            self._warnings.report(reason)
            return
        self._queue.append(_Delivery(event, data, filename))
        self._queued_bytes += len(data)
        self._queued_sources[source] += 1
        self._wake.set()

    async def stop(self) -> None:
        """Store what is waiting, without analysing it, and close the quarantine."""
        if self._task is None or self._executor is None:
            return
        self._accepting = False
        self._stopping = True
        self._wake.set()
        analysis = self._analysis
        if analysis is not None:
            _, unfinished = await asyncio.wait({analysis}, timeout=STOP_GRACE_SECONDS)
            if unfinished:
                analysis.cancel()
        _, unfinished_task = await asyncio.wait({self._task}, timeout=STOP_TIMEOUT_SECONDS)
        if unfinished_task:
            logger.error("%d collected file(s) could not be stored in time", len(self._queue))
            self._task.cancel()
            with suppress(asyncio.CancelledError):
                await self._task
        await self._in_thread(self._index.close)
        self._executor.shutdown(wait=True)
        self._task = None
        self._executor = None

    # The task

    async def _run(self) -> None:
        next_cleanup = 0.0
        while True:
            if time.monotonic() >= next_cleanup and not self._stopping:
                await self._cleanup()
                next_cleanup = time.monotonic() + CLEANUP_INTERVAL
            if not self._queue:
                if self._stopping:
                    return
                self._wake.clear()
                with suppress(TimeoutError):
                    async with asyncio.timeout(max(1.0, next_cleanup - time.monotonic())):
                        await self._wake.wait()
                continue
            delivery = self._queue.popleft()
            self._queued_bytes -= len(delivery.data)
            self._queued_sources[delivery.source] -= 1
            if not self._queued_sources[delivery.source]:
                del self._queued_sources[delivery.source]
            try:
                await self._collect(delivery)
            except StorageError as exc:
                self.stats.failed += 1
                logger.error("cannot collect a file: %s", exc)
            except Exception:
                self.stats.failed += 1
                logger.exception("cannot collect a file")

    async def _collect(self, delivery: _Delivery) -> None:
        event, data = delivery.event, delivery.data
        name = delivery.filename
        sha256, known, stored = await self._in_thread(lambda: self._take_in(delivery))
        self.stats.collected += 1
        self.stats.new += known is None
        state, report = await self._report(sha256, data, name or "", known)
        payload = SampleCollectedData(
            sha256=sha256,
            size=len(data),
            filename=name,
            truncated=bool(event.data.get("truncated")),
            first_seen=known is None,
            stored=stored,
            analysis=state,
            related_event_id=event.event_id,
            **_summary(report),
        )
        self._publish(
            event.model_copy(
                update={
                    "event_id": uuid.uuid4(),
                    "type": EventType.SAMPLE_COLLECTED,
                    "timestamp": utc_now(),
                    "data": payload.model_dump(mode="json"),
                    "tags": (f"verdict:{report.verdict}",) if report is not None else (),
                }
            )
        )

    def _take_in(self, delivery: _Delivery) -> tuple[str, SampleRecord | None, bool]:
        """Store the content if it is new. Runs in the thread of the quarantine."""
        data = delivery.data
        sha256 = hashlib.sha256(data).hexdigest()
        known = self._index.get(sha256)
        stored = known is not None and known.stored
        reason = "" if stored else self._refusal(delivery)
        self._index.add_sighting(delivery.event, sha256, len(data), delivery.filename)
        if stored:
            return sha256, known, True
        if reason:
            self.stats.not_stored += 1
            self._warnings.report(reason)
            return sha256, known, False
        try:
            self._quarantine.store(sha256, data)
        except StorageError as exc:
            self.stats.not_stored += 1
            self._warnings.report(str(exc))
            return sha256, known, False
        self._index.set_stored(sha256, True)
        self.stats.stored += 1
        return sha256, known, True

    def _refusal(self, delivery: _Delivery) -> str:
        """Why there is no room for a file, or nothing."""
        config = self._config
        size = len(delivery.data)
        count, total = self._index.usage()
        if count >= config.max_samples:
            return "the quarantine holds max_samples"
        if total + size > config.max_total_bytes:
            return "the quarantine holds max_total_bytes"
        if self._index.usage(delivery.source)[1] + size > config.max_bytes_per_source:
            return "one source sent max_bytes_per_source"
        try:
            if self._quarantine.free_bytes() - size < config.min_free_bytes:
                return "the disk has less than min_free_bytes left"
        except OSError as exc:
            return f"cannot tell how much room the disk has: {exc}"
        return ""

    async def _report(
        self, sha256: str, data: bytes, filename: str, known: SampleRecord | None
    ) -> tuple[Any, AnalysisReport | None]:
        """The state of the analysis and its report, made now unless there is one."""
        analyzer = self._analyzer
        if analyzer is None or self._stopping:
            return (known.analysis, known.report) if known is not None else ("skipped", None)
        if known is not None and known.rules_id == analyzer.rules.id:
            # A file that could not be analysed once would fail again.
            return known.analysis, known.report
        state, rules_id, report = "completed", analyzer.rules.id, None
        self._analysis = asyncio.create_task(analyzer.analyze(data, sha256, filename))
        try:
            report = await self._analysis
            self.stats.analyzed += 1
        except AnalysisError as exc:
            state = "failed"
            self.stats.failed += 1
            logger.warning("cannot analyse sample %s: %s", sha256, exc)
        except asyncio.CancelledError:
            task = asyncio.current_task()
            if task is not None and task.cancelling():
                raise
            # Only the analysis was cancelled, because the platform stops.
            return ("skipped", None) if known is None else (known.analysis, known.report)
        finally:
            self._analysis = None
        await self._in_thread(lambda: self._index.set_analysis(sha256, state, rules_id, report))
        return state, report

    async def _cleanup(self) -> None:
        days = self._config.retention_days
        if days is None:
            return
        try:
            expired = await self._in_thread(lambda: self._expire(timedelta(days=days)))
        except StorageError as exc:
            logger.error("cannot delete old samples: %s", exc)
            return
        if expired:
            self.stats.expired += expired
            logger.info("deleted the content of %d sample(s) older than %d days", expired, days)

    def _expire(self, age: timedelta) -> int:
        cutoff = utc_now() - age
        expired = 0
        while names := self._index.stored_before(cutoff):
            for sha256 in names:
                self._quarantine.remove(sha256)
                self._index.set_stored(sha256, False)
            expired += len(names)
        return expired

    async def _in_thread(self, function: Callable[[], T]) -> T:
        return await asyncio.get_running_loop().run_in_executor(self._executor, function)


def _summary(report: AnalysisReport | None) -> dict[str, Any]:
    """The part of a report that belongs in an event."""
    if report is None:
        return {}
    names = [match.rule for match in report.rules] + [
        finding.id for finding in report.findings if finding.severity != "info"
    ]
    return {
        "file_type": report.file_type,
        "description": report.description,
        "verdict": report.verdict,
        "score": report.score,
        "families": report.families,
        "rules": list(dict.fromkeys(names)),
        "indicators": [{"type": item.type, "value": item.value} for item in report.indicators],
    }
