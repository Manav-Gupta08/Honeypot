"""Admission control: global and per-source concurrency limits plus rate limiting."""

import time
from collections import Counter
from collections.abc import Callable
from enum import StrEnum

from honeypot.config.models import LimitsConfig

_PRUNE_INTERVAL = 1.0


class Admission(StrEnum):
    ADMITTED = "admitted"
    TOTAL_LIMIT = "total_limit"
    SOURCE_LIMIT = "source_limit"
    RATE_LIMIT = "rate_limit"


class TokenBucket:
    __slots__ = ("capacity", "rate", "tokens", "updated")

    def __init__(self, rate: float, capacity: float, now: float) -> None:
        self.rate = rate
        self.capacity = capacity
        self.tokens = capacity
        self.updated = now

    def _refill(self, now: float) -> None:
        elapsed = max(0.0, now - self.updated)
        self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
        self.updated = now

    def consume(self, now: float) -> bool:
        self._refill(now)
        if self.tokens >= 1.0:
            self.tokens -= 1.0
            return True
        return False

    def is_full(self, now: float) -> bool:
        self._refill(now)
        return self.tokens >= self.capacity


class ConnectionLimiter:
    """Tracks active connections and per-source token buckets.

    The number of tracked sources is bounded. When the bound is reached, buckets
    that have fully refilled and have no active connections are discarded; if that
    frees nothing, new sources are refused until it does (fail closed).
    """

    def __init__(
        self,
        *,
        max_total: int,
        max_per_source: int,
        rate_per_source: float,
        burst_per_source: int,
        max_tracked_sources: int = 65_536,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._max_total = max_total
        self._max_per_source = max_per_source
        self._rate = rate_per_source
        self._burst = float(burst_per_source)
        self._max_tracked = max_tracked_sources
        self._clock = clock
        self._active: dict[str, int] = {}
        self._buckets: dict[str, TokenBucket] = {}
        self._last_prune = float("-inf")
        self.total_active = 0
        self.rejections: Counter[Admission] = Counter()

    @classmethod
    def from_config(cls, limits: LimitsConfig) -> "ConnectionLimiter":
        return cls(
            max_total=limits.max_connections,
            max_per_source=limits.max_connections_per_source,
            rate_per_source=limits.connection_rate_per_source,
            burst_per_source=limits.connection_burst_per_source,
        )

    @property
    def tracked_sources(self) -> int:
        return len(self._buckets)

    def active_for(self, source: str) -> int:
        return self._active.get(source, 0)

    def try_acquire(self, source: str) -> Admission:
        """Admit a new connection from ``source`` if every limit allows it."""
        if self.total_active >= self._max_total:
            return self._reject(Admission.TOTAL_LIMIT)
        if self._active.get(source, 0) >= self._max_per_source:
            return self._reject(Admission.SOURCE_LIMIT)
        if not self.consume_rate(source):
            return self._reject(Admission.RATE_LIMIT)
        self._active[source] = self._active.get(source, 0) + 1
        self.total_active += 1
        return Admission.ADMITTED

    def consume_rate(self, source: str) -> bool:
        """Take one token from the source's bucket without affecting concurrency."""
        now = self._clock()
        bucket = self._buckets.get(source)
        if bucket is None:
            if len(self._buckets) >= self._max_tracked:
                self._prune(now)
                if len(self._buckets) >= self._max_tracked:
                    return False
            bucket = TokenBucket(self._rate, self._burst, now)
            self._buckets[source] = bucket
        return bucket.consume(now)

    def release(self, source: str) -> None:
        count = self._active.get(source, 0)
        if count <= 0:
            raise ValueError(f"no active connection to release for {source}")
        if count == 1:
            del self._active[source]
        else:
            self._active[source] = count - 1
        self.total_active -= 1

    def _reject(self, reason: Admission) -> Admission:
        self.rejections[reason] += 1
        return reason

    def _prune(self, now: float) -> None:
        if now - self._last_prune < _PRUNE_INTERVAL:
            return
        self._last_prune = now
        for source, bucket in list(self._buckets.items()):
            if source not in self._active and bucket.is_full(now):
                del self._buckets[source]
