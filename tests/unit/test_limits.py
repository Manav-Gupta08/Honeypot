import pytest

from honeypot.config.models import LimitsConfig
from honeypot.network.limits import Admission, ConnectionLimiter, TokenBucket


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def make_limiter(clock: FakeClock, **overrides: float) -> ConnectionLimiter:
    options: dict[str, float] = {
        "max_total": 10,
        "max_per_source": 3,
        "rate_per_source": 1.0,
        "burst_per_source": 5,
    }
    options.update(overrides)
    return ConnectionLimiter(
        max_total=int(options["max_total"]),
        max_per_source=int(options["max_per_source"]),
        rate_per_source=options["rate_per_source"],
        burst_per_source=int(options["burst_per_source"]),
        max_tracked_sources=int(options.get("max_tracked_sources", 65_536)),
        clock=clock,
    )


def test_token_bucket_refills_over_time() -> None:
    bucket = TokenBucket(rate=2.0, capacity=2.0, now=0.0)
    assert bucket.consume(0.0)
    assert bucket.consume(0.0)
    assert not bucket.consume(0.0)
    assert bucket.consume(0.5)
    assert not bucket.is_full(0.5)
    assert bucket.is_full(10.0)


def test_per_source_concurrency_limit() -> None:
    limiter = make_limiter(FakeClock())
    for _ in range(3):
        assert limiter.try_acquire("198.51.100.1") is Admission.ADMITTED
    assert limiter.try_acquire("198.51.100.1") is Admission.SOURCE_LIMIT
    assert limiter.try_acquire("198.51.100.2") is Admission.ADMITTED
    limiter.release("198.51.100.1")
    assert limiter.try_acquire("198.51.100.1") is Admission.ADMITTED
    assert limiter.rejections[Admission.SOURCE_LIMIT] == 1


def test_global_limit() -> None:
    limiter = make_limiter(FakeClock(), max_total=2, max_per_source=2)
    assert limiter.try_acquire("a") is Admission.ADMITTED
    assert limiter.try_acquire("b") is Admission.ADMITTED
    assert limiter.try_acquire("c") is Admission.TOTAL_LIMIT
    assert limiter.total_active == 2


def test_rate_limit_and_recovery() -> None:
    clock = FakeClock()
    limiter = make_limiter(clock, max_per_source=100, max_total=100, burst_per_source=2)
    assert limiter.try_acquire("a") is Admission.ADMITTED
    assert limiter.try_acquire("a") is Admission.ADMITTED
    assert limiter.try_acquire("a") is Admission.RATE_LIMIT
    clock.now = 1.0
    assert limiter.try_acquire("a") is Admission.ADMITTED


def test_release_without_acquire_is_an_error() -> None:
    limiter = make_limiter(FakeClock())
    with pytest.raises(ValueError, match="no active connection"):
        limiter.release("a")


def test_tracked_sources_are_bounded_and_fail_closed() -> None:
    clock = FakeClock()
    limiter = make_limiter(clock, max_tracked_sources=3, max_total=100, max_per_source=100)
    for source in ("a", "b", "c"):
        assert limiter.try_acquire(source) is Admission.ADMITTED
    # Every tracked source still has an active connection, so nothing can be pruned.
    clock.now = 100.0
    assert limiter.try_acquire("d") is Admission.RATE_LIMIT
    limiter.release("a")
    clock.now = 200.0
    assert limiter.try_acquire("d") is Admission.ADMITTED
    assert limiter.tracked_sources == 3


def test_from_config() -> None:
    limiter = ConnectionLimiter.from_config(
        LimitsConfig(max_connections=4, max_connections_per_source=1)
    )
    assert limiter.try_acquire("a") is Admission.ADMITTED
    assert limiter.try_acquire("a") is Admission.SOURCE_LIMIT
