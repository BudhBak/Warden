from __future__ import annotations

import random

import httpx

from kernel.llm.errors import retry_after
from kernel.llm.router import Breaker, BreakerState, ManualClock, TokenBucket, full_jitter


def mk() -> tuple[Breaker, ManualClock]:
    c = ManualClock()
    return Breaker(c), c


def test_trips_at_10_calls_50_percent() -> None:
    b, _ = mk()
    for ok in [True, False] * 4 + [True]:
        b.record(ok)
    assert BreakerState(b.state) is BreakerState.CLOSED  # 9 calls, 4 failures
    b.record(False)  # 10th call -> 5/10
    assert BreakerState(b.state) is BreakerState.OPEN
    assert not b.allow()


def test_not_tripped_at_9_calls() -> None:
    b, _ = mk()
    for _ in range(9):
        b.record(False)
    assert BreakerState(b.state) is BreakerState.CLOSED and b.allow()


def test_below_threshold_stays_closed() -> None:
    b, _ = mk()
    for ok in [True] * 6 + [False] * 4:
        b.record(ok)
    assert BreakerState(b.state) is BreakerState.CLOSED


def test_window_slides_at_20() -> None:
    b, _ = mk()
    for _ in range(19):
        b.record(True)
    for _ in range(9):  # old successes slide out: 9 failures in last 20 = 45%
        b.record(False)
    assert BreakerState(b.state) is BreakerState.CLOSED
    b.record(False)  # 10/20
    assert BreakerState(b.state) is BreakerState.OPEN


def test_half_open_two_probes_close() -> None:
    b, c = mk()
    for _ in range(10):
        b.record(False)
    c.advance(29.9)
    assert BreakerState(b.state) is BreakerState.OPEN
    c.advance(0.2)
    assert BreakerState(b.state) is BreakerState.HALF_OPEN
    assert b.allow() and b.allow() and not b.allow()  # exactly 2 probes
    b.record(True)
    assert BreakerState(b.state) is BreakerState.HALF_OPEN
    b.record(True)
    assert BreakerState(b.state) is BreakerState.CLOSED and b.allow()


def test_probe_failure_reopens() -> None:
    b, c = mk()
    for _ in range(10):
        b.record(False)
    c.advance(30)
    assert b.allow()
    b.record(False)
    assert BreakerState(b.state) is BreakerState.OPEN
    assert not b.allow()
    c.advance(30)
    assert BreakerState(b.state) is BreakerState.HALF_OPEN


def test_slow_call_counts_as_failure() -> None:
    b, _ = mk()
    for _ in range(10):
        b.record(True, duration=30.5)
    assert BreakerState(b.state) is BreakerState.OPEN


def test_forced_open_is_permanent() -> None:
    b, c = mk()
    b.force_open()
    c.advance(10_000)
    assert BreakerState(b.state) is BreakerState.FORCED_OPEN and not b.allow()
    b.record(True)
    assert BreakerState(b.state) is BreakerState.FORCED_OPEN


def test_ignored_does_not_count_and_frees_probe() -> None:
    b, c = mk()
    for _ in range(100):
        b.record_ignored()
    assert BreakerState(b.state) is BreakerState.CLOSED
    for _ in range(10):
        b.record(False)
    c.advance(30)
    assert b.allow() and b.allow() and not b.allow()
    b.record_ignored()
    assert b.allow()


def test_token_bucket_drain_and_refill() -> None:
    c = ManualClock()
    tb = TokenBucket(c, capacity=4, refill_per_second=1.0)
    assert tb.wait_time() == 0
    tb.drain(6.0)
    assert tb.available_at == 6.0
    assert tb.wait_time() == 6.0
    c.advance(3.0)
    assert tb.wait_time() == 3.0
    c.advance(3.0)
    assert tb.wait_time() == 0  # gate passed; tokens refilled while waiting


def test_full_jitter_bounds_over_many_seeds() -> None:
    for seed in range(300):
        rng = random.Random(seed)
        for n in range(6):
            v = full_jitter(rng, n)
            assert 0.0 <= v <= min(8.0, 0.5 * 2**n)


def test_retry_after_parse() -> None:
    assert retry_after(httpx.Response(429, headers={"retry-after": "6"})) == 6.0
    assert retry_after(httpx.Response(429)) is None
    assert retry_after(httpx.Response(429, headers={"retry-after": "soon"})) is None
