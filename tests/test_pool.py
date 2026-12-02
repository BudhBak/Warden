from __future__ import annotations

import time
from types import TracebackType
from typing import Self

import pytest

from kernel.sandboxes.base import ImageRef, Phase, SandboxError
from kernel.sandboxes.pool import WarmPool

IMG = ImageRef("witness", "warden-witness:test", "sha256:" + "0" * 64)


class FakeSb:
    def __init__(self, n: int) -> None:
        self.n, self.killed = n, False

    def kill(self) -> None:
        self.killed = True

    def __enter__(self) -> Self:
        return self

    def __exit__(self, et: type[BaseException] | None, ev: BaseException | None, tb: TracebackType | None) -> None:
        self.kill()


class FakeProvider:
    name, isolation = "fake", "container"

    def __init__(self, fail: bool = False) -> None:
        self.made: list[FakeSb] = []
        self.fail = fail

    def create(self, phase: Phase, image: ImageRef, *, timeout_s: int = 600) -> FakeSb:
        if self.fail:
            raise SandboxError("down")
        sb = FakeSb(len(self.made))
        self.made.append(sb)
        return sb


def settle(pool: WarmPool, n: int) -> None:
    deadline = time.monotonic() + 5
    while sum(len(q) for q in pool._ready.values()) < n and time.monotonic() < deadline:
        time.sleep(0.01)


def test_pool_hands_out_each_sandbox_once_and_refills() -> None:
    inner = FakeProvider()
    pool = WarmPool(inner, [(Phase.WITNESS, IMG)], depth=2)  # type: ignore[arg-type]
    settle(pool, 2)
    got = [pool.create(Phase.WITNESS, IMG) for _ in range(2)]
    assert pool.hits == 2 and len({id(s) for s in got}) == 2
    settle(pool, 2)
    assert len(inner.made) == 4  # refilled; never more than depth pending + ready
    other = pool.create(Phase.SUT, IMG)  # not warmed: synchronous create
    assert pool.misses == 1 and id(other) not in {id(s) for s in got}
    pool.close()
    keep = {id(s) for s in got} | {id(other)}
    assert all(s.killed for s in inner.made if id(s) not in keep)


def test_stale_sandboxes_are_killed_not_handed_out() -> None:
    now = [0.0]
    inner = FakeProvider()
    pool = WarmPool(inner, [(Phase.WITNESS, IMG)], depth=1, max_age_s=10, clock=lambda: now[0])  # type: ignore[arg-type]
    settle(pool, 1)
    old = inner.made[0]
    now[0] = 11.0
    sb = pool.create(Phase.WITNESS, IMG)
    assert old.killed and id(sb) != id(old) and pool.misses == 1
    pool.close()


def test_long_timeouts_and_provider_failures_fall_back_to_synchronous_create() -> None:
    pool = WarmPool(FakeProvider(), [(Phase.WITNESS, IMG)], depth=1)  # type: ignore[arg-type]
    settle(pool, 1)
    pool.create(Phase.WITNESS, IMG, timeout_s=1500)  # longer than a pooled sandbox's guaranteed remaining life
    assert pool.misses == 1
    pool.close()
    broken = WarmPool(FakeProvider(fail=True), [(Phase.WITNESS, IMG)], depth=1)  # type: ignore[arg-type]
    try:
        broken.create(Phase.WITNESS, IMG)
    except SandboxError:
        pass
    else:
        raise AssertionError("expected the synchronous create's error")


@pytest.mark.docker
def test_pool_start_sweeps_stale_pool_containers_from_any_process() -> None:
    import time as _time

    from bench.tasks import oracle_image, provider
    from kernel.sandboxes.docker_local import DockerProvider, DockerSandbox

    inner = provider()
    assert isinstance(inner, DockerProvider)
    stale = inner.create(Phase.SUT, oracle_image(), timeout_s=120,
                         labels={"warden.pool": str(int(_time.time()) - 10_000)})  # a hard-killed pool's slot
    fresh = inner.create(Phase.SUT, oracle_image(), timeout_s=120, labels={"warden.pool": str(int(_time.time()))})
    unpooled = inner.create(Phase.SUT, oracle_image(), timeout_s=120)
    try:
        pool = WarmPool(inner, [], max_age_s=600)
        def swept(sb: DockerSandbox) -> bool:
            return any(sb.container_id.startswith(short) for short in pool.swept)

        assert swept(stale) and not swept(fresh) and not swept(unpooled)
        assert fresh.run(["true"], env={}, cwd="/", timeout_s=30).exit_code == 0  # untouched
    finally:
        for sb in (stale, fresh, unpooled):
            sb.kill()
