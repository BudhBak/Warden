"""Warm sandbox pool (M4 warm witness): fresh sandboxes are created *before* a run needs them.

X3 is unchanged: every sandbox is created for exactly one ``create()`` call, handed out once, and never returned to
the pool. Only the moment of creation moves earlier. A pooled sandbox has run nothing (agent code reaches a
sandbox only after it is handed out), so taking one from the pool is indistinguishable from creating it now,
except that it is faster.

Lifetime: a provider sandbox dies ``timeout_s`` after its creation (e.g. Docker's ``sleep timeout_s``). A pooled
sandbox older than ``max_age_s`` is killed instead of handed out, so a run always gets at least
``timeout_s - max_age_s`` seconds of life.
"""

from __future__ import annotations

import threading
import time
from collections import deque
from collections.abc import Callable, Iterable, Mapping, Sequence
from concurrent.futures import Future
from dataclasses import dataclass, field
from types import TracebackType
from typing import Self

from kernel.sandboxes.base import WORK_ROOT, ExecResult, ImageRef, Phase, Sandbox, SandboxError, SandboxProvider
from kernel.sandboxes.docker_local import DockerProvider

POOL_TIMEOUT_S = 1800
MAX_AGE_S = 600


class Prestarted:
    """A pooled sandbox whose phase process was started at creation (e.g. C's input generator, waiting for its
    job with Hypothesis imported). ``prestarted`` resolves to that process's ``ExecResult``. Everything else
    delegates to the sandbox; the process sees only what the phase later uploads."""

    def __init__(self, sb: Sandbox, argv: Sequence[str], env: Mapping[str, str], timeout_s: int) -> None:
        self._sb = sb
        self.phase: Phase = sb.phase
        self.image: ImageRef = sb.image
        self.prestarted: Future[ExecResult] = Future()

        def go() -> None:
            try:
                self.prestarted.set_result(sb.run(list(argv), env=dict(env), timeout_s=timeout_s,
                                                  max_output=8 * 1024 * 1024))
            except BaseException as exc:  # surfaced to whoever waits on the future
                self.prestarted.set_exception(exc)

        threading.Thread(target=go, name="warm-prestart", daemon=True).start()

    def run(self, argv: Sequence[str], *, env: Mapping[str, str] | None = None, cwd: str = WORK_ROOT,
            timeout_s: float = 60.0, stdin: bytes | None = None, max_output: int = 4 * 1024 * 1024) -> ExecResult:
        return self._sb.run(argv, env=env, cwd=cwd, timeout_s=timeout_s, stdin=stdin, max_output=max_output)

    def upload_tree(self, files: Mapping[str, bytes], dest: str) -> None:
        self._sb.upload_tree(files, dest)

    def read_file(self, path: str, max_bytes: int) -> bytes:
        return self._sb.read_file(path, max_bytes)

    def kill(self) -> None:
        self._sb.kill()

    @property
    def handle(self) -> str:
        return self._sb.handle

    def __enter__(self) -> Self:
        return self

    def __exit__(self, et: type[BaseException] | None, ev: BaseException | None, tb: TracebackType | None) -> None:
        self.kill()


@dataclass
class _Slot:
    sb: Sandbox
    born: float


@dataclass
class WarmPool:
    """A ``SandboxProvider`` that keeps ``depth`` fresh sandboxes ready per warmed (phase, image)."""

    inner: SandboxProvider
    warm: Iterable[tuple[Phase, ImageRef]]
    depth: int = 2
    # Refills start this long after a take, so container creation does not compete with the run that just took
    # one (on Docker Desktop, concurrent creates measurably slow the B' stage).
    refill_delay_s: float = 0.0
    max_age_s: float = MAX_AGE_S
    clock: Callable[[], float] = time.monotonic
    # per phase: (argv, env) started in the background on every pooled sandbox of that phase
    prestart: Mapping[Phase, tuple[Sequence[str], Mapping[str, str]]] = field(default_factory=dict)
    hits: int = 0
    misses: int = 0
    _ready: dict[tuple[Phase, str], deque[_Slot]] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _closed: bool = False
    _pending: dict[tuple[Phase, str], int] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.name = self.inner.name
        self.isolation = self.inner.isolation
        self.swept: list[str] = []
        if isinstance(self.inner, DockerProvider):
            # E2B sandboxes expire server-side; local containers left by a hard-killed pool are reaped here
            self.swept = self.inner.sweep_pool(self.max_age_s)
        self._images = {(ph, img.reference): img for ph, img in self.warm}
        for key in self._images:
            self._ready[key] = deque()
            self._pending[key] = 0
            self._refill(key)

    def _now(self) -> float:
        return self.clock()

    def _refill(self, key: tuple[Phase, str], delay_s: float = 0.0) -> None:
        def fill() -> None:
            if delay_s:
                time.sleep(delay_s)
            while True:
                with self._lock:
                    if self._closed or len(self._ready[key]) + self._pending[key] >= self.depth:
                        return
                    self._pending[key] += 1
                try:
                    sb: Sandbox = (
                        self.inner.create(key[0], self._images[key], timeout_s=POOL_TIMEOUT_S,
                                          labels={"warden.pool": str(int(time.time()))})
                        if isinstance(self.inner, DockerProvider)
                        else self.inner.create(key[0], self._images[key], timeout_s=POOL_TIMEOUT_S))
                    if key[0] in self.prestart:
                        argv, env = self.prestart[key[0]]
                        sb = Prestarted(sb, argv, env, POOL_TIMEOUT_S)
                except SandboxError:
                    with self._lock:
                        self._pending[key] -= 1
                    return  # the next create() falls back to a synchronous create
                with self._lock:
                    self._pending[key] -= 1
                    if self._closed:
                        sb.kill()
                        return
                    self._ready[key].append(_Slot(sb, self._now()))

        threading.Thread(target=fill, name=f"warm-pool-{key[0]}", daemon=True).start()

    def create(self, phase: Phase, image: ImageRef, *, timeout_s: int = 600) -> Sandbox:
        key = (phase, image.reference)
        slot: _Slot | None = None
        stale: list[_Slot] = []
        if key in self._ready and timeout_s <= POOL_TIMEOUT_S - self.max_age_s:
            with self._lock:
                q = self._ready[key]
                while q:
                    cand = q.popleft()
                    if self._now() - cand.born <= self.max_age_s:
                        slot = cand
                        break
                    stale.append(cand)
            for s in stale:
                s.sb.kill()
            self._refill(key, self.refill_delay_s)
        if slot is not None:
            self.hits += 1
            return slot.sb
        self.misses += 1
        return self.inner.create(phase, image, timeout_s=timeout_s)

    def close(self) -> None:
        with self._lock:
            self._closed = True
            slots = [s for q in self._ready.values() for s in q]
            for q in self._ready.values():
                q.clear()
        for s in slots:
            s.sb.kill()

    def observed_digest(self, reference: str) -> str:
        fn = getattr(self.inner, "observed_digest", None)
        if fn is None:
            raise AttributeError("observed_digest")
        return str(fn(reference))
