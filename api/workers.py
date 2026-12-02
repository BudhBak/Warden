"""Background worker threads: ``WARDEN_WORKERS`` x ``kernel.worker.Worker`` (never FastAPI BackgroundTasks).

HTTP handlers only insert run rows. Each thread runs the kernel's own lease loop, so claiming
(``FOR UPDATE SKIP LOCKED``), the heartbeat thread that renews the lease, lease fencing on every write and
crash-resume from the step journal are all the kernel's, unchanged.

Which kernel serves a claimed run is decided from the run alone, so it survives an API restart:

* the bench task id is ``runs.repo_url`` (``bench://<task>``);
* the LLM mode comes from ``runs.task_digest = sha256(JCS(TaskSpec))``: the ``chaos-42`` digest means the scripted
  router, a LIVE task spec's digest (``scenarios.live_index``) means the real provider chains, anything else none.

Each worker owns one ``Kernel`` per ``(task, llm mode)`` pair; the per-run caches inside a kernel are dropped when
its run leaves the claimable states. A ``WorkerKilled`` injected by the chaos transport simulates a process death:
it is re-raised as an ordinary error so the thread survives while the lease is left to expire and the run is
resumed from the journal, as after a real crash.
"""

from __future__ import annotations

import logging
import os
import socket
import threading
from typing import Final
from uuid import UUID

from api import scenarios
from api.kernel_factory import KernelSource, LlmMode
from kernel.db.conn import Conn
from kernel.driver import Kernel
from kernel.fsm import CLAIMABLE_STATES
from kernel.llm.chaos import WorkerKilled
from kernel.worker import RunRow, Worker

log = logging.getLogger(__name__)

BENCH_SCHEME: Final = "bench://"
JOIN_TIMEOUT_S: Final = 10.0
CLAIMABLE: Final = sorted(s.value for s in CLAIMABLE_STATES)


class UnsupportedRun(RuntimeError):
    """A claimed run this API cannot serve (not a bench task)."""


def bench_task_id(repo_url: str) -> str:
    if not repo_url.startswith(BENCH_SCHEME) or len(repo_url) == len(BENCH_SCHEME):
        raise UnsupportedRun(f"run repo {repo_url!r} is not a bench task")
    return repo_url[len(BENCH_SCHEME):]


def forget_run(kernel: Kernel, run_id: UUID) -> None:
    """Drop a finished run's in-process caches (the journal in Postgres is the record)."""
    for cache in (kernel.manifests, kernel.trees, kernel.traced_test_support):
        cache.pop(run_id, None)
    router = kernel.routers.pop(run_id, None)
    if router is not None:
        router.close()
    for key in [k for k in kernel.diffs if k[0] == run_id]:
        del kernel.diffs[key]
    for key in [k for k in kernel.assembled if k[0] == run_id]:
        del kernel.assembled[key]


class RunDispatcher:
    """One worker's ``advance`` callback: pick the right kernel for the claimed run, then step it."""

    def __init__(self, owner: str, source: KernelSource) -> None:
        self.owner = owner
        self.source = source
        self._kernels: dict[tuple[str, LlmMode], Kernel] = {}

    @staticmethod
    def llm_mode(run: RunRow) -> LlmMode:
        """Scripted router for ``chaos-42``, the real router for a LIVE task spec, none otherwise. Derived from
        ``runs.task_digest`` (``sha256(JCS(TaskSpec))``), so a resumed worker needs no in-memory registry."""
        if scenarios.scenario_for_digest(run.task_digest) == "chaos-42":
            return "scripted"
        return "live" if run.task_digest.hex() in scenarios.live_index() else "none"

    def kernel(self, conn: Conn, run: RunRow) -> Kernel:
        key = (bench_task_id(run.repo_url), self.llm_mode(run))
        k = self._kernels.get(key)
        if k is None:
            k = self.source.kernel_for(self.owner, key[0], llm=key[1])
            self._kernels[key] = k
        return k

    def __call__(self, conn: Conn, run: RunRow) -> bool:
        kernel = self.kernel(conn, run)
        try:
            more = kernel.advance(conn, run)
        except WorkerKilled as exc:
            raise RuntimeError(f"simulated worker death ({exc}); the lease will expire and the run resumes") from exc
        if not more:
            forget_run(kernel, run.run_id)
        return more


class WorkerPool:
    def __init__(self, dsn: str, source: KernelSource, *, count: int, lease_s: float, poll_s: float = 1.0) -> None:
        self.dsn = dsn
        self.source = source
        self.count = count
        self.lease_s = lease_s
        self.poll_s = poll_s
        self._workers: list[Worker] = []
        self._threads: list[threading.Thread] = []

    def start(self) -> None:
        if self._threads:
            raise RuntimeError("worker pool already started")
        prefix = f"api-{socket.gethostname()}-{os.getpid()}"
        for i in range(self.count):
            owner = f"{prefix}-w{i}"
            worker = Worker(self.dsn, owner, CLAIMABLE, RunDispatcher(owner, self.source), self.lease_s,
                            poll_interval=self.poll_s)
            thread = threading.Thread(target=worker.run, name=f"warden-worker-{i}", daemon=True)
            self._workers.append(worker)
            self._threads.append(thread)
            thread.start()

    def alive(self) -> int:
        return sum(1 for t in self._threads if t.is_alive())

    def stop(self, timeout_s: float = JOIN_TIMEOUT_S) -> None:
        """Ask every worker to stop after its current ``advance`` call and wait up to ``timeout_s`` in total.

        A transition in a slow Docker phase can outlast the timeout; the threads are daemons and the run's lease
        simply expires, after which another process resumes it from the journal."""
        for w in self._workers:
            w.stop()
        for t in self._threads:
            t.join(timeout=max(0.0, timeout_s / max(1, len(self._threads))))
        still = [t.name for t in self._threads if t.is_alive()]
        if still:
            log.warning("workers still finishing a transition at shutdown: %s", still)
        self._threads.clear()
        self._workers.clear()
