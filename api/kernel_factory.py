"""Builds the per-worker ``kernel.driver.Kernel`` objects (Docker provider, pinned oracle and witness images).

The kernel is built from the **bench task loader** (``bench.tasks.load_task(...).kernel``); nothing is imported
from ``tests/``. Image builds are slow and Docker may be absent, so a background warm-up prepares both images and
records the outcome. ``POST /api/runs`` answers 503 until that succeeds, and never builds inside a request.
"""

from __future__ import annotations

import logging
import subprocess
import threading
import time
from dataclasses import dataclass
from typing import Literal, Protocol

from api.live_llm import env_chains, live_router_factory, live_status
from api.scripted_llm import scripted_router_factory
from bench.tasks import backend, e2b_provider, load_task, oracle_image, witness_image
from kernel.driver import Kernel
from kernel.llm.errors import ConfigError

log = logging.getLogger(__name__)

DOCKER_PING_TIMEOUT_S = 15.0
DOCKER_PING_TTL_S = 10.0


class KernelUnavailable(RuntimeError):
    """The sandbox side (Docker or the pinned images) cannot serve a kernel right now."""


@dataclass(frozen=True)
class Readiness:
    docker: bool
    ready: bool  # Docker reachable and both images built and pinned
    detail: str


LlmMode = Literal["none", "scripted", "live"]


class KernelSource(Protocol):
    """What the app and the workers need from the sandbox side; tests inject a double without Docker."""

    def start(self) -> None: ...

    def readiness(self) -> Readiness: ...

    def kernel_for(self, owner: str, task_id: str, *, llm: LlmMode) -> Kernel: ...

    def live_available(self) -> tuple[bool, str]: ...

    @property
    def isolation(self) -> str: ...


def docker_reachable() -> bool:
    try:
        r = subprocess.run(["docker", "info", "--format", "{{.ServerVersion}}"], capture_output=True,
                           timeout=DOCKER_PING_TIMEOUT_S, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return r.returncode == 0


class DockerKernelSource:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._state = Readiness(False, False, "warming up")
        self._thread: threading.Thread | None = None
        self._done = threading.Event()  # set when the warm-up finished, successfully or not
        self._ping: tuple[float, bool] | None = None

    def start(self) -> None:
        with self._lock:
            if self._thread is not None:
                return
            self._thread = threading.Thread(target=self._warm, name="warden-kernel-warmup", daemon=True)
            self._thread.start()

    def _set(self, state: Readiness) -> None:
        with self._lock:
            self._state = state

    def _warm(self) -> None:
        """Backend ``docker``: the daemon answers and both images are built and pinned. Backend ``e2b``: the E2B
        provider constructs (it needs ``E2B_API_KEY``) and both template pins resolve and are not stale. Nothing is
        built or started inside a request, and no pool of billed VMs is created here."""
        try:
            try:
                on_e2b = backend() == "e2b"
            except ValueError as exc:
                self._set(Readiness(False, False, str(exc)))
                return
            if not on_e2b and not docker_reachable():
                self._set(Readiness(False, False, "the Docker daemon is not reachable"))
                return
            self._set(Readiness(True, False, "resolving sandbox templates" if on_e2b else "building sandbox images"))
            try:
                if on_e2b:
                    e2b_provider()
                oracle_image()
                witness_image()
            except Exception as exc:  # backend / image failures are reported verbatim, never swallowed
                log.exception("sandbox warm-up failed")
                self._set(Readiness(True, False, f"sandbox images unavailable: {type(exc).__name__}: {exc}"))
                return
            self._set(Readiness(True, True, "ready"))
        finally:
            self._done.set()

    def _docker_ok(self) -> bool:
        with self._lock:
            ping = self._ping
        if ping is not None and time.monotonic() - ping[0] < DOCKER_PING_TTL_S:
            return ping[1]
        ok = docker_reachable()
        with self._lock:
            self._ping = (time.monotonic(), ok)
        return ok

    def readiness(self) -> Readiness:
        with self._lock:
            state = self._state
        if state.ready and backend() == "docker" and not self._docker_ok():  # the daemon can go away after warm-up
            return Readiness(False, False, "the Docker daemon is not reachable")
        return state

    @property
    def isolation(self) -> str:
        """From the configured backend, without constructing a provider or a pool: Docker containers do not meet
        assumption A1; E2B Firecracker VMs do."""
        try:
            return "firecracker-vm" if backend() == "e2b" else "container"
        except ValueError:
            return "container"  # an invalid WARDEN_SANDBOX is reported by readiness(); never claim VM isolation

    def live_available(self) -> tuple[bool, str]:
        return live_status()

    def kernel_for(self, owner: str, task_id: str, *, llm: LlmMode) -> Kernel:
        """A kernel for ``owner`` (one per worker thread) wired for ``task_id``: no LLM router, the scripted one
        (``chaos-42``) or the real provider chains (LIVE runs).

        Blocks until the warm-up finished, so a run recovered at startup never races the image build."""
        self._done.wait()
        state = self.readiness()
        if not state.ready:
            raise KernelUnavailable(state.detail)
        task = load_task(task_id)
        if llm == "scripted":
            return task.kernel(owner, router_factory=scripted_router_factory(task))
        if llm == "live":
            try:
                chains = env_chains()
            except ConfigError as exc:
                raise KernelUnavailable(str(exc)) from exc
            return task.kernel(owner, router_factory=live_router_factory(chains))
        return task.kernel(owner)
