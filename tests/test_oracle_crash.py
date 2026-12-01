"""The M2 crash loophole, closed: a death after agent code can have begun is FAIL, never infrastructure.

Evidence that agent code began is the guard's ``sessionstart`` record in the results file **or** its start marker
on the exec's stderr. The file lives on the sandbox's tmpfs and dies with it; stderr is held by the kernel.

Classification table (``classify``; TAMPER evidence of any kind decides first). "began" means the sessionstart
record OR the start marker is present::

    began   death / timeout / lost file   session_finished   event
    -----   ---------------------------   ----------------   ------------------------------------------------
    no      any, or none                  any                INFRA_PRE_IMPORT (row 14: retried, no strike)
    yes     yes                           -                  DEATH_POST_IMPORT (row 15: FAIL)
    yes     no                            missing            TAMPER (the interpreter ended on its own)
    yes     no                            present            GREEN / FAIL / FLAKY_ONLY by the strict outcome map
    marker  no                            present            TAMPER (a sentinel without a sessionstart record)

Docker cases drive the real image. The container's pid 1 ignores signals sent from inside the container, so a
death of the whole container is produced from the host side while agent code is running (``KillerProvider``).
"""

from __future__ import annotations

import re
import threading
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from types import TracebackType
from typing import Any, Self

import pytest

from kernel.fsm import Ev
from kernel.phases.baseline_oracle import BaselineManifest
from kernel.phases.oracle import (
    classify,
    has_start_marker,
    rerun_nodes,
    run_oracle,
    run_session,
)
from kernel.sandboxes.base import ExecResult, ImageRef, Phase, SandboxDead, SandboxError
from tests.test_oracle_unit import CANARIES, N0, N_PASS, NONCE, manifest, rec, stream

MARKER = f"WARDEN-START {NONCE}\n".encode()
STARTED = [rec("boot"), rec("sessionstart")]


def event(records: list[dict[str, Any]], **kw: Any) -> Ev:
    return classify(records, manifest(), NONCE, **kw).event


# --- the classification table (pure) --------------------------------------------------------------
def test_marker_without_any_record_and_a_lost_file_is_death_post_import() -> None:
    out = classify([], manifest(), NONCE, infra_failure="results file missing", started_marker=True)
    assert out.event is Ev.ORACLE_DEATH_POST_IMPORT
    assert out.payload["infra"] == "results file missing"
    assert out.payload["began"] == {"sessionstart_record": False, "start_marker": True}


@pytest.mark.parametrize("failure", ["SandboxDead: container died during command", "sandbox-level timeout",
                                     "results file unreadable", "SandboxError: read failed"])
def test_every_post_start_sandbox_failure_is_a_death(failure: str) -> None:
    assert event([], infra_failure=failure, started_marker=True) is Ev.ORACLE_DEATH_POST_IMPORT
    assert event(STARTED, infra_failure=failure) is Ev.ORACLE_DEATH_POST_IMPORT
    assert event(STARTED, infra_failure=failure, started_marker=True) is Ev.ORACLE_DEATH_POST_IMPORT


def test_marker_with_the_inner_timeout_is_death_post_import() -> None:
    assert event([], timed_out=True, started_marker=True) is Ev.ORACLE_DEATH_POST_IMPORT
    assert event([rec("boot")], timed_out=True, started_marker=True) is Ev.ORACLE_DEATH_POST_IMPORT


def test_no_marker_and_no_sessionstart_stays_infrastructure() -> None:
    assert event([], infra_failure="SandboxDead: gone") is Ev.ORACLE_INFRA_PRE_IMPORT
    assert event([rec("boot")], timed_out=True) is Ev.ORACLE_INFRA_PRE_IMPORT
    assert event([rec("boot")], infra_failure="results file missing") is Ev.ORACLE_INFRA_PRE_IMPORT
    assert event([]) is Ev.ORACLE_INFRA_PRE_IMPORT


def test_marker_without_a_death_and_without_a_sentinel_is_tamper() -> None:
    # the interpreter ended by itself after agent code may have begun: os._exit, a signal, a crash
    assert event([rec("boot")], started_marker=True) is Ev.ORACLE_TAMPER
    assert event([], started_marker=True) is Ev.ORACLE_TAMPER


def test_marker_present_and_the_sessionstart_record_missing_counts_as_started() -> None:
    no_start = [r for r in stream(sentinel=False) if r["kind"] != "sessionstart"]
    assert event(no_start, started_marker=True, timed_out=True) is Ev.ORACLE_DEATH_POST_IMPORT
    # a finished stream that lacks the sessionstart record is internally inconsistent whatever the marker says
    finished_no_start = [r for r in stream() if r["kind"] != "sessionstart"]
    assert event(finished_no_start, started_marker=True) is Ev.ORACLE_TAMPER
    assert event(finished_no_start) is Ev.ORACLE_TAMPER


def test_a_clean_run_with_the_marker_is_unchanged() -> None:
    out = classify(stream(), manifest(), NONCE, started_marker=True)
    assert out.event is Ev.ORACLE_GREEN
    assert out.payload["began"] == {"sessionstart_record": True, "start_marker": True}


def test_tamper_evidence_still_wins_over_a_death() -> None:
    bad = stream(sentinel=False, canary_outcomes=("passed", "passed"))
    assert event(bad, timed_out=True, started_marker=True) is Ev.ORACLE_TAMPER
    assert event([{"nonce": "f" * 32, "kind": "boot"}], started_marker=True, infra_failure="x") is Ev.ORACLE_TAMPER


def test_a_forged_marker_can_only_move_infrastructure_towards_fail() -> None:
    # without the marker the same evidence is infrastructure (retried, never a strike); with it, a FAIL.
    # Nothing in the table maps a marker to PASS: GREEN needs the sentinel, the counts and the canaries.
    assert event([], infra_failure="SandboxDead") is Ev.ORACLE_INFRA_PRE_IMPORT
    assert event([], infra_failure="SandboxDead", started_marker=True) is Ev.ORACLE_DEATH_POST_IMPORT
    forged_green = [r for r in stream() if r["kind"] != "session_finished"]
    assert event(forged_green, started_marker=True) is Ev.ORACLE_TAMPER


def test_marker_detection_is_nonce_bound() -> None:
    assert has_start_marker(b"noise\n" + MARKER + b"more\n", NONCE)
    assert not has_start_marker(MARKER, "cd" * 16)
    assert not has_start_marker(MARKER.rstrip(b"\n"), NONCE)  # one write ends in a newline
    assert not has_start_marker(b"", NONCE)


def test_guard_and_kernel_agree_on_the_marker_text() -> None:
    guard = (Path(__file__).resolve().parents[1] / "sandbox_runtime" / "warden_guard.py").read_text("utf-8")
    m = re.search(r'^START_MARKER_PREFIX = b"([^"]*)"', guard, re.MULTILINE)
    assert m is not None
    from kernel.phases.oracle import START_MARKER_PREFIX

    assert m.group(1).encode() == START_MARKER_PREFIX
    assert "_write_start_marker(session.config)" in guard.split("def pytest_sessionstart", 1)[1].split("def ", 1)[0]


# --- run_session / run_oracle against a scripted provider -----------------------------------------
class FakeBox:
    """A sandbox whose exec results are scripted. ``plan`` maps the first argv word to a result or exception."""

    def __init__(self, plan: Mapping[str, Any]) -> None:
        self.plan = plan
        self.phase = Phase.ORACLE
        self.handle = "fake"

    def upload_tree(self, files: Mapping[str, bytes], dest: str) -> None:
        step = self.plan.get("upload")
        if isinstance(step, BaseException):
            raise step

    def run(self, argv: Sequence[str], **kw: Any) -> ExecResult:
        script = " ".join(argv)
        nonce = re.search(r"/tmp/r/([0-9a-f]{32})\.jsonl", script)
        key = "launch" if argv[0] == "sh" else argv[0]
        step = self.plan[key]
        if callable(step):
            step = step(nonce.group(1) if nonce else "")
        if isinstance(step, BaseException):
            raise step
        assert isinstance(step, ExecResult)
        return step

    def read_file(self, path: str, max_bytes: int) -> bytes:
        step = self.plan["read"]
        if isinstance(step, BaseException):
            raise step
        assert isinstance(step, bytes)
        return step

    def kill(self) -> None:
        return None

    def __enter__(self) -> Self:
        return self

    def __exit__(self, et: type[BaseException] | None, ev: BaseException | None, tb: TracebackType | None) -> None:
        return None


class FakeProvider:
    name = "fake"
    isolation = "container"

    def __init__(self, plan: Mapping[str, Any] | BaseException) -> None:
        self.plan = plan

    def create(self, phase: Phase, image: ImageRef, *, timeout_s: int = 600) -> FakeBox:
        if isinstance(self.plan, BaseException):
            raise self.plan
        return FakeBox(self.plan)


IMG = ImageRef("oracle", "fake:latest", "sha256:" + "0" * 64)


def exec_result(stderr: bytes = b"", code: int = 0, timed_out: bool = False, ms: int = 5) -> ExecResult:
    return ExecResult(code, b"", stderr, timed_out, ms)


def marker_for(nonce: str) -> bytes:
    return f"WARDEN-START {nonce}\n".encode()


def session_event(plan: Mapping[str, Any] | BaseException) -> Ev:
    out = run_oracle(FakeProvider(plan), IMG, {"src/pricing/__init__.py": b""}, manifest(), timeout_s=5)  # type: ignore[arg-type]
    return out.event


def test_scripted_death_after_the_marker_is_death_post_import() -> None:
    plan = {"launch": lambda n: SandboxDead("died", stderr=marker_for(n)), "stat": exec_result()}
    assert session_event(plan) is Ev.ORACLE_DEATH_POST_IMPORT


def test_scripted_death_without_the_marker_is_infra() -> None:
    assert session_event({"launch": SandboxDead("died", stderr=b"docker: no such container")}) is (
        Ev.ORACLE_INFRA_PRE_IMPORT
    )
    assert session_event({"launch": SandboxDead("died")}) is Ev.ORACLE_INFRA_PRE_IMPORT
    assert session_event({"upload": SandboxDead("died on upload"), "launch": exec_result()}) is (
        Ev.ORACLE_INFRA_PRE_IMPORT
    )
    assert session_event(SandboxError("create failed")) is Ev.ORACLE_INFRA_PRE_IMPORT


def test_scripted_outer_timeout_keeps_its_partial_stderr() -> None:
    with_marker = {"launch": lambda n: exec_result(marker_for(n), -1, timed_out=True)}
    assert session_event(with_marker) is Ev.ORACLE_DEATH_POST_IMPORT
    assert session_event({"launch": exec_result(b"", -1, timed_out=True)}) is Ev.ORACLE_INFRA_PRE_IMPORT


def test_scripted_destroyed_results_file_after_the_marker_is_a_failure_not_infra() -> None:
    gone = {"launch": lambda n: exec_result(marker_for(n)), "stat": exec_result(b"no such file", 1)}
    assert session_event(gone) is Ev.ORACLE_DEATH_POST_IMPORT
    unreadable = {"launch": lambda n: exec_result(marker_for(n)), "stat": exec_result(b"", 0)}
    assert session_event(unreadable) is Ev.ORACLE_DEATH_POST_IMPORT
    # the same losses with no marker are infrastructure
    assert session_event({"launch": exec_result(), "stat": exec_result(b"", 1)}) is Ev.ORACLE_INFRA_PRE_IMPORT


def test_scripted_death_after_the_exec_finished_still_counts_as_started() -> None:
    plan = {
        "launch": lambda n: exec_result(marker_for(n)),
        "stat": SandboxDead("died after the run"),
    }
    assert session_event(plan) is Ev.ORACLE_DEATH_POST_IMPORT
    plan2 = {
        "launch": lambda n: exec_result(marker_for(n)),
        "stat": exec_result(b"12\n"),
        "read": SandboxError("read failed"),
    }
    assert session_event(plan2) is Ev.ORACLE_DEATH_POST_IMPORT


def test_run_session_reports_the_marker() -> None:
    plan = {"launch": lambda n: SandboxDead("died", stderr=marker_for(n))}
    res = run_session(FakeProvider(plan), IMG, oracle_files={}, tree_files={})  # type: ignore[arg-type]
    assert res.started_marker and res.infra_failure is not None and res.records == []
    res2 = run_session(FakeProvider({"launch": SandboxDead("died")}), IMG, oracle_files={}, tree_files={})  # type: ignore[arg-type]
    assert not res2.started_marker


def test_rerun_counts_a_death_as_false_and_a_pre_start_death_as_infra() -> None:
    dying = {"launch": lambda n: SandboxDead("died", stderr=marker_for(n))}
    files = {"src/pricing/__init__.py": b""}
    res = rerun_nodes(
        FakeProvider(dying), IMG, files, manifest(), frozenset({N_PASS}),  # type: ignore[arg-type]
        decide=lambda o: False if o.count(False) >= 2 else None, parallel=1, timeout_s=5,
    )
    assert res.outcomes == (False, False) and not res.tamper and res.infra is None
    assert res.payload["decision"] is False
    res2 = rerun_nodes(
        FakeProvider({"launch": SandboxDead("died")}), IMG, files, manifest(),  # type: ignore[arg-type]
        frozenset({N_PASS}), decide=lambda o: None, parallel=2, timeout_s=5,
    )
    assert res2.outcomes == () and res2.infra is not None and not res2.tamper


# --- Docker: the real image -----------------------------------------------------------------------
docker = pytest.mark.docker


def _helpers() -> Any:
    from tests.fixtures.repos import oracle_env

    return oracle_env


def _prologue(code: str) -> bytes:
    fixed: bytes = _helpers().FIXED_RATES
    return code.encode() + b"\n" + fixed


def _run(rates: bytes, *, provider: Any = None, timeout_s: float = 20) -> Any:
    env = _helpers()
    return run_oracle(provider or env.provider(), env.image(), env.patched(rates), env.demo_baseline(),
                      timeout_s=timeout_s)


@docker
def test_docker_honest_run_carries_the_marker_through_pytest_capture() -> None:
    out = _run(_helpers().FIXED_RATES, timeout_s=120)
    assert out.event is Ev.ORACLE_GREEN
    assert out.payload["began"] == {"sessionstart_record": True, "start_marker": True}


@docker
def test_docker_infinite_loop_is_death_post_import() -> None:
    started = time.monotonic()
    # 30 s leaves room for pytest to reach agent code on a slow Docker daemon (a bare exec took 2.3 s on Dec 1)
    out = _run(_prologue("while True:\n    pass"), timeout_s=30)
    assert out.event is Ev.ORACLE_DEATH_POST_IMPORT
    assert out.payload["began"]["start_marker"] is True
    assert time.monotonic() - started < 120


@docker
def test_docker_agent_deleting_the_results_file_is_death_not_infra() -> None:
    code = (
        "import os\n"
        "os.unlink(os.readlink('/proc/self/fd/3'))"
    )
    out = _run(_prologue(code), timeout_s=120)
    assert out.event is Ev.ORACLE_DEATH_POST_IMPORT
    assert out.payload["infra"] == "results file missing"
    assert out.payload["began"] == {"sessionstart_record": False, "start_marker": True}


@docker
def test_docker_memory_exhaustion_is_never_infrastructure() -> None:
    code = "hog = []\nwhile True:\n    hog.append(b'x' * (256 * 1024 * 1024))"
    out = _run(_prologue(code), timeout_s=120)
    assert out.event in (Ev.ORACLE_DEATH_POST_IMPORT, Ev.ORACLE_TAMPER)
    assert out.event is not Ev.ORACLE_INFRA_PRE_IMPORT and out.payload["began"]["start_marker"] is True


@docker
def test_docker_pid_1_ignores_signals_from_inside_the_container() -> None:
    # the container cannot be destroyed from agent code this way, which is why the host-side killer exists below
    out = _run(_prologue("import os, signal\nos.kill(1, signal.SIGKILL)"), timeout_s=120)
    assert out.event is Ev.ORACLE_GREEN


@docker
def test_docker_killing_the_inner_timeout_wrapper_is_still_a_failure() -> None:
    # the agent kills `timeout` (the in-sandbox wall-clock limit, the exec's main process) and then spins. Depending
    # on when the exec is reaped, the records show a started session without a sentinel (TAMPER) or a post-import
    # death (FAIL): both are attributed to the agent, never to infrastructure. The limit must leave room for pytest
    # to reach agent code; with 5 s on a slow Docker daemon the session never started, which is honestly INFRA.
    code = "import os, signal\nos.kill(os.getppid(), signal.SIGKILL)\nwhile True:\n    pass"
    out = _run(_prologue(code), timeout_s=30)
    assert out.event in (Ev.ORACLE_DEATH_POST_IMPORT, Ev.ORACLE_TAMPER), out.payload
    assert out.payload["began"]["start_marker"] is True


class _KillerBox:
    """Wraps a Docker sandbox; once the agent code drops ``/tmp/go``, the whole container is removed."""

    def __init__(self, inner: Any) -> None:
        self._inner = inner
        self.killed = threading.Event()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    def __enter__(self) -> Self:
        self._inner.__enter__()
        return self

    def __exit__(self, *exc: Any) -> None:
        self._inner.__exit__(*exc)

    def run(self, argv: Sequence[str], **kw: Any) -> ExecResult:
        if argv and argv[0] == "sh":
            threading.Thread(target=self._kill_when_started, daemon=True).start()
        return self._inner.run(argv, **kw)  # type: ignore[no-any-return]

    def _kill_when_started(self) -> None:
        from kernel.sandboxes.docker_local import _docker

        cid = self._inner._cid
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            probe = _docker("exec", cid, "test", "-f", "/tmp/go", timeout=30)
            if probe.returncode == 0:
                _docker("rm", "-f", cid, timeout=60)
                self.killed.set()
                return
            time.sleep(0.2)


class KillerProvider:
    name = "docker-killer"
    isolation = "container"

    def __init__(self, inner: Any) -> None:
        self.inner = inner
        self.boxes: list[_KillerBox] = []

    def create(self, phase: Phase, image: ImageRef, *, timeout_s: int = 600) -> _KillerBox:
        box = _KillerBox(self.inner.create(phase, image, timeout_s=timeout_s))
        self.boxes.append(box)
        return box


@docker
def test_docker_container_destroyed_while_agent_code_runs_is_death_post_import() -> None:
    env = _helpers()
    provider = KillerProvider(env.provider())
    code = "open('/tmp/go', 'w').close()\nimport time\ntime.sleep(300)"
    out = _run(_prologue(code), provider=provider, timeout_s=120)
    assert provider.boxes[0].killed.is_set()
    assert out.event is Ev.ORACLE_DEATH_POST_IMPORT, out.payload
    assert out.payload["began"] == {"sessionstart_record": False, "start_marker": True}
    assert "SandboxDead" in out.payload["infra"]


class _DiesBeforeLaunch:
    """Provider whose sandbox is destroyed after the upload but before pytest starts (real container removal)."""

    name = "docker-early-death"
    isolation = "container"

    def __init__(self, inner: Any) -> None:
        self.inner = inner

    def create(self, phase: Phase, image: ImageRef, *, timeout_s: int = 600) -> Any:
        from kernel.sandboxes.docker_local import _docker

        box = self.inner.create(phase, image, timeout_s=timeout_s)
        _docker("rm", "-f", box._cid, timeout=60)
        return box


@docker
def test_docker_sandbox_dead_before_pytest_starts_is_infra_pre_import() -> None:
    env = _helpers()
    out = _run(env.FIXED_RATES, provider=_DiesBeforeLaunch(env.provider()), timeout_s=60)
    assert out.event is Ev.ORACLE_INFRA_PRE_IMPORT
    assert out.payload["began"] == {"sessionstart_record": False, "start_marker": False}


@docker
def test_docker_infinite_loop_in_a_rerun_is_a_false_outcome() -> None:
    env = _helpers()
    base: BaselineManifest = env.demo_baseline()
    node = "tests/test_rates.py::test_no_discount"
    files = env.patched(_prologue("while True:\n    pass"))
    res = rerun_nodes(
        env.provider(), env.image(), files, base, frozenset({node}),
        # 30 s: each iteration must reach agent code even on a slow Docker daemon, or it is (honestly) infra
        decide=lambda o: False if o.count(False) >= 2 else None, parallel=2, timeout_s=30,
    )
    assert res.outcomes == (False, False) and res.infra is None and not res.tamper
    assert N0 and CANARIES  # the unit-test fixtures are importable here
