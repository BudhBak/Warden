"""Local Docker backend for development and CI. It enforces the same contract as E2B, with container
isolation instead of a VM.

Certificates record ``isolation = "container"`` for runs on this backend, and ``warden verify
--require exact`` refuses them: assumption A1 (VM isolation) does not hold for containers.

Each sandbox is a fresh container started with:
  --network none (every phase; A gets the default bridge only with WARDEN_DOCKER_PATCH_EGRESS=1)
  --read-only rootfs, tmpfs /tmp (noexec, nosuid), --cap-drop ALL, no-new-privileges, pids/memory caps (no swap),
  the uid 1000 sandbox user, and a host staging dir bind-mounted read-only at /w.

Command output is drained in fixed-size chunks and only the first ``max_output`` bytes (+1, to detect truncation)
are kept, so agent code that floods stdout/stderr cannot grow the kernel process's memory.
"""

from __future__ import annotations

import os
import posixpath
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from types import TracebackType
from typing import IO, Self

from kernel.sandboxes.base import (
    INTERNET_PHASES,
    WORK_ROOT,
    ExecResult,
    ImageRef,
    Phase,
    SandboxDead,
    SandboxError,
    redact_id,
    validate_dest,
    validate_tree_path,
)

_SALT = secrets.token_bytes(16)
SANDBOX_UID = "1000:1000"


def _docker(*args: str, timeout: float = 120.0, stdin: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
    try:
        return subprocess.run(
            ["docker", *args], input=stdin, capture_output=True, timeout=timeout, check=False
        )
    except FileNotFoundError as exc:
        raise SandboxError("docker CLI not found") from exc
    except subprocess.TimeoutExpired as exc:
        raise SandboxError(f"docker {args[0]} timed out") from exc


_CHUNK = 64 * 1024


def _drain(stream: IO[bytes], cap: int, sink: bytearray) -> None:
    """Read ``stream`` to EOF, keeping at most ``cap`` bytes; the rest is read and discarded so the writer never
    blocks on a full pipe (which would turn an output flood into a hang instead of a timeout)."""
    try:
        while chunk := stream.read(_CHUNK):
            room = cap - len(sink)
            if room > 0:
                sink += chunk[:room]
    except (OSError, ValueError):
        pass  # the pipe was closed under us (kill): what was read so far stands


def _feed(stream: IO[bytes], data: bytes) -> None:
    try:
        stream.write(data)
    except (BrokenPipeError, OSError, ValueError):
        pass  # the child exited without reading all of stdin
    finally:
        try:
            stream.close()
        except OSError:
            pass


def bounded_communicate(proc: subprocess.Popen[bytes], stdin: bytes | None, timeout_s: float,
                        cap: int) -> tuple[bytes, bytes, bool]:
    """Like ``Popen.communicate`` but memory-bounded: returns (stdout[:cap], stderr[:cap], timed_out). Each stream
    keeps ``cap`` bytes; callers pass ``max_output + 1`` so a flood is still detectable as truncation."""
    out, err = bytearray(), bytearray()
    assert proc.stdout is not None and proc.stderr is not None
    threads = [threading.Thread(target=_drain, args=(proc.stdout, cap, out), daemon=True),
               threading.Thread(target=_drain, args=(proc.stderr, cap, err), daemon=True)]
    if stdin is not None and proc.stdin is not None:
        threads.append(threading.Thread(target=_feed, args=(proc.stdin, stdin), daemon=True))
    for t in threads:
        t.start()
    timed_out = False
    try:
        proc.wait(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        timed_out = True
        proc.kill()
        proc.wait()
    for t in threads[:2]:
        t.join(timeout=10)
    return bytes(out), bytes(err), timed_out


class DockerSandbox:
    def __init__(self, cid: str, stage: Path, phase: Phase, image: ImageRef) -> None:
        self._cid = cid
        self._stage = stage
        self.phase = phase
        self.image = image
        self._dead = False

    @property
    def container_id(self) -> str:
        return self._cid

    def __repr__(self) -> str:
        return f"DockerSandbox(phase={self.phase.value}, handle={self.handle})"

    @property
    def handle(self) -> str:
        return redact_id(self._cid, _SALT)

    def _ensure_alive(self) -> None:
        if self._dead:
            raise SandboxDead(f"sandbox {self.handle} is dead")

    def upload_tree(self, files: Mapping[str, bytes], dest: str) -> None:
        self._ensure_alive()
        validate_dest(dest)
        base = self._stage / Path(posixpath.relpath(dest, WORK_ROOT))
        for rel, data in files.items():
            validate_tree_path(rel)
            target = (base / Path(*rel.split("/"))).resolve()
            if self._stage.resolve() not in target.parents:
                raise ValueError(f"path escapes stage: {rel!r}")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        # The bind mount is read-only inside the container, so the sandbox user cannot modify the tree.

    def run(
        self,
        argv: Sequence[str],
        *,
        env: Mapping[str, str] | None = None,
        cwd: str = WORK_ROOT,
        timeout_s: float = 60.0,
        stdin: bytes | None = None,
        max_output: int = 4 * 1024 * 1024,
    ) -> ExecResult:
        self._ensure_alive()
        if not argv:
            raise ValueError("empty argv")
        cmd = ["docker", "exec", "-u", SANDBOX_UID, "-w", cwd]
        if stdin is not None:
            cmd.append("-i")
        for k, v in (env or {}).items():
            cmd += ["-e", f"{k}={v}"]
        cmd += [self._cid, *argv]
        start = time.monotonic()
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        out, err, timed_out = bounded_communicate(proc, stdin, timeout_s, max_output + 1)
        if timed_out:
            # what the CLI already relayed survives the kill
            self.kill()  # a timeout kills the whole sandbox, so no process can linger
            return ExecResult(
                -1, out[:max_output], err[:max_output], True, int((time.monotonic() - start) * 1000),
                len(out) > max_output or len(err) > max_output,
            )
        if not self._is_running():
            self._dead = True
            raise SandboxDead("container died during command", stdout=out[:max_output], stderr=err[:max_output])
        truncated = len(out) > max_output or len(err) > max_output
        return ExecResult(
            int(proc.returncode),
            out[:max_output],
            err[:max_output],
            False,
            int((time.monotonic() - start) * 1000),
            truncated,
        )

    def _is_running(self) -> bool:
        res = _docker("inspect", "-f", "{{.State.Running}}", self._cid, timeout=30)
        return res.returncode == 0 and res.stdout.strip() == b"true"

    def read_file(self, path: str, max_bytes: int) -> bytes:
        self._ensure_alive()
        res = _docker("exec", "-u", SANDBOX_UID, self._cid, "head", "-c", str(max_bytes + 1), path, timeout=60)
        if res.returncode != 0:
            raise SandboxError(f"read failed for {path}")
        if len(res.stdout) > max_bytes:
            raise SandboxError(f"{path} exceeds {max_bytes} bytes")
        return res.stdout

    def kill(self) -> None:
        if not self._dead:
            self._dead = True
        _docker("rm", "-f", self._cid, timeout=60)
        shutil.rmtree(self._stage, ignore_errors=True)

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self, et: type[BaseException] | None, ev: BaseException | None, tb: TracebackType | None
    ) -> None:
        self.kill()


class DockerProvider:
    name = "docker"
    isolation = "container"

    def __init__(self, stage_root: str | None = None, *, patch_egress: bool | None = None) -> None:
        """``patch_egress``: give sandbox A Docker's default bridge network. Off by default (M4 finding): Docker
        has no per-host egress allowlist, so a bridged container reaches every host port, including the
        kernel's own Postgres (measured: ``host.docker.internal:54329`` and ``172.17.0.1:54329`` were open).
        E2B keeps A's package-index-only allowlist; under Docker, A runs with ``--network none`` unless
        ``WARDEN_DOCKER_PATCH_EGRESS=1`` explicitly accepts that exposure."""
        if patch_egress is None:
            patch_egress = os.environ.get("WARDEN_DOCKER_PATCH_EGRESS") == "1"
        self.patch_egress = patch_egress
        self._stage_root = stage_root or os.environ.get("WARDEN_DOCKER_STAGE") or tempfile.gettempdir()
        if _docker("version", "--format", "{{.Server.Version}}", timeout=30).returncode != 0:
            raise SandboxError("docker daemon is not reachable")

    def observed_digest(self, reference: str) -> str:
        res = _docker("image", "inspect", "--format", "{{.Id}}", reference, timeout=30)
        if res.returncode != 0:
            raise SandboxError(f"image {reference!r} is not present locally")
        return res.stdout.decode().strip()

    def sweep_pool(self, older_than_s: float, *, now: float | None = None) -> list[str]:
        """Remove pool containers (``warden.pool=<born epoch s>``) older than ``older_than_s``, from any process.

        A pool never hands out a slot older than its ``max_age_s``, so such a container is garbage whoever made
        it (typically a pool whose process was hard-killed: its ``atexit`` close never ran). Returns removed ids.
        """
        res = _docker("ps", "--filter", "label=warden.pool", "--format", '{{.ID}} {{.Label "warden.pool"}}',
                      timeout=30)
        if res.returncode != 0:
            return []
        cutoff = (time.time() if now is None else now) - older_than_s
        stale: list[str] = []
        for line in res.stdout.decode(errors="replace").splitlines():
            cid, _, born = line.partition(" ")
            try:
                if float(born) < cutoff:
                    stale.append(cid)
            except ValueError:
                stale.append(cid)  # a malformed label is not one of ours to keep
        if stale:
            _docker("rm", "-f", *stale, timeout=60)
        return stale

    def create(self, phase: Phase, image: ImageRef, *, timeout_s: int = 600,
               labels: Mapping[str, str] | None = None) -> DockerSandbox:
        observed = self.observed_digest(image.reference)
        if observed != image.digest:
            raise SandboxError(f"image digest mismatch: pinned {image.digest}, observed {observed}")
        stage = Path(tempfile.mkdtemp(prefix="warden-stage-", dir=self._stage_root))
        args = [
            "run", "-d", "--rm",
            "--read-only",
            "--tmpfs", "/tmp:rw,noexec,nosuid,size=256m",  # noqa: S108 -- container path
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "--pids-limit", "256",
            "--memory", "1g",
            "--memory-swap", "1g",  # equal to --memory: no swap on top of the cap
            "--user", SANDBOX_UID,
            "-v", f"{stage}:{WORK_ROOT}:ro",
            "--label", f"warden.phase={phase.value}",
        ]
        for k, v in sorted((labels or {}).items()):
            args += ["--label", f"{k}={v}"]
        if phase not in INTERNET_PHASES or not self.patch_egress:
            args += ["--network", "none"]
        args += ["--stop-timeout", "1", image.reference, "sleep", str(timeout_s)]
        res = _docker(*args, timeout=120)
        if res.returncode != 0:
            shutil.rmtree(stage, ignore_errors=True)
            raise SandboxError(f"container create failed: {res.stderr.decode(errors='replace')[:200]}")
        cid = res.stdout.decode().strip()
        return DockerSandbox(cid, stage, phase, image)
