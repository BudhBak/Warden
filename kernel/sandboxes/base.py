"""Sandbox contract shared by the E2B backend (production) and the local Docker backend (dev/CI).

Invariants enforced here rather than left to each backend (blueprint §3.1, X3):

* ``create`` always returns a *fresh* sandbox. There is no API for reusing one across phases.
* Network: only phase A (PATCH) may have egress, and only to the package index. Every other phase is
  created with internet access disabled.
* Sandbox identifiers are never rendered: ``repr``/``str`` omit them, and evidence carries only a
  salted digest.
"""

from __future__ import annotations

import hashlib
import posixpath
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from types import TracebackType
from typing import Protocol, Self


class Phase(StrEnum):
    PATCH = "A"
    BASELINE = "B0"
    ORACLE = "B"
    SPECIFICITY = "S"
    SUT = "B_PRIME"
    WITNESS = "C"


INTERNET_PHASES: frozenset[Phase] = frozenset({Phase.PATCH})
WORK_ROOT = "/w"  # every uploaded tree lives under here, read-only to the sandbox user


class SandboxError(Exception):
    """Infrastructure failure talking to the sandbox provider (not attributable to agent code)."""


class SandboxDead(SandboxError):
    """The sandbox was killed (timeout, OOM, provider death). Attribution is decided by the caller.

    ``stdout`` / ``stderr`` carry whatever the command wrote before the sandbox went away (head of the stream,
    possibly empty). The kernel holds these outside the sandbox, so unlike the results file in the sandbox's tmpfs
    they survive its death: the oracle reads its "agent code began" marker from ``stderr`` (§3.7.3, D10).
    """

    def __init__(self, message: str = "", *, stdout: bytes = b"", stderr: bytes = b"") -> None:
        super().__init__(message)
        self.stdout = stdout
        self.stderr = stderr


@dataclass(frozen=True)
class ExecResult:
    exit_code: int
    stdout: bytes
    stderr: bytes
    timed_out: bool
    duration_ms: int
    truncated: bool = False


@dataclass(frozen=True)
class ImageRef:
    """A pinned sandbox image. ``digest`` is recorded in every certificate (A3)."""

    role: str  # "oracle" | "witness" | "patcher"
    reference: str  # docker image ref or E2B template id
    digest: str  # "sha256:..." (docker) or "e2b:<template_id>@<build_id>"


def validate_tree_path(path: str) -> str:
    """Reject any path that could escape the upload root. Raises ``ValueError``."""
    if not path or path.startswith("/") or "\\" in path or "\x00" in path:
        raise ValueError(f"unsafe path {path!r}")
    if unicodedata.normalize("NFC", path) != path:
        raise ValueError(f"non-NFC path {path!r}")
    parts = path.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise ValueError(f"unsafe path {path!r}")
    return path


def validate_dest(dest: str) -> str:
    norm = posixpath.normpath(dest)
    if norm != dest or not (dest == WORK_ROOT or dest.startswith(WORK_ROOT + "/")):
        raise ValueError(f"upload destination must be under {WORK_ROOT}: {dest!r}")
    return dest


def redact_id(sandbox_id: str, salt: bytes) -> str:
    """Evidence-safe handle for a sandbox: never the raw id."""
    return hashlib.sha256(salt + sandbox_id.encode()).hexdigest()[:16]


class Sandbox(Protocol):
    phase: Phase
    image: ImageRef

    def upload_tree(self, files: Mapping[str, bytes], dest: str) -> None:
        """Write ``files`` under ``dest`` (which must be inside WORK_ROOT). The sandbox user can read
        but not modify the tree."""
        ...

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
        """Run ``argv`` as the unprivileged sandbox user. A timeout kills the sandbox.

        Output is streamed to the kernel as it is produced, so a timeout (``ExecResult.timed_out``, with the
        partial output) or a dead sandbox (``SandboxDead.stdout/stderr``) never loses what was already written.
        At most ``max_output`` bytes per stream are kept (the head).
        """
        ...

    def read_file(self, path: str, max_bytes: int) -> bytes:
        """Read a file produced inside the sandbox, capped at ``max_bytes`` (larger raises)."""
        ...

    def kill(self) -> None: ...

    @property
    def handle(self) -> str:
        """Redacted id suitable for events and evidence."""
        ...

    def __enter__(self) -> Self: ...

    def __exit__(
        self, et: type[BaseException] | None, ev: BaseException | None, tb: TracebackType | None
    ) -> None: ...


class SandboxProvider(Protocol):
    name: str
    isolation: str  # "firecracker-vm" | "container"

    def create(self, phase: Phase, image: ImageRef, *, timeout_s: int = 600) -> Sandbox:
        """Always a fresh sandbox (X3). Internet access only for INTERNET_PHASES."""
        ...
