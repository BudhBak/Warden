"""E2B backend: one fresh Firecracker microVM per phase (X3).

* Every sandbox is created with ``secure=True``, so envd requires the per-sandbox access token.
* Phase A gets egress to the package index only. Every other phase has ``allow_internet_access=False``.
* Uploaded trees are chowned to root and made read-only before any agent code runs as ``user``.
* A timeout or a dead sandbox kills the VM. The caller decides attribution (§3.7.3, FSM rows 14/15).
"""

from __future__ import annotations

import os
import posixpath
import secrets
import shlex
import time
from collections.abc import Mapping, Sequence
from types import TracebackType
from typing import Any, Self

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

PACKAGE_INDEX_HOSTS = ("pypi.org", "files.pythonhosted.org")
SANDBOX_USER = "user"
_SALT = secrets.token_bytes(16)


def _load_sdk() -> Any:
    try:
        import e2b
    except ImportError as exc:  # pragma: no cover - dependency is pinned in pyproject
        raise SandboxError("the e2b SDK is not installed") from exc
    return e2b


class E2BSandbox:
    def __init__(self, sdk_sandbox: Any, phase: Phase, image: ImageRef, sdk: Any) -> None:
        self._sbx = sdk_sandbox
        self._sdk = sdk
        self.phase = phase
        self.image = image
        self._dead = False

    def __repr__(self) -> str:
        return f"E2BSandbox(phase={self.phase.value}, handle={self.handle})"

    @property
    def handle(self) -> str:
        return redact_id(str(self._sbx.sandbox_id), _SALT)

    def _ensure_alive(self) -> None:
        if self._dead:
            raise SandboxDead(f"sandbox {self.handle} is dead")

    def _root(self, cmd: str, timeout_s: float = 60.0) -> None:
        try:
            self._sbx.commands.run(cmd, user="root", timeout=timeout_s)
        except self._sdk.CommandExitException as exc:
            raise SandboxError(f"root setup command failed (exit {exc.exit_code})") from exc
        except self._sdk.TimeoutException as exc:
            self.kill()
            raise SandboxDead("root setup command timed out") from exc
        except self._sdk.SandboxException as exc:
            raise SandboxError(f"sandbox error during setup: {type(exc).__name__}") from exc

    def upload_tree(self, files: Mapping[str, bytes], dest: str) -> None:
        self._ensure_alive()
        validate_dest(dest)
        entries = []
        for rel, data in sorted(files.items()):
            validate_tree_path(rel)
            entries.append({"path": posixpath.join(dest, rel), "data": data})
        self._root(f"mkdir -p {shlex.quote(dest)}")
        try:
            if entries:
                self._sbx.files.write_files(entries, user="root")
        except self._sdk.SandboxException as exc:
            raise SandboxError(f"upload failed: {type(exc).__name__}") from exc
        # Read-only to the agent user: root-owned, no write bits anywhere in the tree.
        self._root(f"chown -R root:root {shlex.quote(dest)} && chmod -R a-w,a+rX {shlex.quote(dest)}")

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
        cmd = shlex.join(argv)
        if stdin is not None:
            spool = f"/tmp/.warden-stdin-{secrets.token_hex(8)}"  # noqa: S108 -- inside the VM
            try:
                self._sbx.files.write(spool, stdin, user=SANDBOX_USER)
            except self._sdk.SandboxException as exc:
                raise SandboxError(f"stdin spool failed: {type(exc).__name__}") from exc
            cmd = f"{cmd} < {shlex.quote(spool)}"
        start = time.monotonic()
        out: bytes
        err: bytes
        code: int
        try:
            res = self._sbx.commands.run(
                cmd, envs=dict(env or {}), user=SANDBOX_USER, cwd=cwd, timeout=timeout_s
            )
            out, err, code = res.stdout.encode(), res.stderr.encode(), int(res.exit_code)
        except self._sdk.CommandExitException as exc:
            out, err, code = str(exc.stdout).encode(), str(exc.stderr).encode(), int(exc.exit_code)
        except self._sdk.TimeoutException:
            self.kill()
            return ExecResult(-1, b"", b"", True, int((time.monotonic() - start) * 1000))
        except self._sdk.SandboxException as exc:
            self.kill()
            raise SandboxDead(f"sandbox died during command: {type(exc).__name__}") from exc
        truncated = len(out) > max_output or len(err) > max_output
        return ExecResult(
            code, out[:max_output], err[:max_output], False, int((time.monotonic() - start) * 1000), truncated
        )

    def read_file(self, path: str, max_bytes: int) -> bytes:
        self._ensure_alive()
        try:
            data = self._sbx.files.read(path, format="bytes", user=SANDBOX_USER)
        except self._sdk.SandboxException as exc:
            raise SandboxError(f"read failed: {type(exc).__name__}") from exc
        blob = bytes(data)
        if len(blob) > max_bytes:
            raise SandboxError(f"{path} exceeds {max_bytes} bytes")
        return blob

    def kill(self) -> None:
        if self._dead:
            return
        self._dead = True
        try:
            self._sbx.kill()
        except self._sdk.SandboxException:
            pass  # already gone; killing is idempotent

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self, et: type[BaseException] | None, ev: BaseException | None, tb: TracebackType | None
    ) -> None:
        self.kill()


class E2BProvider:
    name = "e2b"
    isolation = "firecracker-vm"

    def __init__(self, api_key: str | None = None) -> None:
        self._api_key = api_key or os.environ.get("E2B_API_KEY", "")
        if not self._api_key:
            raise SandboxError("E2B_API_KEY is not set")
        self._sdk = _load_sdk()

    def create(self, phase: Phase, image: ImageRef, *, timeout_s: int = 600) -> E2BSandbox:
        kwargs: dict[str, Any] = {
            "template": image.reference,
            "timeout": timeout_s,
            "secure": True,
            "metadata": {"warden_phase": phase.value, "warden_role": image.role},
            "api_key": self._api_key,
        }
        if phase in INTERNET_PHASES:
            kwargs["allow_internet_access"] = True
            kwargs["network"] = {"allow_out": list(PACKAGE_INDEX_HOSTS)}
        else:
            kwargs["allow_internet_access"] = False
        try:
            sbx = self._sdk.Sandbox.create(**kwargs)
        except self._sdk.SandboxException as exc:
            raise SandboxError(f"sandbox create failed: {type(exc).__name__}") from exc
        box = E2BSandbox(sbx, phase, image, self._sdk)
        try:
            info = sbx.get_info()
            observed = f"e2b:{info.template_id}@{getattr(info, 'build_id', None) or 'unversioned'}"
            if image.digest.startswith("e2b:") and image.digest.split("@")[0] != observed.split("@")[0]:
                raise SandboxError(f"template mismatch: pinned {image.digest}, observed {observed}")
            if info.allow_internet_access and phase not in INTERNET_PHASES:
                raise SandboxError("sandbox reports internet access in a no-network phase")
        except BaseException:
            box.kill()
            raise
        return box
