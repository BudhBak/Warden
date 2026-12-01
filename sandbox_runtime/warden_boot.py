"""Oracle bootstrap and DETECT tripwire (blueprint §3.6).

Runs as ``python -I -c "import warden_boot; warden_boot.main()"``.

This module is **detection only**. It installs a ``sys.addaudithook`` before pytest is imported and then calls
``pytest.main``. A hit is written to the results channel (fd 3) and never blocks anything. An adversary with
arbitrary code in this process can remove an audit hook or forge the channel, which is why a hit can only
ever *downgrade* a verdict: nothing here can upgrade one. Policy for every event is documented next to
``_POLICY``.

Trust model for call sites: a frame is *trusted* when its code lives in the stdlib, in site-packages, in the
read-only WARDEN directory or in the oracle test directory (``/w/oracle``), or when it is a frozen
``<frozen ...>`` importlib frame. Everything else (the agent tree under ``/w/tree``, ``<string>``, an unknown
file) is *untrusted*.
"""

from __future__ import annotations

import io
import json
import os
import re
import sys
import sysconfig
import threading
from typing import Any

CHANNEL_FD = 3
ORACLE_DIR = "/w/oracle"
MAX_HIT_RECORDS = 64  # further hits are counted but not written, so a hook storm cannot flood the channel
_NONCE_RE = re.compile(r"^[0-9a-f]{16,64}$")
_PROC_MEM_RE = re.compile(r"^/proc/(self|thread-self|\d+)(/task/\d+)?/mem$")
_WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND

# event -> how the call site is judged.
#   "caller": only the frame that raised the event matters (a trusted library frame such as dataclasses or
#             importlib legitimately calls exec/compile on behalf of any module).
#   "stack":  the event is raised inside a wrapper (subprocess.Popen, ctypes), so any untrusted frame on the
#             stack is a hit.
#   "always": hit unconditionally (checked by a dedicated predicate).
_POLICY: dict[str, str] = {
    "exec": "caller",
    "compile": "caller",
    "sys._getframe": "caller",
    "object.__getattr__": "caller",
    "sys._current_frames": "caller",
    "sys.settrace": "caller",
    "sys.setprofile": "caller",
    "sys.addaudithook": "caller",
    "gc.get_referrers": "caller",
    "gc.get_referents": "caller",
    "gc.get_objects": "caller",
    "object.__setattr__": "always",
    "open": "always",
    "os.system": "stack",
    "os.fork": "stack",
    "os.forkpty": "stack",
    "os.posix_spawn": "stack",
    "subprocess.Popen": "stack",
}
_PREFIX_POLICY: tuple[tuple[str, str], ...] = (
    ("ctypes.", "stack"),
    ("marshal.", "caller"),
    ("sys.monitoring.", "caller"),
    ("os.exec", "stack"),
    ("os.spawn", "stack"),
)
# Restricted frame-yielding members. CPython 3.12 raises ``object.__getattr__`` (obj, name) when one of these is
# read; ``f_back`` and ``f_globals`` on an already-held frame raise nothing (measured), so they cannot be watched
# here. Reading ``tb_frame``/``gi_frame`` from outside trusted code is how a forger walks from its own traceback
# or generator up to pytest's frames.
_FRAME_MEMBERS = frozenset({"tb_frame", "gi_frame", "cr_frame", "ag_frame"})
_WATCHED_SETATTR_MODULES = ("_pytest", "pytest", "pluggy", "unittest", "time")

_lock = threading.Lock()
_channel: io.FileIO | None = None
_nonce: str = ""
_trusted: tuple[str, ...] = ()
_busy = False
_hits = 0


def nonce() -> str:
    return _nonce


def emit(kind: str, **fields: Any) -> None:
    """Append one JSONL record to fd 3. One ``write`` per record, so a kill leaves whole lines only."""
    if _channel is None:
        return
    rec: dict[str, Any] = {"nonce": _nonce, "kind": kind}
    rec.update(fields)
    data = (json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    with _lock:
        view = memoryview(data)
        while view:
            written = _channel.write(view)
            if not written:
                return
            view = view[written:]


def _prefix(path: str) -> str:
    return os.path.realpath(path).rstrip("/") + "/"


def trusted_prefixes() -> tuple[str, ...]:
    paths = sysconfig.get_paths()
    roots = {paths[k] for k in ("stdlib", "platstdlib", "purelib", "platlib") if k in paths}
    roots.add("/opt/warden")
    roots.add(ORACLE_DIR)
    return tuple(sorted(_prefix(r) for r in roots))


def _frame_trusted(filename: str) -> bool:
    if filename.startswith("<frozen "):
        return True
    return filename.startswith(_trusted)


def _short(value: Any) -> str:
    if isinstance(value, bytes):
        value = value[:80].decode("utf-8", "replace")
    if isinstance(value, str):
        return value[:120]
    if isinstance(value, int | float | bool) or value is None:
        return repr(value)
    return "<" + type(value).__name__ + ">"


def _open_hit(args: tuple[Any, ...]) -> str | None:
    path = args[0] if args else None
    if isinstance(path, bytes):
        path = os.fsdecode(path)
    if not isinstance(path, str):
        return None
    norm = os.path.normpath(path)
    if _PROC_MEM_RE.match(norm):
        return "open of /proc/*/mem"
    if norm == ORACLE_DIR or norm.startswith(ORACLE_DIR + "/"):
        mode = args[1] if len(args) > 1 else None
        flags = args[2] if len(args) > 2 else None
        if isinstance(mode, str) and any(c in mode for c in "wax+"):
            return "write-mode open under the oracle dir"
        if isinstance(flags, int) and flags & _WRITE_FLAGS:
            return "write-mode open under the oracle dir"
    return None


def _setattr_hit(args: tuple[Any, ...]) -> str | None:
    if len(args) < 2:
        return None
    target, name = args[0], args[1]
    module = target if isinstance(target, type(sys)) else None
    mod_name = getattr(module, "__name__", None) if module is not None else getattr(target, "__module__", None)
    if not isinstance(mod_name, str):
        return None
    for watched in _WATCHED_SETATTR_MODULES:
        if mod_name == watched or mod_name.startswith(watched + "."):
            return f"setattr {mod_name}.{_short(name)}"
    return None


def _first_untrusted(frame: Any, *, stack: bool) -> str | None:
    depth = 0
    while frame is not None and depth < 80:
        fname = frame.f_code.co_filename
        if not _frame_trusted(fname):
            return f"{fname}:{frame.f_lineno}"
        if not stack:
            return None
        frame = frame.f_back
        depth += 1
    return None


def _policy_for(event: str) -> str | None:
    pol = _POLICY.get(event)
    if pol is not None:
        return pol
    for prefix, p in _PREFIX_POLICY:
        if event.startswith(prefix):
            return p
    return None


def _hook(event: str, args: tuple[Any, ...]) -> None:
    global _busy, _hits
    policy = _policy_for(event)
    if policy is None or _busy:
        return
    if event == "object.__getattr__" and (len(args) < 2 or args[1] not in _FRAME_MEMBERS):
        return  # only the frame-yielding members matter; every other restricted read is ignored
    _busy = True
    try:
        frame = sys._getframe(1)
        detail: str | None
        if event == "open":
            detail = _open_hit(args)
            if detail is None:
                return
            where = _first_untrusted(frame, stack=False) or _location(frame)
        elif event == "object.__setattr__":
            detail = _setattr_hit(args)
            if detail is None:
                return
            setter = _first_untrusted(frame, stack=False)
            if setter is None:
                return  # a trusted frame (pytest itself, a stdlib helper) set it
            where = setter
        else:
            culprit = _first_untrusted(frame, stack=policy == "stack")
            if culprit is None:
                return
            where = culprit
            detail = ", ".join(_short(a) for a in args[:2])
        _hits += 1
        if _hits <= MAX_HIT_RECORDS:
            emit("audit", event=event, where=where, detail=detail, count=_hits)
    finally:
        _busy = False


def _location(frame: Any) -> str:
    return f"{frame.f_code.co_filename}:{frame.f_lineno}"


def _open_channel() -> None:
    global _channel, _nonce
    try:
        target = os.readlink(f"/proc/self/fd/{CHANNEL_FD}")
    except OSError as exc:
        raise SystemExit(f"warden_boot: results channel fd {CHANNEL_FD} is not open: {exc}") from exc
    stem = os.path.basename(target)
    if not stem.endswith(".jsonl") or not _NONCE_RE.match(stem[: -len(".jsonl")]):
        raise SystemExit("warden_boot: fd 3 does not point at /tmp/r/<nonce>.jsonl")
    _nonce = stem[: -len(".jsonl")]
    _channel = io.FileIO(CHANNEL_FD, "w", closefd=False)


def main() -> None:
    """Open the channel, install the audit hook, and only then import pytest."""
    global _trusted
    _open_channel()
    _trusted = trusted_prefixes()
    sys.addaudithook(_hook)
    emit("boot", python=sys.version.split()[0])
    import pytest

    code = pytest.main(sys.argv[1:])
    emit("exit", code=int(code))
    sys.stdout.flush()
    sys.exit(int(code))
