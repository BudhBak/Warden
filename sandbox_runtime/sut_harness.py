"""B′ harness (blueprint §3.7.2 step 3). It runs inside a fresh VM next to the assembled agent tree.

Usage: ``python -I -B harness.py <inputs.json> <module:function> <source_root> [per_call_timeout_ms]``

The harness is *untrusted by position*. Agent code shares its address space and can rewrite anything
here, so nothing it emits is trusted. The kernel strict-parses every byte (witness_runtime.strictjson)
and C evaluates the predicates. What this file *does* guarantee for honest code:

* results go to a file descriptor saved **before** agent code is imported, and fd 1 is pointed at
  stderr, so ``print`` in agent code cannot corrupt the record stream;
* serialisation is by **exact type**: ``bool``, ``int``, ``str``, ``float``, ``Decimal``, ``list``,
  ``tuple``, ``dict`` and ``None``. Subclasses and sentinel objects (``unittest.mock.ANY``, ``__eq__``
  tricks) are reported as ``NON_JSON_OUTPUT`` and never stringified;
* floats and Decimals travel as tagged strings (``{"$f": repr}``, ``{"$d": str}``); NaN/±Inf are
  NON_JSON_OUTPUT;
* each call has a wall-clock timeout (SIGALRM). A timeout is recorded as ``TIMEOUT``.
"""

from __future__ import annotations

import importlib
import json
import os
import signal
import sys
from decimal import Decimal
from typing import Any

MAX_DEPTH = 64
MAX_VALUE_BYTES = 65_536
MAX_SAFE_INT = 2**53 - 1
IMPORT_TIMEOUT_S = 10.0  # cold-VM import of the agent package (and its stdlib deps) gets its own budget
KNOWN_EXC = (
    "ValueError", "TypeError", "KeyError", "IndexError", "ZeroDivisionError", "ArithmeticError",
    "OverflowError", "AttributeError", "RuntimeError", "NotImplementedError", "AssertionError",
    "LookupError", "RecursionError",
)


class NonJSON(Exception):
    pass


class _Timeout(BaseException):
    pass


def encode(v: Any, depth: int = 0) -> Any:
    if depth > MAX_DEPTH:
        raise NonJSON("depth")
    t = type(v)
    if v is None or t is bool or t is str:
        if t is str and any(0xD800 <= ord(c) <= 0xDFFF for c in v):
            raise NonJSON("surrogate")
        return v
    if t is int:
        return v if -MAX_SAFE_INT <= v <= MAX_SAFE_INT else {"$d": str(v)}
    if t is float:
        if v != v or v in (float("inf"), float("-inf")):
            raise NonJSON("non-finite float")
        return {"$f": repr(v)}
    if t is Decimal:
        if not v.is_finite():
            raise NonJSON("non-finite decimal")
        return {"$d": str(v)}
    if t is list or t is tuple:
        return [encode(x, depth + 1) for x in v]
    if t is dict:
        out = {}
        for k, x in v.items():
            if type(k) is not str or k.startswith("$"):
                raise NonJSON("bad key")
            out[k] = encode(x, depth + 1)
        return out
    raise NonJSON(f"type {t.__name__}")


def decode(v: Any) -> Any:
    if isinstance(v, list):
        return [decode(x) for x in v]
    if isinstance(v, dict):
        if len(v) == 1 and "$f" in v:
            return float(v["$f"])
        if len(v) == 1 and "$d" in v:
            return Decimal(v["$d"])
        return {k: decode(x) for k, x in v.items()}
    return v


def _exc_name(exc: BaseException) -> str:
    for cls in type(exc).__mro__:
        if cls.__module__ == "builtins" and cls.__name__ in KNOWN_EXC:
            return cls.__name__
    return "OTHER"


def _on_alarm(_signum: int, _frame: object) -> None:
    raise _Timeout()


def main(argv: list[str]) -> int:
    inputs_path, target, source_root = argv[1], argv[2], argv[3]
    timeout_s = int(argv[4]) / 1000 if len(argv) > 4 else 2.0
    out_fd = os.dup(1)
    os.dup2(2, 1)  # agent prints go to stderr from here on
    out = os.fdopen(out_fd, "w", encoding="utf-8", newline="\n")
    with open(inputs_path, "rb") as fh:
        inputs = json.loads(fh.read().decode("utf-8"))
    signal.signal(signal.SIGALRM, _on_alarm)
    # Agent code is imported only now, after the record channel is secured.
    sys.path.insert(0, source_root)
    mod_name, _, fn_name = target.partition(":")
    fn = None
    import_error = "OTHER"
    try:
        signal.setitimer(signal.ITIMER_REAL, max(IMPORT_TIMEOUT_S, timeout_s * 4))
        fn = getattr(importlib.import_module(mod_name), fn_name)
    except _Timeout:
        import_error = "TIMEOUT"
    except Exception as exc:
        import_error = _exc_name(exc)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
    for i, kwargs in enumerate(inputs):
        rec: dict[str, Any]
        if fn is None:
            rec = {"i": i, "ok": False, "exc_type": import_error}
        else:
            try:
                signal.setitimer(signal.ITIMER_REAL, timeout_s)
                try:
                    result = fn(**decode(kwargs))
                finally:
                    signal.setitimer(signal.ITIMER_REAL, 0)
                value = encode(result)
                if len(json.dumps(value, separators=(",", ":"), ensure_ascii=False)) > MAX_VALUE_BYTES:
                    rec = {"i": i, "ok": False, "exc_type": "OUTPUT_TOO_LARGE"}
                else:
                    rec = {"i": i, "ok": True, "value": value}
            except _Timeout:
                rec = {"i": i, "ok": False, "exc_type": "TIMEOUT"}
            except NonJSON:
                rec = {"i": i, "ok": False, "exc_type": "NON_JSON_OUTPUT"}
            except Exception as exc:
                rec = {"i": i, "ok": False, "exc_type": _exc_name(exc)}
        out.write(json.dumps(rec, separators=(",", ":"), ensure_ascii=False, allow_nan=False) + "\n")
    out.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
