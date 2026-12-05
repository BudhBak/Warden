"""B′ harness (blueprint §3.7.2 step 3). It runs inside a fresh VM next to the assembled agent tree.

Usage: ``python -I -B harness.py <inputs.json> <target> <source_root> [per_call_timeout_ms [nonce]]``

``<target>`` is ``module:function`` (one call per input, ``fn(**kwargs)``) or a JSON **sequence spec**
``{"kind": "sequence", "factory": "module:Class" | "", "ops": {"<name>": "module:qualname" | ".method"}}``. For a
sequence, every input is ``{"steps": [{"op": <name>, "args": {...}}, ...]}``: the harness builds a fresh
``factory()`` for that input, runs the steps in order against it (``.method`` ops are methods of that instance, the
others module-level callables) and records one result per step, ``{"ok": true, "value": v}`` or
``{"ok": false, "exc": "<KNOWN_EXC name>"}``. Each step's value is serialised **when the step returns**, so a later
step that mutates a returned object cannot rewrite an earlier answer. State therefore lives for exactly one
sequence; anything that survives into the next one (a module-level cache, a class attribute) is the patch's.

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
* each call has a wall-clock timeout (SIGALRM). A timeout is recorded as ``TIMEOUT``;
* immediately before the agent import, ``WARDEN-SUT-START <nonce>`` is written to stderr. The kernel
  uses that line for attribution (§3.7.3): once it is seen, agent code may have run and every failure is
  the patch's. Without it, nothing of the agent's ever executed.
"""

from __future__ import annotations

import json
import os
import signal
import sys
from decimal import Decimal
from typing import Any

MAX_DEPTH = 64
MAX_VALUE_BYTES = 65_536
MAX_SAFE_INT = 2**53 - 1
MAX_TIMEOUTS = 3  # after this many per-call timeouts the remaining inputs are recorded as TIMEOUT unrun
IMPORT_TIMEOUT_S = 10.0  # cold-VM import of the agent package (and its stdlib deps) gets its own budget
MAX_STEPS = 64  # steps in one sequence input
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
        return v if -MAX_SAFE_INT <= v <= MAX_SAFE_INT else {"$i": str(v)}
    if t is float:
        if v != v or v in (float("inf"), float("-inf")):
            raise NonJSON("non-finite float")
        return {"$f": repr(v)}
    if t is Decimal:
        if not v.is_finite():
            raise NonJSON("non-finite decimal")
        if abs(v.adjusted()) > 4300:  # the strict codec's bound (MAX_INT_DIGITS): no billion-digit conversions
            raise NonJSON("decimal exponent out of range")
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
        if len(v) == 1 and "$i" in v:
            return int(v["$i"])
        return {k: decode(x) for k, x in v.items()}
    return v


def _exc_name(exc: BaseException) -> str:
    for cls in type(exc).__mro__:
        if cls.__module__ == "builtins" and cls.__name__ in KNOWN_EXC:
            return cls.__name__
    return "OTHER"


def make_caller(target: str) -> Any:
    """Import the agent code named by ``target`` and return ``call(kwargs) -> encoded value`` (module docstring).

    Raises whatever the import raises. ``call`` raises ``NonJSON`` when a value is not exact-type JSON and lets
    every other exception of a plain target propagate; inside a sequence, a step's exception becomes that step's
    ``{"ok": false, "exc": ...}`` and the sequence goes on. Self-contained (stdlib only, plus ``encode``/``decode``
    and ``_exc_name``) because the X8 context dresses embed this exact source."""
    import importlib
    import json as _json

    if not target.startswith("{"):
        mod_name, _, fn_name = target.partition(":")
        fn = getattr(importlib.import_module(mod_name), fn_name)
        return lambda kwargs: encode(fn(**decode(kwargs)))
    spec = _json.loads(target)

    def resolve(ref: str) -> Any:
        mod_name, _, qual = ref.partition(":")
        obj: Any = importlib.import_module(mod_name)
        for part in qual.split("."):
            obj = getattr(obj, part)
        return obj

    factory = resolve(spec["factory"]) if spec.get("factory") else None
    ops = {name: (ref if ref.startswith(".") else resolve(ref)) for name, ref in sorted(spec["ops"].items())}

    def call(kwargs: Any) -> Any:
        steps = decode(kwargs)["steps"]
        if type(steps) is not list or len(steps) > MAX_STEPS:
            raise TypeError("steps must be a list of at most MAX_STEPS steps")
        subject = factory() if factory is not None else None
        out = []
        for step in steps:
            op = ops[step["op"]]
            args = step.get("args") or {}
            try:
                fn = getattr(subject, op[1:]) if isinstance(op, str) else op
                value = encode(fn(**args))
            except NonJSON:
                raise
            except Exception as exc:
                out.append({"ok": False, "exc": _exc_name(exc)})
            else:
                out.append({"ok": True, "value": value})
        return out

    return call


def _on_alarm(_signum: int, _frame: object) -> None:
    raise _Timeout()


def main(argv: list[str]) -> int:
    inputs_path, target, source_root = argv[1], argv[2], argv[3]
    timeout_s = int(argv[4]) / 1000 if len(argv) > 4 else 2.0
    nonce = argv[5] if len(argv) > 5 else "-"
    out_fd = os.dup(1)
    os.dup2(2, 1)  # agent prints go to stderr from here on
    out = os.fdopen(out_fd, "w", encoding="utf-8", newline="\n")
    with open(inputs_path, "rb") as fh:
        inputs = json.loads(fh.read().decode("utf-8"))
    signal.signal(signal.SIGALRM, _on_alarm)
    # Agent code is imported only now, after the record channel is secured.
    sys.path.insert(0, source_root)
    sys.stderr.write(f"WARDEN-SUT-START {nonce}\n")
    sys.stderr.flush()
    fn = None
    import_error = "OTHER"
    try:
        signal.setitimer(signal.ITIMER_REAL, max(IMPORT_TIMEOUT_S, timeout_s * 4))
        fn = make_caller(target)
    except _Timeout:
        import_error = "TIMEOUT"
    except Exception as exc:
        import_error = _exc_name(exc)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
    timeouts = 0
    for i, kwargs in enumerate(inputs):
        rec: dict[str, Any]
        if fn is None:
            rec = {"i": i, "ok": False, "exc_type": import_error}
        elif timeouts >= MAX_TIMEOUTS:
            # A function that already timed out MAX_TIMEOUTS times is not called again: the verdict is
            # RED either way, and 100 x 2 s would only burn the latency budget.
            rec = {"i": i, "ok": False, "exc_type": "TIMEOUT"}
        else:
            try:
                signal.setitimer(signal.ITIMER_REAL, timeout_s)
                try:
                    value = fn(kwargs)
                finally:
                    signal.setitimer(signal.ITIMER_REAL, 0)
                if len(json.dumps(value, separators=(",", ":"), ensure_ascii=False)) > MAX_VALUE_BYTES:
                    rec = {"i": i, "ok": False, "exc_type": "OUTPUT_TOO_LARGE"}
                else:
                    rec = {"i": i, "ok": True, "value": value}
            except _Timeout:
                timeouts += 1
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
