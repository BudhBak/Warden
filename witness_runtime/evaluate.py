"""Predicate evaluation over (input, output) pairs (blueprint §3.7.2 step 6). Runs in sandbox C, which never
holds agent bytes, but it *does* see agent **values**, so everything about them is treated as hostile:

* outputs are re-parsed with the strict codec before use (defence in depth: the kernel parsed them too);
* the holdout module is re-checked by the AST allowlist (G1) and executed in a namespace with a small
  whitelist of builtins and a guarded ``__import__``;
* a predicate that raises or returns anything other than ``True`` is **false**;
* lifted F2P cases (X5) are compared here, never in a VM that ran agent code.

The module is pure apart from ``main``: ``evaluate`` takes bytes and parsed JSON and returns a dict.
"""

from __future__ import annotations

import builtins
import signal
import sys
from decimal import Decimal
from pathlib import Path
from typing import Any

from witness_runtime import allowlist
from witness_runtime.strictjson import StrictJSONError, decode_tagged, dumps, loads, parse_outputs

PREDICATE_TIMEOUT_S = 2.0
EXIT_INVALID_HOLDOUT = 2
EXIT_BAD_INPUT = 3

_SAFE_NAMES = (
    "abs all any bool bytes chr dict divmod enumerate filter float frozenset int isinstance iter len list map max "
    "min next ord pow range repr reversed round set slice sorted str sum tuple zip "
    "Exception ValueError TypeError ZeroDivisionError ArithmeticError KeyError IndexError OverflowError "
    "AttributeError StopIteration"
).split()
SAFE_BUILTINS: dict[str, Any] = {n: getattr(builtins, n) for n in _SAFE_NAMES}


class HoldoutInvalid(ValueError):
    """The holdout source violates the allowlist or does not define the required shape."""

    def __init__(self, violations: list[str]) -> None:
        super().__init__("; ".join(violations)[:500])
        self.violations = violations


class Raised:
    """The ``out`` of a property when the call raised. ``exc_type`` is from the harness's fixed enum."""

    __slots__ = ("exc_type",)

    def __init__(self, exc_type: str) -> None:
        self.exc_type = exc_type

    def __repr__(self) -> str:
        return f"Raised({self.exc_type!r})"


class _PredicateTimeout(BaseException):
    pass


def _guarded_import(name: str, globals_: Any = None, locals_: Any = None, fromlist: Any = (), level: int = 0) -> Any:
    if level != 0 or name not in allowlist.ALLOWED_MODULES:
        raise ImportError(f"import of {name!r} is not allowed")
    return builtins.__import__(name, globals_, locals_, fromlist, level)


def load_holdout(source: bytes) -> dict[str, Any]:
    """Re-run G1, then execute the module in the restricted namespace. Returns the module namespace."""
    violations = allowlist.check(source)
    if violations:
        raise HoldoutInvalid(violations)
    ns: dict[str, Any] = {
        "__builtins__": {**SAFE_BUILTINS, "__import__": _guarded_import},
        "__name__": "holdout",
        "Raised": Raised,
    }
    try:
        exec(compile(source, "<holdout>", "exec"), ns)  # noqa: S102 -- gated by allowlist.check above
    except Exception as exc:
        raise HoldoutInvalid([f"module body raised {type(exc).__name__}: {str(exc)[:200]}"]) from exc
    return ns


def _same(a: Any, b: Any) -> bool:
    """Strict structural equality: ``True != 1``, ``1 != 1.0``, ``1 != Decimal(1)``."""
    if type(a) is not type(b):
        return False
    if isinstance(a, list):
        return len(a) == len(b) and all(_same(x, y) for x, y in zip(a, b, strict=True))
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(_same(a[k], b[k]) for k in a)
    return bool(a == b)


def _is_num(x: Any) -> bool:
    return type(x) in (int, float, Decimal)


def _approx(expected: Any, got: Any, rel: Any, abs_: Any) -> bool:
    """``pytest.approx`` semantics: with neither tolerance given rel=1e-6 and abs=1e-12 (the larger wins); with
    only one given, only that one applies."""
    if isinstance(expected, list):
        return (
            isinstance(got, list) and len(got) == len(expected)
            and all(_approx(e, g, rel, abs_) for e, g in zip(expected, got, strict=True))
        )
    if not (_is_num(expected) and _is_num(got)):
        return False
    if rel is None and abs_ is None:
        rel, abs_ = 1e-6, 1e-12
    tol = max(float(rel) * abs(float(expected)) if rel is not None else 0.0, float(abs_) if abs_ is not None else 0.0)
    return bool(abs(float(got) - float(expected)) <= tol)


def _lifted_ok(case: dict[str, Any], rec: dict[str, Any]) -> bool:
    if rec.get("ok") is not True:
        return False
    got = decode_tagged(rec["value"])
    expected = decode_tagged(case["expected"])
    op = case["op"]
    if op in ("eq", "=="):
        return _same(expected, got)
    if op == "approx":
        return _approx(expected, got, decode_tagged(case.get("rel")), decode_tagged(case.get("abs")))
    if op == "is":
        return expected is got
    return False


def _call(fn: Any, inp: Any, out: Any, timeout_s: float | None) -> bool:
    def on_alarm(_s: int, _f: Any) -> None:
        raise _PredicateTimeout()

    try:
        if timeout_s is not None:
            signal.signal(signal.SIGALRM, on_alarm)
            signal.setitimer(signal.ITIMER_REAL, timeout_s)
        try:
            return fn(inp, out) is True
        finally:
            if timeout_s is not None:
                signal.setitimer(signal.ITIMER_REAL, 0)
    except BaseException:  # any escape (SystemExit too) is this property being false, never a crash
        return False


def evaluate(
    holdout_src: bytes,
    inputs: list[dict[str, Any]],
    records: list[dict[str, Any]],
    lifted: list[dict[str, Any]],
    *,
    timeout_s: float | None = None,
) -> dict[str, Any]:
    """Evaluate every property on every (input, output) pair and compare every lifted case.

    ``records`` are the strict-parsed harness records for the batch ``inputs + [c.kwargs for c in lifted]``
    (lifted cases sit at indices ``len(inputs) + j``). ``timeout_s`` bounds each predicate call (needs
    SIGALRM, i.e. Linux; the C image has it).
    """
    n = len(inputs)
    if len(records) != n + len(lifted):
        raise ValueError(f"expected {n + len(lifted)} records, got {len(records)}")
    ns = load_holdout(holdout_src)
    props = allowlist.prop_names(holdout_src)
    results: list[dict[str, Any]] = []
    failing: list[dict[str, Any]] = []
    smallest: tuple[int, int, str, dict[str, Any]] | None = None  # (json length, index, label, detail)

    def consider(length: int, index: int, label: str, detail: dict[str, Any]) -> None:
        nonlocal smallest
        if smallest is None or (length, index, label) < smallest[:3]:
            smallest = (length, index, label, detail)

    for i in range(n):
        rec = records[i]
        for name in props:
            # Fresh objects per property: one that mutates ``inp``/``out`` (``inp["steps"].sort()``) must not change
            # what the next property judges.
            inp = decode_tagged(inputs[i])
            out: Any = decode_tagged(rec["value"]) if rec["ok"] else Raised(rec["exc_type"])
            ok = _call(ns[name], inp, out, timeout_s)
            results.append({"prop": name, "i": i, "ok": ok})
            if not ok:
                failing.append({"kind": "prop", "prop": name, "i": i})
                length = len(dumps(inputs[i]))
                consider(length, i, name, {"kind": "prop", "prop": name, "index": i, "input": inputs[i], "record": rec})
    lifted_results: list[dict[str, Any]] = []
    for j, case in enumerate(lifted):
        ok = _lifted_ok(case, records[n + j])
        lifted_results.append({"case": j, "ok": ok})
        if not ok:
            failing.append({"kind": "lifted", "case": j})
            consider(
                len(dumps(case["kwargs"])), n + j, "",
                {"kind": "lifted", "index": j, "input": case["kwargs"], "record": records[n + j]},
            )
    return {
        "results": results,
        "lifted": lifted_results,
        "failing": failing,
        "all_true": not failing,
        "smallest": None if smallest is None else {**smallest[3], "input_len": smallest[0]},
    }


def _run_job(src: bytes, inputs_p: str, lifted_p: str, outputs_p: str) -> dict[str, Any]:
    inputs = loads(Path(inputs_p).read_bytes())
    lifted = loads(Path(lifted_p).read_bytes())
    if not (isinstance(inputs, list) and isinstance(lifted, list)):
        raise StrictJSONError("SHAPE", "inputs and lifted must be arrays")
    records = parse_outputs(Path(outputs_p).read_bytes(), len(inputs) + len(lifted))
    return evaluate(src, inputs, records, lifted, timeout_s=PREDICATE_TIMEOUT_S)


def main(argv: list[str]) -> int:
    """``python -m witness_runtime.evaluate <holdout.py> <inputs.json> <outputs.jsonl> <lifted.json>``

    ``--multi <holdout.py> <inputs.json> <lifted.json> <outputs.jsonl>...`` evaluates several output streams
    for the same inputs in one process (importing Hypothesis once) and prints ``{"runs": [result, ...]}``.
    """
    if len(argv) > 1 and argv[1] == "--await":
        return _await_main(argv)
    multi = len(argv) > 1 and argv[1] == "--multi"
    if (multi and len(argv) < 6) or (not multi and len(argv) != 5):
        sys.stderr.write("usage: evaluate [--multi] <holdout.py> <inputs.json> <outputs.jsonl> <lifted.json>\n")
        return EXIT_BAD_INPUT
    if not hasattr(signal, "setitimer"):
        sys.stderr.write("evaluate needs SIGALRM for predicate time limits\n")
        return EXIT_BAD_INPUT
    try:
        if multi:
            src = Path(argv[2]).read_bytes()
            result: dict[str, Any] = {"runs": [_run_job(src, argv[3], argv[4], o) for o in argv[5:]]}
        else:
            result = _run_job(Path(argv[1]).read_bytes(), argv[2], argv[4], argv[3])
    except StrictJSONError as exc:
        sys.stdout.write(dumps({"error": "STRICT_JSON", "code": exc.code}).decode() + "\n")
        return EXIT_BAD_INPUT
    except HoldoutInvalid as exc:
        sys.stdout.write(dumps({"error": "HOLDOUT_INVALID", "violations": exc.violations[:20]}).decode() + "\n")
        return EXIT_INVALID_HOLDOUT
    sys.stdout.write(dumps(result).decode() + "\n")
    return 0


def _await_main(argv: list[str]) -> int:
    """``--await <ready> <timeout_s> <holdout.py> <inputs.json> <outputs.jsonl> <lifted.json>`` (warm witness).

    Imports Hypothesis first, then waits for the kernel to create ``<ready>`` (uploaded strictly after the outputs
    file), then evaluates exactly like the plain form. Only the import is moved earlier; nothing is evaluated
    before the agent's outputs exist, and the result is byte-identical to the plain form's.
    """
    if len(argv) != 8:
        sys.stderr.write("usage: evaluate --await <ready> <timeout_s> <holdout> <inputs> <outputs> <lifted>\n")
        return EXIT_BAD_INPUT
    import time

    import hypothesis
    import hypothesis.strategies  # noqa: F401

    ready, deadline = Path(argv[2]), time.monotonic() + float(argv[3])
    while not ready.exists():
        if time.monotonic() > deadline:
            sys.stderr.write("evaluate: ready marker never appeared\n")
            return EXIT_BAD_INPUT
        time.sleep(0.01)
    return main([argv[0], *argv[4:]])


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
