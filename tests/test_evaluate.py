"""Pure predicate evaluation (sandbox C's logic) and the gen_inputs CLI."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from witness_runtime import evaluate as ev
from witness_runtime.strictjson import dumps, loads

ROOT = Path(__file__).resolve().parents[1]
AUTHORED = (Path(__file__).parent / "fixtures" / "holdouts" / "pricing_apply_discount.py").read_bytes()
needs_alarm = pytest.mark.skipif(not hasattr(signal, "setitimer"), reason="evaluate CLI needs SIGALRM (Linux, C)")

HOLDOUT = b"""\
import hypothesis.strategies as st
inputs = st.fixed_dictionaries({"a": st.integers(0, 50)})

def prop_double(inp, out):
    return not isinstance(out, Raised) and out == inp["a"] * 2

def prop_boom(inp, out):
    return 1 // 0 == 0

def prop_not_bool(inp, out):
    return 1
"""
TRIVIAL = b"inputs = 1\ndef prop_a(inp, out):\n    return True\n"


def ok(i: int, v: Any) -> dict[str, Any]:
    return {"i": i, "ok": True, "value": v}


def err(i: int, t: str) -> dict[str, Any]:
    return {"i": i, "ok": False, "exc_type": t}


def test_raised_and_return_values_reach_the_predicates() -> None:
    src = b"""\
inputs = 1
def prop_raised_is_typed(inp, out):
    if inp["a"] < 0:
        return isinstance(out, Raised) and out.exc_type == "ValueError"
    return not isinstance(out, Raised)
"""
    inputs = [{"a": 1}, {"a": -1}]
    res = ev.evaluate(src, inputs, [ok(0, 5), err(1, "ValueError")], [])
    assert res["all_true"] and [r["ok"] for r in res["results"]] == [True, True]
    res = ev.evaluate(src, inputs, [ok(0, 5), err(1, "TypeError")], [])
    assert not res["all_true"] and res["failing"] == [{"kind": "prop", "prop": "prop_raised_is_typed", "i": 1}]


def test_raising_and_non_bool_predicates_are_false() -> None:
    res = ev.evaluate(HOLDOUT, [{"a": 2}], [ok(0, 4)], [])
    by_prop = {r["prop"]: r["ok"] for r in res["results"]}
    assert by_prop == {"prop_double": True, "prop_boom": False, "prop_not_bool": False}
    assert not res["all_true"]


def test_record_count_must_match() -> None:
    with pytest.raises(ValueError):
        ev.evaluate(HOLDOUT, [{"a": 1}], [], [])


def test_invalid_holdout_is_refused_before_execution() -> None:
    with pytest.raises(ev.HoldoutInvalid):
        ev.evaluate(b"import os\ninputs = 1\ndef prop_a(inp, out):\n    return True\n", [], [], [])


def test_module_body_runs_with_restricted_builtins() -> None:
    # names the AST gate does not ban still do not exist in the restricted namespace
    src = b"inputs = 1\nx = hash\ndef prop_a(inp, out):\n    return True\n"
    with pytest.raises(ev.HoldoutInvalid):
        ev.load_holdout(src)


def test_guarded_import_refuses_everything_outside_the_allowlist() -> None:
    with pytest.raises(ImportError):
        ev._guarded_import("os")
    with pytest.raises(ImportError):
        ev._guarded_import("math", None, None, (), 1)


def case(expected: Any, op: str = "eq", **kw: Any) -> dict[str, Any]:
    return {"kwargs": {"a": 1}, "expected": expected, "op": op, "rel": kw.get("rel"), "abs": kw.get("abs")}


@pytest.mark.parametrize(("lifted", "record", "want"), [
    (case(498), ok(0, 498), True),
    (case(498), ok(0, 497), False),
    (case(1), ok(0, True), False),  # True != 1
    (case(1), ok(0, {"$f": "1.0"}), False),  # int vs float
    (case({"$f": "0.5"}), ok(0, {"$f": "0.5"}), True),
    (case({"$d": "107.50"}), ok(0, {"$d": "107.50"}), True),
    (case([1, [2, 3]]), ok(0, [1, [2, 3]]), True),
    (case([1, [2, 3]]), ok(0, [1, [2, 4]]), False),
    (case({"k": "v"}), ok(0, {"k": "v"}), True),
    (case(498), err(0, "ValueError"), False),
    (case(498), err(0, "TIMEOUT"), False),
    (case({"$f": "1.0"}, "approx"), ok(0, {"$f": "1.0000001"}), True),  # default rel 1e-6
    (case({"$f": "1.0"}, "approx"), ok(0, {"$f": "1.01"}), False),
    (case({"$f": "1.0"}, "approx", rel={"$f": "0.1"}), ok(0, {"$f": "1.05"}), True),
    (case({"$f": "100.0"}, "approx", abs={"$f": "0.5"}), ok(0, {"$f": "100.4"}), True),
    (case({"$f": "100.0"}, "approx", abs={"$f": "0.5"}), ok(0, {"$f": "100.6"}), False),
    (case({"$f": "1.0"}, "approx"), ok(0, "1.0"), False),
    (case(True, "is"), ok(0, True), True),
    (case(True, "is"), ok(0, 1), False),
    (case(None, "is"), ok(0, None), True),
    (case(None, "is"), ok(0, False), False),
    (case(False, "is"), ok(0, False), True),
    (case({"$i": str(2**60)}), ok(0, {"$i": str(2**60)}), True),
])
def test_lifted_comparisons(lifted: dict[str, Any], record: dict[str, Any], want: bool) -> None:
    res = ev.evaluate(TRIVIAL, [], [record], [lifted])
    assert res["lifted"] == [{"case": 0, "ok": want}]
    assert res["all_true"] is want


def test_shrink_by_selection_reports_the_shortest_failing_input() -> None:
    src = b"inputs = 1\ndef prop_small(inp, out):\n    return out == 0\n"
    inputs = [{"a": "x" * 40}, {"a": "y"}, {"a": "zzzzzzzz"}]
    res = ev.evaluate(src, inputs, [ok(0, 1), ok(1, 1), ok(2, 1)], [])
    assert res["smallest"]["index"] == 1 and res["smallest"]["input"] == {"a": "y"}
    assert res["smallest"]["input_len"] == len(dumps({"a": "y"}))
    # ties go to the lower index
    res = ev.evaluate(src, [{"a": 1}, {"a": 2}], [ok(0, 1), ok(1, 1)], [])
    assert res["smallest"]["index"] == 0
    # a lifted failure can be the smallest one
    res = ev.evaluate(src, [{"aaaa": 1}], [ok(0, 1), ok(1, 9)], [{**case(5), "kwargs": {}}])
    assert res["smallest"]["kind"] == "lifted"


def test_all_true_has_no_smallest() -> None:
    src = HOLDOUT.replace(b"1 // 0 == 0", b"True").replace(b"return 1\n", b"return True\n")
    res = ev.evaluate(src, [{"a": 3}], [ok(0, 6)], [])
    assert res["all_true"] and res["smallest"] is None


def test_authored_holdout_on_correct_and_floored_outputs() -> None:
    inputs = [{"price_cents": 995, "percent": 50}, {"price_cents": 10005, "percent": 10}]
    good = ev.evaluate(AUTHORED, inputs, [ok(0, 498), ok(1, 9005)], [])
    floored = ev.evaluate(AUTHORED, inputs, [ok(0, 497), ok(1, 9004)], [])
    assert good["all_true"] and not floored["all_true"]


def run_cli(args: list[str], env: dict[str, str] | None = None) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [sys.executable, "-I", "-m", *args], capture_output=True, cwd=ROOT, check=False,
        env={**os.environ, "PYTHONPATH": str(ROOT), **(env or {})},
    )


def write_job(tmp: Path, outputs: bytes, lifted: list[Any]) -> list[str]:
    (tmp / "h.py").write_bytes(AUTHORED)
    (tmp / "i.json").write_bytes(dumps([{"price_cents": 995, "percent": 50}]))
    (tmp / "o.jsonl").write_bytes(outputs)
    (tmp / "l.json").write_bytes(dumps(lifted))
    return [str(tmp / f) for f in ("h.py", "i.json", "o.jsonl", "l.json")]


@needs_alarm
def test_evaluate_cli_roundtrip(tmp_path: Path) -> None:
    outputs = dumps(ok(0, 498)) + b"\n" + dumps(ok(1, 5)) + b"\n"
    res = run_cli(["witness_runtime.evaluate", *write_job(tmp_path, outputs, [case(5)])])
    assert res.returncode == 0, res.stderr
    out = loads(res.stdout)
    assert out["all_true"] and out["lifted"] == [{"case": 0, "ok": True}]


@needs_alarm
def test_evaluate_cli_rejects_bad_outputs(tmp_path: Path) -> None:
    res = run_cli(["witness_runtime.evaluate", *write_job(tmp_path, b'{"i":0,"ok":true,"value":NaN}\n', [])])
    assert res.returncode == ev.EXIT_BAD_INPUT and json.loads(res.stdout)["code"] == "NON_FINITE"


def test_gen_inputs_cli_is_deterministic_across_processes(tmp_path: Path) -> None:
    (tmp_path / "h.py").write_bytes(AUTHORED)
    h = str(tmp_path / "h.py")
    outs = [run_cli(["witness_runtime.gen_inputs", h, "12345", "50"], {"PYTHONHASHSEED": str(s)}) for s in (1, 2, 3)]
    assert all(o.returncode == 0 for o in outs), outs[0].stderr
    assert outs[0].stdout == outs[1].stdout == outs[2].stdout
    batch = loads(outs[0].stdout)
    assert len(batch) == 50 and all(set(b) == {"price_cents", "percent"} for b in batch)
    assert run_cli(["witness_runtime.gen_inputs", h, "12346", "50"]).stdout != outs[0].stdout


def test_gen_inputs_cli_rejects_bad_holdouts(tmp_path: Path) -> None:
    (tmp_path / "h.py").write_bytes(b"import os\ninputs = 1\ndef prop_a(inp, out):\n    return True\n")
    res = run_cli(["witness_runtime.gen_inputs", str(tmp_path / "h.py"), "1", "5"])
    assert res.returncode == 2 and json.loads(res.stdout)["error"] == "HOLDOUT_INVALID"
    (tmp_path / "g.py").write_bytes(
        b"import hypothesis.strategies as st\ninputs = st.integers()\ndef prop_a(inp, out):\n    return True\n"
    )
    res = run_cli(["witness_runtime.gen_inputs", str(tmp_path / "g.py"), "1", "5"])
    assert res.returncode == 3 and json.loads(res.stdout)["error"] == "BAD_INPUTS"


def test_an_escape_past_except_exception_is_a_false_property_not_a_crash() -> None:
    """Second layer behind G1's ban on exit/SystemExit: a BaseException from a predicate is that pair being false."""
    def boom(_inp: Any, _out: Any) -> bool:
        raise SystemExit(3)

    def interrupt(_inp: Any, _out: Any) -> bool:
        raise KeyboardInterrupt

    assert ev._call(boom, {}, 1, None) is False
    assert ev._call(interrupt, {}, 1, None) is False


def test_a_property_that_mutates_its_arguments_cannot_change_what_the_next_one_sees() -> None:
    src = b"""\
inputs = 1
def prop_a_mutates(inp, out):
    inp["steps"].append("x")
    out.append(99)
    return True
def prop_b_checks(inp, out):
    return inp["steps"] == ["s"] and out == [1]
"""
    res = ev.evaluate(src, [{"steps": ["s"]}], [ok(0, [1])], [])
    assert {r["prop"]: r["ok"] for r in res["results"]} == {"prop_a_mutates": True, "prop_b_checks": True}
