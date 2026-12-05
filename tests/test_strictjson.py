from __future__ import annotations

import json
import subprocess
import sys
from decimal import Decimal
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from kernel.phases.lift import lift, target_params
from witness_runtime import strictjson as sj

ROOT = Path(__file__).resolve().parents[1]


def rec(value_json: bytes, i: int = 0) -> bytes:
    return b'{"i":%d,"ok":true,"value":' % i + value_json + b"}"


@pytest.mark.parametrize(
    ("raw", "code"),
    [
        (rec(b"NaN"), "NON_FINITE"),
        (rec(b"Infinity"), "NON_FINITE"),
        (rec(b"-Infinity"), "NON_FINITE"),
        (rec(b"0.1"), "BARE_FLOAT"),
        (rec(b"1e5"), "BARE_FLOAT"),
        (rec(b"9" * 4301), "BIG_INT"),
        (rec(str(2**53).encode()), "BIG_INT"),
        (rec(b"[" * 65 + b"]" * 65), "DEPTH"),
        (b'{"i":0,"ok":true,"value":1,"value":2}', "DUPLICATE_KEY"),
        (rec(b'"\xff"'), "NOT_UTF8"),
        (rec(b'"\\udc00"'), "LONE_SURROGATE"),
        (b"\xef\xbb\xbf" + rec(b"1"), "BOM"),
        (rec(b'{"$eq":1}'), "RESERVED_KEY"),
        (rec(b'{"$f":"1.0","x":1}'), "RESERVED_KEY"),
        (rec(b'{"$f":"nan"}'), "NON_FINITE"),
        (rec(b'{"$f":"1.0; import os"}'), "BAD_TAG"),
        (rec(b'{"$d":1}'), "BAD_TAG"),
        (rec(b'{"$f":"1e999"}'), "NON_FINITE"),  # matches the pattern, decodes to inf
        (rec(b'{"$f":"-1e400"}'), "NON_FINITE"),
        (rec(b'{"$f":"007.5"}'), "BAD_TAG"),  # same value as 7.5, other bytes
        (rec(b'{"$f":"1e16"}'), "BAD_TAG"),  # repr is 1e+16
        (rec(b'{"$f":"0.10"}'), "BAD_TAG"),
        (rec(b'{"$d":"1e5"}'), "BAD_TAG"),  # str(Decimal) is 1E+5
        (rec(b'{"$d":"01.5"}'), "BAD_TAG"),
        (rec(b'{"$d":"1E+999999999"}'), "BAD_TAG"),  # int() of it would allocate a billion digits
        (b'{"i":0,"ok":false,"exc_type":"KeyboardInterrupt"}', "SHAPE"),
        (b'{"i":0,"ok":"yes","value":1}', "SHAPE"),
        (b'{"i":0,"ok":true,"value":1,"x":1}', "SHAPE"),
        (b'{"i":true,"ok":true,"value":1}', "INDEX"),
        (b"[1]", "SHAPE"),
        (b"{", "SYNTAX"),
    ],
)
def test_parse_outputs_rejects(raw: bytes, code: str) -> None:
    with pytest.raises(sj.StrictJSONError) as ei:
        sj.parse_outputs(raw + b"\n", 1)
    assert ei.value.code == code


def test_depth_64_allowed_65_rejected() -> None:
    ok = rec(b"[" * 63 + b"]" * 63)  # record object adds one level
    assert sj.parse_outputs(ok, 1)[0]["ok"] is True


def test_value_and_total_caps() -> None:
    big = rec(b'"' + b"a" * (sj.MAX_VALUE_BYTES + 10) + b'"')
    with pytest.raises(sj.StrictJSONError) as ei:
        sj.parse_outputs(big, 1)
    assert ei.value.code == "VALUE_TOO_LARGE"
    with pytest.raises(sj.StrictJSONError) as ei:
        sj.parse_outputs(b"x" * (sj.MAX_TOTAL_BYTES + 1), 1)
    assert ei.value.code == "TOO_LARGE"


def test_count_and_index_rules() -> None:
    two = rec(b"1", 0) + b"\n" + rec(b"2", 1) + b"\n"
    assert [r["value"] for r in sj.parse_outputs(two, 2)] == [1, 2]
    with pytest.raises(sj.StrictJSONError):
        sj.parse_outputs(two, 3)
    with pytest.raises(sj.StrictJSONError):
        sj.parse_outputs(rec(b"1", 0) + b"\n" + rec(b"1", 0) + b"\n", 2)


def test_brackets_inside_strings_do_not_count_toward_depth() -> None:
    s = rec(b'"' + b"[" * 200 + b'\\"' + b"{" * 200 + b'"')
    assert sj.parse_outputs(s, 1)[0]["value"].startswith("[")


tagged = st.recursive(
    st.none() | st.booleans() | st.integers(-sj.MAX_SAFE_INT, sj.MAX_SAFE_INT) | st.text(max_size=8)
    | st.floats(allow_nan=False, allow_infinity=False)
    | st.decimals(allow_nan=False, allow_infinity=False, places=3),
    lambda ch: st.lists(ch, max_size=3)
    | st.dictionaries(st.text(max_size=4).filter(lambda k: not k.startswith("$")), ch, max_size=3),
    max_leaves=12,
)


@given(tagged)
def test_encode_parse_decode_roundtrip(v: object) -> None:
    enc = sj.encode_tagged(v)
    line = json.dumps({"i": 0, "ok": True, "value": enc}, separators=(",", ":"), ensure_ascii=False).encode()
    parsed = sj.parse_outputs(line, 1)[0]["value"]
    assert parsed == enc
    back = sj.decode_tagged(parsed)
    assert back == v or (isinstance(v, Decimal) and back == v)


@pytest.mark.parametrize("v", [0.1, -0.0, 1e16, 1.5e-07, 123456.789, Decimal("1.50"), Decimal("1E+5"), Decimal("-0"),
                               Decimal("0E-7"), Decimal("1E+4300"), Decimal("1E-4300")])
def test_canonical_tags_from_the_encoders_are_accepted(v: object) -> None:
    """Every spelling the encoders produce is the one the codec accepts (canonical, one per value)."""
    enc = sj.encode_tagged(v)
    line = json.dumps({"i": 0, "ok": True, "value": enc}, separators=(",", ":")).encode()
    assert sj.decode_tagged(sj.parse_outputs(line, 1)[0]["value"]) == v


def test_decimal_exponent_is_bounded_at_the_encoder_too() -> None:
    with pytest.raises(sj.NotEncodable):
        sj.encode_tagged(Decimal("1E+4301"))


def test_encode_rejects_sentinels_and_subclasses() -> None:
    import unittest.mock

    class Sneaky(int):
        def __eq__(self, other: object) -> bool:
            return True

        __hash__ = int.__hash__

    for bad in (unittest.mock.ANY, Sneaky(1), float("nan"), Decimal("Infinity"), {1: 2}, {"$f": "1"}, object()):
        with pytest.raises(sj.NotEncodable):
            sj.encode_tagged(bad)


# ---------------------------------------------------------------- harness, run as a real subprocess


HARNESS_TARGET = b'''
import unittest.mock
from decimal import Decimal
def f(x):
    if x == "any":
        return unittest.mock.ANY
    if x == "loop":
        while True:
            pass
    if x == "boom":
        raise KeyError(x)
    if x == "custom":
        class E(Exception): pass
        raise E()
    print("noise to stdout")
    return {"echo": x, "d": Decimal("1.10"), "f": 0.5}
'''


@pytest.mark.skipif(sys.platform == "win32", reason="harness uses SIGALRM (Linux sandboxes only)")
def test_harness_subprocess(tmp_path: Path) -> None:  # pragma: no cover - runs on Linux CI
    _run_harness(tmp_path)


@pytest.mark.docker
def test_harness_in_container(tmp_path: Path) -> None:
    from kernel.sandboxes.base import ImageRef, Phase
    from kernel.sandboxes.docker_local import DockerProvider

    p = DockerProvider()
    img = ImageRef("oracle", "python:3.12-slim", p.observed_digest("python:3.12-slim"))
    inputs = json.dumps([{"x": "any"}, {"x": "boom"}, {"x": "custom"}, {"x": "ok"}, {"x": "loop"}]).encode()
    with p.create(Phase.SUT, img) as box:
        box.upload_tree({"m/__init__.py": b"", "m/t.py": HARNESS_TARGET}, "/w/tree")
        harness = (ROOT / "sandbox_runtime" / "sut_harness.py").read_bytes()
        box.upload_tree({"h.py": harness, "in.json": inputs}, "/w/rt")
        r = box.run(["python3", "-I", "-B", "/w/rt/h.py", "/w/rt/in.json", "m.t:f", "/w/tree", "500"], timeout_s=30)
    recs = sj.parse_outputs(r.stdout, 5)
    assert [x.get("exc_type") for x in recs] == ["NON_JSON_OUTPUT", "KeyError", "OTHER", None, "TIMEOUT"]
    assert recs[3]["value"] == {"echo": "ok", "d": {"$d": "1.10"}, "f": {"$f": "0.5"}}
    assert b"noise to stdout" in r.stderr


def _run_harness(tmp_path: Path) -> None:
    (tmp_path / "m").mkdir()
    (tmp_path / "m" / "__init__.py").write_bytes(b"")
    (tmp_path / "m" / "t.py").write_bytes(HARNESS_TARGET)
    (tmp_path / "in.json").write_text(json.dumps([{"x": "any"}, {"x": "ok"}]))
    r = subprocess.run([sys.executable, "-I", "-B", str(ROOT / "sandbox_runtime" / "sut_harness.py"),
                        str(tmp_path / "in.json"), "m.t:f", str(tmp_path), "500"], capture_output=True, check=True)
    recs = sj.parse_outputs(r.stdout, 2)
    assert recs[0]["exc_type"] == "NON_JSON_OUTPUT"


# ---------------------------------------------------------------- lifter


TESTS = b'''from decimal import Decimal
import pytest
from pricing.rates import apply_rate

def test_rate():
    assert apply_rate(Decimal("100"), Decimal("0.075")) == Decimal("107.50")
    assert apply_rate(amount=Decimal("0"), rate=Decimal("0.5")) == Decimal("0.00")
    assert apply_rate(Decimal("10"), Decimal("0.1")) == pytest.approx(11.0, rel=1e-9)
    assert apply_rate(Decimal("1"), -2) is None
    assert apply_rate(*[1, 2]) == 3
    assert apply_rate(Decimal("1"), Decimal("0")) != 0
    assert apply_rate(Decimal("1"), rate=os.environ) == 1

@pytest.mark.parametrize("a", [1, 2])
def test_param(a):
    assert apply_rate(a, 0) == a

def test_not_f2p():
    assert apply_rate(1, 0) == 1
'''


def test_lift_forms_and_honest_count() -> None:
    params = target_params(b"def apply_rate(amount, rate):\n    pass\n", "apply_rate")
    assert params == ["amount", "rate"]
    rep = lift({"tests/t.py": TESTS}, frozenset({"tests/t.py::test_rate", "tests/t.py::test_param[1]"}),
               "apply_rate", params)
    assert rep.label == "4/8"
    first = rep.cases[0]
    assert first.kwargs == {"amount": {"$d": "100"}, "rate": {"$d": "0.075"}} and first.expected == {"$d": "107.50"}
    assert rep.cases[2].op == "approx" and rep.cases[2].rel == {"$f": "1e-09"}
    assert rep.cases[3].op == "is" and rep.cases[3].expected is None and rep.cases[3].kwargs["rate"] == -2
    assert {s[2] for s in rep.skipped} >= {"starred arg", "operator"}
    assert all(c.test != "tests/t.py::test_not_f2p" for c in rep.cases)


def test_target_params_refuses_varargs_and_posonly() -> None:
    assert target_params(b"def f(*a): pass", "f") is None
    assert target_params(b"def f(a, /, b): pass", "f") is None
    assert target_params(b"def g(a): pass", "f") is None
