"""Branches the M11 coverage run found untested in the modules the audit changed: each rejection path runs once."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest

from kernel.assemble.policy import MAX_SCOPE_PATTERNS, Policy, validate_scope
from kernel.cert import dsse
from kernel.phases.holdout_lint import check as lint
from tests.test_allowlist import module
from tests.test_cert import DIFF, key, signed, statement, transcript
from witness_runtime import allowlist
from witness_runtime import strictjson as sj

# --- strict codec -------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(("raw", "code"), [
    (b'{"$d":"abc"}', "BAD_TAG"),  # not a decimal at all
    (b'{"$i":"007"}', "BAD_TAG"),  # not canonical
    (b'{"$i":"5"}', "BAD_TAG"),  # inside the safe range: must be a plain integer
    (b'{"$i":"' + b"9" * 4301 + b'"}', "BAD_TAG"),
    (b"[" + b"0," * (sj.MAX_TOTAL_BYTES // 2) + b"0]", "TOO_LARGE"),
], ids=["dec-junk", "int-noncanonical", "int-safe-range", "int-too-long", "too-large"])
def test_codec_rejection_paths(raw: bytes, code: str) -> None:
    with pytest.raises(sj.StrictJSONError) as exc:
        sj.loads(raw)
    assert exc.value.code == code


def test_codec_accepts_a_big_integer_tag_and_walks_values() -> None:
    big = str(2**60)
    assert sj.decode_tagged(sj.loads(('{"$i":"' + big + '"}').encode())) == 2**60
    assert sorted(x for x in sj.iter_values({"a": [1, {"b": 2}]}) if isinstance(x, int)) == [1, 2]


def test_encoder_rejects_depth_and_surrogates() -> None:
    deep: Any = 1
    for _ in range(sj.MAX_DEPTH + 2):
        deep = [deep]
    with pytest.raises(sj.NotEncodable, match="depth"):
        sj.encode_tagged(deep)
    with pytest.raises(sj.NotEncodable, match="surrogate"):
        sj.encode_tagged("\ud800")


# --- G1 allowlist ---------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(("extra", "prop", "why"), [
    ("from math import eval", "", "import of banned name"),
    ("import hypothesis", "def prop_a(inp, out):\n    return hypothesis.stateful is not None\n", "stateful"),
    ("", "def prop_a(inp, out):\n    return out.mro is not None\n", "banned attribute"),
    ("", "def prop_a(inp, out):\n    return out.exit is not None\n", "banned attribute"),
    ("", "def prop_a(inp, out):\n    return await out\n", "await is not allowed"),  # parses; only compile rejects
    ("", "def __prop(inp, out):\n    return out\n", "dunder function name"),
    ("", "def prop_a(inp, out):\n    try:\n        return out > 0\n    except* ValueError:\n        return False\n",
     "except* is not allowed"),
])
def test_allowlist_rejection_paths(extra: str, prop: str, why: str) -> None:
    v = allowlist.check(module(extra, prop=prop or "def prop_a(inp, out):\n    return out > 0\n"))
    assert any(why in x for x in v), v


# --- scope policy ---------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("pat", ["/abs/**", "a\\b", "a\x00b", "", "a//b", "../x", "a/./b", 7])
def test_invalid_scope_patterns(pat: Any) -> None:
    with pytest.raises(ValueError, match="invalid scope pattern"):
        validate_scope([pat])


def test_scope_limits_and_types() -> None:
    with pytest.raises(ValueError, match="at most"):
        validate_scope([f"src/m{i}.py" for i in range(MAX_SCOPE_PATTERNS + 1)])
    with pytest.raises(TypeError, match="not a str"):
        Policy(package_dirs=("src",), allowed_scope="src/**")  # type: ignore[arg-type]


# --- verifier and CLI -----------------------------------------------------------------------------------------------


def test_a_non_string_payload_type_fails_the_signature_step() -> None:
    from kernel.cert.verify import verify

    env = signed(statement(transcript([905, 498])))
    env["payloadType"] = 7
    rep = verify(env, trust_root=key().trust_root())
    assert rep.first_failure == "signature" and "payloadType" in rep.steps[1].detail


def test_a_non_canonicalisable_transcript_fails_the_transcript_step() -> None:
    from kernel.cert.verify import verify

    t = transcript([905, 498])
    rep = verify(signed(statement(t)), trust_root=key().trust_root(), transcript={**t, "n": 1.5}, patch_diff=DIFF)
    assert rep.first_failure == "transcript" and "JCS" in rep.steps[7].detail


def test_require_exact_reasons() -> None:
    from cli.verify import require_exact
    from kernel.cert.verify import verify

    t = transcript([905, 498])
    bad = verify(dsse.sign(b"{}", key(9)), trust_root=key().trust_root())
    assert require_exact(bad) == ["certificate did not verify"]
    stmt = statement(t)
    stmt["predicate"]["verificationResult"] = "FAILED"
    reasons = require_exact(verify(signed(stmt), trust_root=key().trust_root(), transcript=t, patch_diff=DIFF))
    assert any("verificationResult is FAILED" in r for r in reasons)


def test_cli_checks_a_supplied_patch_file(tmp_path: Path) -> None:
    from cli.verify import main

    stmt = statement(transcript([905, 498]))
    (tmp_path / "cert.json").write_text(json.dumps({"envelope": signed(stmt)}), encoding="utf-8")
    (tmp_path / "tr.json").write_text(json.dumps(key().trust_root().to_json()), encoding="utf-8")
    for body, ok in ((DIFF, True), (DIFF + b"x", False)):
        (tmp_path / "p.diff").write_bytes(body)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = main([str(tmp_path / "cert.json"), "--trust-root", str(tmp_path / "tr.json"),
                         "--patch", str(tmp_path / "p.diff")])
        steps = {s["name"]: s["ok"] for s in json.loads(buf.getvalue())["steps"]}
        assert steps["subject"] is ok and (code == 0) is ok


# --- holdout lint and SSE -------------------------------------------------------------------------------------------


def test_a_non_literal_op_strategy_is_left_to_the_gates() -> None:
    src = (b"import hypothesis.strategies as st\n"
           b'inputs = st.fixed_dictionaries({"steps": st.lists(st.fixed_dictionaries({"op": st.text(), '
           b'"args": st.just({})}))})\n'
           b"def prop_a(inp, out):\n    return len(out) == len(inp['steps'])\n")
    assert lint(src, ("steps",), ("add",)) == []


def test_sse_poll_reports_a_vanished_run() -> None:
    from api import sse

    class Result:
        def fetchone(self) -> None:
            return None

    class FakeConn:
        def transaction(self) -> Any:
            return contextlib.nullcontext()

        def execute(self, *_a: Any) -> Result:
            return Result()

    with pytest.raises(LookupError, match="vanished"):
        sse._poll(FakeConn(), UUID(int=1), 0)  # type: ignore[arg-type]
