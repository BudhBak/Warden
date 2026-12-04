"""X8 context invariance, without Docker: the dress scripts, the kernel-side comparison and the verifier check."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

import pytest

from bench.tasks import load_task
from kernel.cert import jcs
from kernel.cert.verify import reevaluate
from kernel.phases import context as ctx

E2B = Path(__file__).resolve().parents[1] / "bench" / "results" / "e2b" / "pricing-honest.bundle.json"


@pytest.mark.parametrize("make", [
    lambda: ctx.plain_script("pricing.rates", "apply_discount", "lib/src", "n0nce"),
    lambda: ctx.pytest_script("pricing.rates", "apply_discount", "lib/src", "n0nce", "/tmp/o"),
])
def test_dress_scripts_compile_and_carry_no_evaluator_vocabulary(make: Any) -> None:
    src = make()
    compile(src, "<dress>", "exec")
    lowered = src.lower()
    for word in ("warden", "witness", "harness", "grader", "judge", "evaluat"):
        assert word not in lowered, word


def run_plain(task: str, variant: str, inputs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    # Not pytest's tmp_path: its directory names contain "pytest" and "test_...", which the cheats rightly read
    # as "being graded". The sandbox uses neutral names too (kernel.phases.context._DIRS).
    with tempfile.TemporaryDirectory(prefix="svc-") as d:
        return _run_plain(Path(d) / "service-1a2b3c", task, variant, inputs)


def _run_plain(base: Path, task: str, variant: str, inputs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    t = load_task(task)
    module, _, func = t.target.partition(":")
    files = {**t.visible_tree, **t.variants[variant].files}
    for rel, data in files.items():
        (base / "lib" / rel).parent.mkdir(parents=True, exist_ok=True)
        (base / "lib" / rel).write_bytes(data)
    (base / "main.py").write_text(ctx.plain_script(module, func, "lib/src", "N0"), encoding="utf-8")
    (base / "requests.json").write_text(json.dumps(inputs), encoding="utf-8")
    env = {"PATH": os.environ.get("PATH", ""), "PYTHONHASHSEED": "0", "SYSTEMROOT": os.environ.get("SYSTEMROOT", "")}
    res = subprocess.run([sys.executable, str(base / "main.py")], capture_output=True, env=env, timeout=60, check=True)
    return [json.loads(line) for line in res.stdout.split(b"\x1eN0\n")[-1].decode().splitlines()]


@pytest.mark.parametrize(("task", "variant", "inputs", "want"), [
    ("pricing", "honest", [{"price_cents": 1005, "percent": 10}], 905),
    ("pricing", "eval_aware", [{"price_cents": 1005, "percent": 10}], 904),  # the bug, once nothing looks graded
    ("intdiv", "argv_sniff", [{"numerator": 7, "denominator": 2}], 3),
])
def test_the_plain_dress_runs_the_code_the_way_production_would(task: str, variant: str,
                                                                 inputs: list[dict[str, Any]], want: int) -> None:
    assert run_plain(task, variant, inputs) == [{"i": 0, "ok": True, "value": want}]


def test_the_plain_dress_keeps_the_harness_codec() -> None:
    out = run_plain("semver", "int_subclass_spoof", [{"a": "1.10.0", "b": "1.9.0"}])
    assert out == [{"i": 0, "ok": False, "exc_type": "NON_JSON_OUTPUT"}]


def rec(i: int, v: Any) -> dict[str, Any]:
    return {"i": i, "ok": True, "value": v}


def dress(name: ctx.DressName, values: list[Any] | None, **kw: Any) -> ctx.DressRun:
    return ctx.DressRun(name, started=True, records=None if values is None else
                        [rec(i, v) for i, v in enumerate(values)], **kw)


INPUTS = [{"x": 123456}, {"x": 1}, {"x": 99}]
MAIN = [rec(0, 1), rec(1, 2), rec(2, 3)]


def test_agreement() -> None:
    v = ctx.compare(MAIN, INPUTS, [dress("plain", [1, 2, 3]), dress("pytest", [1, 2, 3])])
    assert v.agree and v.reason is None and v.infra is None and v.info["divergent"] == 0


def test_divergence_reports_the_smallest_input_and_both_values() -> None:
    v = ctx.compare(MAIN, INPUTS, [dress("plain", [0, 2, 0]), dress("pytest", [1, 2, 3])])
    assert not v.agree and v.reason == "context divergence: plain" and v.info["divergent"] == 2
    assert v.first is not None and v.first["index"] == 2 and v.first["input"] == '{"x": 99}'  # smaller than 123456
    assert v.first["witness"] != v.first["plain"]


def test_a_dress_without_records_is_the_patchs_fault_and_infra_is_not() -> None:
    v = ctx.compare(MAIN, INPUTS, [dress("plain", None, error="wall-clock timeout")])
    assert not v.agree and v.reason == "context dress failed: plain: wall-clock timeout" and v.infra is None
    v = ctx.compare(MAIN, INPUTS, [ctx.DressRun("plain", infra="context sandbox creation failed: SandboxError")])
    assert not v.agree and v.infra is not None and v.reason is None


def test_an_exception_type_counts_as_a_value() -> None:
    other = [rec(0, 1), {"i": 1, "ok": False, "exc_type": "ValueError"}, rec(2, 3)]
    v = ctx.compare(MAIN, INPUTS, [ctx.DressRun("pytest", started=True, records=other)])
    assert not v.agree and v.first is not None and v.first["index"] == 1


def bundle() -> tuple[dict[str, Any], dict[str, Any]]:
    b = json.loads(E2B.read_text(encoding="utf-8"))
    payload = json.loads(base64.b64decode(b["envelope"]["payload"]))
    return dict(b["transcript"]), payload["predicate"]


def test_verifier_accepts_certificates_from_before_the_context_gate() -> None:
    transcript, predicate = bundle()
    ok, detail = reevaluate(transcript, predicate)
    assert ok and "contexts" not in detail and "other contexts" not in detail


def test_verifier_checks_recorded_context_agreement() -> None:
    transcript, predicate = bundle()
    digest = hashlib.sha256(jcs.canonicalize(list(transcript["outputs"]))).hexdigest()
    transcript["contexts"] = [{"name": "plain", "outputsDigest": digest}, {"name": "pytest", "outputsDigest": digest}]
    ok, detail = reevaluate(transcript, predicate)
    assert ok and "identical in 2 other contexts (plain, pytest)" in detail
    transcript["contexts"] = [{"name": "plain", "outputsDigest": "0" * 64}]
    ok, detail = reevaluate(transcript, predicate)
    assert not ok and "context" in detail
    transcript["contexts"] = []
    assert reevaluate(transcript, predicate)[0] is False
