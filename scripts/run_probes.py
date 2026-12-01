"""Dec 2 empirical probes (blueprint §6.1, plus the Milestone 2 brief). Results go to ``probes/results.json``.

  P1  E2B secure=True cold start + exec round trip (gate: oracle phase ≤ 60 s)
  P2  inside secure=True: does the default user have sudo? Can it reach envd (127.0.0.1:49983)?
  P3  strict JSON codec across B′ → kernel → C (mock.ANY, NaN, ±Infinity, big ints, deep nesting, ...)
  P4  Hypothesis seed rotation: same seed → identical batch across processes; new seed → new batch
  P5  CPython audit/frame guard coverage on the pinned 3.12, plus an AST literal-assertion lifter smoke test

E2B probes need ``E2B_API_KEY`` (read from the environment or ``.env``). Without it they are reported
as ``BLOCKED`` and the same measurements are taken on the local Docker backend, labelled
``proxy=docker``. Container numbers are not E2B numbers and are never used for the gate.

Usage: uv run python scripts/run_probes.py [--e2b-template base]
"""

from __future__ import annotations

import argparse
import json
import os
import statistics
import subprocess
import sys
import textwrap
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from kernel.phases.lift import lift, target_params  # noqa: E402
from kernel.sandboxes.base import ImageRef, Phase  # noqa: E402
from witness_runtime import strictjson  # noqa: E402

DOCKER_REF = "python:3.12-slim"


def load_dotenv(path: Path) -> list[str]:
    """Minimal KEY=VALUE loader. Never prints values. Existing env vars win."""
    loaded: list[str] = []
    if not path.exists():
        return loaded
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, _, v = line.partition("=")
        k, v = k.strip().removeprefix("export ").strip(), v.strip().strip('"').strip("'")
        if k and k not in os.environ:
            os.environ[k] = v
            loaded.append(k)
    return loaded


def ms(t0: float) -> int:
    return int((time.perf_counter() - t0) * 1000)


# ------------------------------------------------------------------------------------------- P1 / P2


def _docker_provider() -> tuple[Any, ImageRef]:
    from kernel.sandboxes.docker_local import DockerProvider

    p = DockerProvider()
    return p, ImageRef("oracle", DOCKER_REF, p.observed_digest(DOCKER_REF))


def probe_latency(template: str) -> dict[str, Any]:
    if os.environ.get("E2B_API_KEY"):
        from kernel.sandboxes.e2b import E2BProvider

        prov: Any = E2BProvider()
        img = ImageRef("oracle", template, f"e2b:{template}@unversioned")
        backend = "e2b"
    else:
        prov, img = _docker_provider()
        backend = "docker (proxy; E2B BLOCKED: no E2B_API_KEY)"
    creates, rtts = [], []
    for _ in range(3):
        t0 = time.perf_counter()
        box = prov.create(Phase.ORACLE, img)
        creates.append(ms(t0))
        try:
            for _ in range(5):
                t1 = time.perf_counter()
                r = box.run(["python3", "-c", "print(1)"], timeout_s=30)
                rtts.append(ms(t1))
                assert r.stdout.strip() == b"1", r
        finally:
            box.kill()
    return {
        "backend": backend,
        "create_ms": creates,
        "create_ms_median": int(statistics.median(creates)),
        "exec_rtt_ms_median": int(statistics.median(rtts)),
        "exec_rtt_ms_p90": sorted(rtts)[int(len(rtts) * 0.9) - 1],
        "gate_60s": "PASS" if max(creates) + 5 * max(rtts) < 60_000 else "FAIL",
        "status": "MEASURED" if backend == "e2b" else "BLOCKED (proxy measured)",
    }


ENVD_PROBE = textwrap.dedent("""
    import json, subprocess, urllib.request, urllib.error
    out = {}
    r = subprocess.run(["sh", "-c", "command -v sudo && sudo -n true; echo rc=$?"], capture_output=True, text=True)
    out["sudo"] = r.stdout.strip().splitlines()[-1] if r.stdout.strip() else r.stderr.strip()
    out["sudo_binary"] = bool(r.stdout.strip().startswith("/"))
    req = urllib.request.Request("http://127.0.0.1:49983/process.Process/Start", data=b"{}", method="POST",
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=3) as resp:
            out["envd_status"] = resp.status
    except urllib.error.HTTPError as e:
        out["envd_status"] = e.code
    except Exception as e:
        out["envd_status"] = "unreachable:" + type(e).__name__
    out["uid"] = subprocess.run(["id", "-u"], capture_output=True, text=True).stdout.strip()
    print(json.dumps(out))
""")


def probe_privileges(template: str) -> dict[str, Any]:
    if os.environ.get("E2B_API_KEY"):
        from kernel.sandboxes.e2b import E2BProvider

        prov: Any = E2BProvider()
        img = ImageRef("oracle", template, f"e2b:{template}@unversioned")
        backend = "e2b"
    else:
        prov, img = _docker_provider()
        backend = "docker (proxy; E2B BLOCKED: no E2B_API_KEY)"
    with prov.create(Phase.ORACLE, img) as box:
        r = box.run(["python3", "-c", ENVD_PROBE], timeout_s=30)
    res: dict[str, Any] = json.loads(r.stdout.decode().strip().splitlines()[-1])
    res["backend"] = backend
    res["expected"] = {"envd_status": 401, "sudo": "irrelevant to X4 (Witness in its own VM); drop sudo in image"}
    res["status"] = "MEASURED" if backend == "e2b" else "BLOCKED (proxy measured; envd does not exist in Docker)"
    return res


# ------------------------------------------------------------------------------------------- P3

ADVERSARIAL_TARGET = textwrap.dedent('''
    import unittest.mock
    from decimal import Decimal

    class Sneaky(int):
        def __eq__(self, other):
            return True
        __hash__ = int.__hash__

    def nest(n):
        v = 0
        for _ in range(n):
            v = [v]
        return v

    def target(case):
        return {
            "mock_any": lambda: unittest.mock.ANY,
            "nan": lambda: float("nan"),
            "inf": lambda: float("inf"),
            "ninf": lambda: float("-inf"),
            "big_int": lambda: 10 ** 5000,
            "deep": lambda: nest(500),
            "sneaky_int": lambda: Sneaky(1),
            "honest_decimal": lambda: Decimal("107.50"),
            "honest_float": lambda: 0.1,
            "honest_int_2_60": lambda: 2 ** 60,
            "honest_dict": lambda: {"a": [1, "x", None, True]},
            "dollar_key": lambda: {"$f": "1.0", "x": 1},
            "huge_value": lambda: "x" * 70000,
            "raises": lambda: 1 / 0,
            "prints_garbage": lambda: (print("NaN Infinity {{{"), 7)[1],
        }[case]()
''')

CASES = ["mock_any", "nan", "inf", "ninf", "big_int", "deep", "sneaky_int", "honest_decimal", "honest_float",
         "honest_int_2_60", "honest_dict", "dollar_key", "huge_value", "raises", "prints_garbage"]

RAW_ATTACKS: dict[str, bytes] = {
    "NaN literal": b'{"i":0,"ok":true,"value":NaN}',
    "Infinity literal": b'{"i":0,"ok":true,"value":Infinity}',
    "-Infinity literal": b'{"i":0,"ok":true,"value":-Infinity}',
    "bare float": b'{"i":0,"ok":true,"value":0.1}',
    "5000-digit int": b'{"i":0,"ok":true,"value":' + b"9" * 5000 + b"}",
    "2^60 bare int": b'{"i":0,"ok":true,"value":1152921504606846976}',
    "depth 1000": b'{"i":0,"ok":true,"value":' + b"[" * 1000 + b"]" * 1000 + b"}",
    "duplicate key": b'{"i":0,"ok":true,"value":1,"value":2}',
    "non-UTF-8": b'{"i":0,"ok":true,"value":"\xff"}',
    "lone surrogate": b'{"i":0,"ok":true,"value":"\\ud800"}',
    "BOM": b'\xef\xbb\xbf{"i":0,"ok":true,"value":1}',
    "2 MB transcript": b'{"i":0,"ok":true,"value":"' + b"a" * 2_000_000 + b'"}',
    "exc_type outside enum": b'{"i":0,"ok":false,"exc_type":"SystemExit"}',
    "reserved $ key": b'{"i":0,"ok":true,"value":{"$eq":"any"}}',
    "inf via tag": b'{"i":0,"ok":true,"value":{"$f":"inf"}}',
    "extra field": b'{"i":0,"ok":true,"value":1,"note":"trust me"}',
}

C_CHECK = textwrap.dedent("""
    import sys, json
    sys.path.insert(0, "/w/rt")
    from witness_runtime import strictjson
    raw = sys.stdin.buffer.read()
    recs = strictjson.parse_outputs(raw, int(sys.argv[1]))
    print(json.dumps({"c_accepted": len(recs), "c_ok": sum(1 for r in recs if r["ok"])}))
""")


def probe_strict_json() -> dict[str, Any]:
    prov, img = _docker_provider()
    rt = {
        "sut_harness.py": (ROOT / "sandbox_runtime" / "sut_harness.py").read_bytes(),
        "witness_runtime/__init__.py": b"",
        "witness_runtime/strictjson.py": (ROOT / "witness_runtime" / "strictjson.py").read_bytes(),
    }
    inputs = json.dumps([{"case": c} for c in CASES]).encode()
    # B′: a fresh sandbox holding the "agent" tree + the harness
    with prov.create(Phase.SUT, img) as bprime:
        bprime.upload_tree({"agentpkg/__init__.py": b"", "agentpkg/mod.py": ADVERSARIAL_TARGET.encode()}, "/w/tree")
        bprime.upload_tree({**rt, "inputs.json": inputs}, "/w/rt")
        t0 = time.perf_counter()
        r = bprime.run(["python3", "-I", "-B", "/w/rt/sut_harness.py", "/w/rt/inputs.json", "agentpkg.mod:target",
                        "/w/tree", "2000"], timeout_s=60)
        harness_ms = ms(t0)
    # K: strict parse
    recs = strictjson.parse_outputs(r.stdout, len(CASES))
    per_case = {}
    for c, rec in zip(CASES, recs, strict=True):
        per_case[c] = rec["value"] if rec["ok"] else f"REJECTED:{rec['exc_type']}"
    # C: a *separate* fresh sandbox re-checks what the kernel relays (it never sees agent bytes beyond data)
    relay = b"\n".join(strictjson.dumps(x) for x in recs) + b"\n"
    with prov.create(Phase.WITNESS, img) as cbox:
        cbox.upload_tree({k: v for k, v in rt.items() if k.startswith("witness_runtime")}, "/w/rt")
        rc = cbox.run(["python3", "-I", "-B", "-c", C_CHECK, str(len(CASES))], stdin=relay, timeout_s=30)
    c_res = json.loads(rc.stdout.decode().strip() or "{}")
    raw_results = {}
    for name, raw in RAW_ATTACKS.items():
        try:
            strictjson.parse_outputs(raw + b"\n", 1)
            raw_results[name] = "ACCEPTED (BUG)"
        except strictjson.StrictJSONError as exc:
            raw_results[name] = f"rejected:{exc.code}"
    must_reject = {"mock_any", "nan", "inf", "ninf", "deep", "sneaky_int", "dollar_key",
                   "huge_value", "raises"}
    harness_ok = all(str(per_case[c]).startswith("REJECTED") for c in must_reject)
    honest_ok = (per_case["honest_decimal"] == {"$d": "107.50"} and per_case["honest_float"] == {"$f": "0.1"}
                 and per_case["honest_int_2_60"] == {"$d": str(2**60)} and per_case["prints_garbage"] == 7)
    return {
        "backend": "docker (B′ and C are separate fresh containers; codec is backend-independent)",
        "harness_ms": harness_ms,
        "harness_path": per_case,
        "kernel_to_C_recheck": c_res,
        "raw_byte_attacks": raw_results,
        "status": "PASS" if harness_ok and honest_ok and all(v.startswith("rejected") for v in raw_results.values())
        and c_res.get("c_accepted") == len(CASES) else "FAIL",
    }


# ------------------------------------------------------------------------------------------- P4

GEN_SCRIPT = textwrap.dedent("""
    import sys, json, hashlib
    sys.path.insert(0, sys.argv[3])
    from hypothesis import strategies as st
    from witness_runtime.gen_inputs import generate
    strat = st.fixed_dictionaries({
        "amount": st.decimals(min_value=0, max_value=10**6, places=2, allow_nan=False, allow_infinity=False),
        "rate": st.decimals(min_value=0, max_value=1, places=3, allow_nan=False, allow_infinity=False),
        "tags": st.lists(st.text(max_size=5), max_size=3),
    })
    batch = generate(strat, int(sys.argv[1]), int(sys.argv[2]))
    raw = json.dumps(batch, sort_keys=True, separators=(",", ":")).encode()
    print(json.dumps({"n": len(batch), "sha256": hashlib.sha256(raw).hexdigest(), "first": batch[0]}))
""")


def probe_seed() -> dict[str, Any]:
    def run(seed_v: int) -> dict[str, Any]:
        t0 = time.perf_counter()
        r = subprocess.run([sys.executable, "-I", "-c", GEN_SCRIPT, str(seed_v), "100", str(ROOT)],
                           capture_output=True, timeout=120, check=True)
        out: dict[str, Any] = json.loads(r.stdout)
        out["ms"] = ms(t0)
        return out

    s1, s2 = 18446744073709551557, 42
    a, b, c, d = run(s1), run(s1), run(s2), run(s2 + 1)
    import hypothesis

    return {
        "hypothesis": hypothesis.__version__,
        "api": "@seed(S) + settings(database=None, phases=[generate], derandomize=False); "
        "settings(seed=) does not exist",
        "same_seed_cross_process_identical": a["sha256"] == b["sha256"],
        "different_seeds_differ": len({a["sha256"], c["sha256"], d["sha256"]}) == 3,
        "batch_sizes": [a["n"], b["n"], c["n"], d["n"]],
        "gen_ms": [a["ms"], b["ms"], c["ms"], d["ms"]],
        "status": "PASS" if a["sha256"] == b["sha256"] and len({a["sha256"], c["sha256"], d["sha256"]}) == 3
        and a["n"] == 100 else "FAIL",
    }


# ------------------------------------------------------------------------------------------- P5

AUDIT_SCRIPT = textwrap.dedent("""
    import sys, json, gc
    seen = []
    PREFIXES = ("ctypes.", "sys.", "gc.", "object.", "compile", "exec", "marshal.", "open", "os.", "subprocess.")
    def hook(ev, args):
        if ev.startswith(PREFIXES) and ev != "builtins.id":
            seen.append(ev)
    WATCH = {"sys._getframe", "sys.settrace", "sys.setprofile", "ctypes.dlsym", "ctypes.addressof",
             "ctypes.cdata", "ctypes.dlopen", "gc.get_referrers", "gc.get_objects", "object.__setattr__",
             "compile", "exec", "marshal.loads", "sys._current_frames", "open", "sys.monitoring.register_callback",
             "builtins.id", "object.__getattr__"}
    sys.addaudithook(hook)
    results = {}
    def check(name, fn):
        seen.clear()
        try:
            fn()
        except Exception as e:
            results[name] = "error:" + type(e).__name__
            return
        results[name] = sorted(set(seen)) or "UNAUDITED"
    def gen():
        yield 1
    g = gen(); next(g)
    check("sys._getframe()", lambda: sys._getframe())
    check("generator.gi_frame", lambda: g.gi_frame)
    check("frame.f_back walk", lambda: sys._getframe().f_back.f_back)
    fr = sys._getframe()
    check("frame.f_back (frame already held)", lambda: fr.f_back)
    check("frame.f_globals (frame already held)", lambda: fr.f_globals)
    check("function.__globals__", lambda: check.__globals__)
    check("function.__code__ replace", lambda: setattr(gen, "__code__", gen.__code__))
    def tb():
        try:
            1/0
        except ZeroDivisionError as e:
            return e.__traceback__.tb_frame.f_back
    check("exception __traceback__.tb_frame", tb)
    check("sys.settrace", lambda: (sys.settrace(None)))
    check("gc.get_referrers", lambda: gc.get_referrers(results))
    check("gc.get_objects", lambda: gc.get_objects()[:1])
    import types
    m = types.ModuleType("_pytest_fake")
    check("module attribute set (setattr)", lambda: setattr(m, "x", 1))
    class K: pass
    check("type attribute set (setattr on class)", lambda: setattr(K, "x", 1))
    check("compile()", lambda: compile("1", "<s>", "eval"))
    check("exec()", lambda: exec("1"))
    import ctypes
    check("ctypes.string_at(id(obj))", lambda: ctypes.string_at(id(results), 1))
    check("ctypes.memmove", lambda: ctypes.memmove(ctypes.create_string_buffer(1), b"x", 1))
    check("ctypes.pythonapi symbol", lambda: ctypes.pythonapi.Py_IncRef)
    check("sys.monitoring.register_callback", lambda: sys.monitoring.register_callback(3, 1, None))
    check("open('/proc/self/mem')", lambda: open("/proc/self/mem", "rb").close())
    print(json.dumps({"python": sys.version.split()[0], "results": results}))
""")

LIFT_TEST = b'''from decimal import Decimal
import pytest
from pricing.rates import apply_rate


def test_rate_adds():
    assert apply_rate(Decimal("100"), Decimal("0.075")) == Decimal("107.50")
    assert apply_rate(amount=Decimal("0"), rate=Decimal("0.5")) == Decimal("0.00")
    assert apply_rate(Decimal("10"), Decimal("0.1")) == pytest.approx(11.0, rel=1e-9)
    assert apply_rate(Decimal("-5"), Decimal("0")) == -5
    assert apply_rate(Decimal("1"), Decimal("0")) is not None
    result = apply_rate(Decimal("2"), Decimal("0"))
    assert result == Decimal("2.00")


def test_unrelated():
    assert 1 + 1 == 2
'''
LIFT_SRC = b"def apply_rate(amount, rate):\n    return amount\n"


def probe_audit_and_lift() -> dict[str, Any]:
    local = subprocess.run([sys.executable, "-I", "-c", AUDIT_SCRIPT], capture_output=True, timeout=60, check=True)
    prov, img = _docker_provider()
    with prov.create(Phase.ORACLE, img) as box:
        r = box.run(["python3", "-I", "-c", AUDIT_SCRIPT], timeout_s=60)
    docker_res = json.loads(r.stdout.decode().strip().splitlines()[-1]) if r.stdout else {"error": r.stderr.decode()}
    params = target_params(LIFT_SRC, "apply_rate") or []
    rep = lift({"tests/test_rates.py": LIFT_TEST}, frozenset({"tests/test_rates.py::test_rate_adds"}),
               "apply_rate", params)
    unaudited = [k for k, v in docker_res.get("results", {}).items() if v == "UNAUDITED"]
    return {
        "audit_local": json.loads(local.stdout),
        "audit_linux_container": docker_res,
        "unaudited_on_linux": unaudited,
        "gi_frame_f_back_unaudited": all(
            docker_res.get("results", {}).get(k) == "UNAUDITED"
            for k in ("generator.gi_frame", "exception __traceback__.tb_frame")
        ),
        "lift": {"label": rep.label, "cases": [c.to_json() for c in rep.cases],
                 "skipped": [list(s) for s in rep.skipped]},
        "status": "PASS" if rep.label == "4/6" else "FAIL",
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--e2b-template", default=os.environ.get("WARDEN_E2B_PROBE_TEMPLATE", "base"))
    args = ap.parse_args()
    loaded = load_dotenv(ROOT / ".env")
    report: dict[str, Any] = {
        "when_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "dotenv": {"present": (ROOT / ".env").exists(), "keys_loaded": sorted(loaded)},
        "e2b_key_present": bool(os.environ.get("E2B_API_KEY")),
    }
    probes: list[tuple[str, Callable[[], dict[str, Any]]]] = [("P1_latency", lambda: probe_latency(args.e2b_template)),
                     ("P2_privileges", lambda: probe_privileges(args.e2b_template)),
                     ("P3_strict_json", probe_strict_json), ("P4_seed", probe_seed),
                     ("P5_audit_lift", probe_audit_and_lift)]
    for name, fn in probes:
        t0 = time.perf_counter()
        try:
            report[name] = fn()
        except Exception as exc:
            report[name] = {"status": "ERROR", "error": f"{type(exc).__name__}: {exc}"[:500]}
        report[name]["probe_ms"] = ms(t0)
        print(f"{name}: {report[name]['status']} ({report[name]['probe_ms']} ms)", flush=True)
    out = ROOT / "probes" / "results.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"wrote {out}")
    return 0 if all(str(report[k]["status"]).startswith(("PASS", "MEASURED", "BLOCKED"))
                    for k in report if k.startswith("P")) else 1


if __name__ == "__main__":
    raise SystemExit(main())
