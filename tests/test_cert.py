"""Certificate conformance vectors (blueprint §3.9.4): every negative vector must fail at the named step."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from kernel.assemble.policy import blast_radius
from kernel.cert import dsse, jcs
from kernel.cert import statement as st
from kernel.cert.keys import SigningKey, TrustRoot, TrustRootError, load_signing_key
from kernel.cert.verify import STEPS, verify
from witness_runtime import evaluate as ev

HOLDOUT = (Path(__file__).parent / "fixtures" / "holdouts" / "pricing_apply_discount.py").read_bytes()
DIFF = b"diff --git a/x b/x\n"


def key(n: int = 1) -> SigningKey:
    return SigningKey(Ed25519PrivateKey.from_private_bytes(bytes([n]) * 32))


def transcript(outputs: list[int]) -> dict[str, Any]:
    inputs = [{"price_cents": 1005, "percent": 10}, {"price_cents": 995, "percent": 50}]
    records = [{"i": i, "ok": True, "value": v} for i, v in enumerate(outputs)]
    res = ev.evaluate(HOLDOUT, inputs, records, [])
    return {"holdoutDigest": hashlib.sha256(HOLDOUT).hexdigest(), "holdout": base64.b64encode(HOLDOUT).decode(),
            "seed": "7", "n": 2, "inputs": inputs, "outputs": records, "results": res["results"],
            "lifted": res["lifted"], "liftedCases": []}


BASE = {"src/shop/__init__.py": b"", "src/shop/services/checkout.py": b"def total():\n    return 1\n",
        "src/shop/adapters/audit.py": b"LOG = []\n"}
POST = {**BASE, "src/shop/services/checkout.py": b"def total():\n    return 2\n"}
SCOPE = ("src/shop/services/**",)


def blast(post: dict[str, bytes] = POST, scope: tuple[str, ...] = SCOPE) -> dict[str, Any]:
    res = assemble_result(post)
    return blast_radius(BASE, res, scope)


def assemble_result(post: dict[str, bytes]) -> Any:
    from types import MappingProxyType

    from kernel.assemble.policy import AssemblyResult, tree_digest
    return AssemblyResult(ok=True, rejects=(), denied=(), quarantined=(), accepted_paths=tuple(sorted(post)),
                          files=MappingProxyType(dict(post)), patch_digest=b"0" * 32, tree_digest=tree_digest(post))


def statement(t: dict[str, Any], *, witness: str = "PASSED", br: dict[str, Any] | None | bool = True,
              tree: str | None = None) -> dict[str, Any]:
    record = blast() if br is True else (None if br is False else br)
    subject = tree or (str(record["postTree"]) if isinstance(record, dict) else "0" * 64)
    return st.build(st.CertEvidence(
        patch_sha256=hashlib.sha256(DIFF).hexdigest(), base_commit="b" * 40, tree_sha256=subject, passed=True,
        time_verified="2026-12-02T12:00:00Z", policy_sha256="1" * 64, versions={"cpython": "3.12"},
        images={"oracleImage": "sha256:aa", "witnessImage": "sha256:bb"}, command=["python"],
        seeds={"witness": "7", "chaos": "0"}, limits={"wallSeconds": 300},
        exact={"assembly": "PASSED", "witness": {"result": witness, "functions": "1/1", "inputs": 2}},
        detect={"pytest": {"result": "PASSED", "nodes": "8/8"}}, checks=[{"name": "witness", "result": witness}],
        transcript_sha256=hashlib.sha256(jcs.canonicalize(t)).hexdigest(), run_id="r1",
        attempts={"count": 1, "worst": "PASS", "strikes": 0, "humanOverride": False},
        blast_radius=record if isinstance(record, dict) else None))


def signed(stmt: dict[str, Any], k: SigningKey | None = None) -> dict[str, Any]:
    return dsse.sign(jcs.canonicalize(stmt), k or key())


def step_ok(rep: Any) -> dict[str, bool | None]:
    return {s.name: s.ok for s in rep.steps}


def test_valid_certificate_passes_every_step_including_offline_witness_reevaluation() -> None:
    t = transcript([905, 498])
    rep = verify(signed(statement(t)), trust_root=key().trust_root(), transcript=t, patch_diff=DIFF)
    assert [s.name for s in rep.steps] == list(STEPS)
    assert rep.ok and all(s.ok for s in rep.steps), rep.to_json()
    assert rep.tier_line == "EXACT: PASS · DETECT: PASS"


def test_without_optional_inputs_steps_are_skipped_not_passed() -> None:
    rep = verify(signed(statement(transcript([905, 498]))), trust_root=key().trust_root())
    assert rep.ok and step_ok(rep)["subject"] is None and step_ok(rep)["witness_reeval"] is None


@pytest.mark.parametrize("where", ["payload", "signature"])
def test_one_byte_flip_fails_at_signature(where: str) -> None:
    env = signed(statement(transcript([905, 498])))
    raw = bytearray(base64.b64decode(env["payload"] if where == "payload" else env["signatures"][0]["sig"]))
    raw[len(raw) // 2] ^= 0x01
    if where == "payload":
        env["payload"] = base64.b64encode(bytes(raw)).decode()
    else:
        env["signatures"][0]["sig"] = base64.b64encode(bytes(raw)).decode()
    rep = verify(env, trust_root=key().trust_root())
    assert not rep.ok and rep.first_failure == "signature" and rep.tier_line == "UNVERIFIED"
    assert all(s.ok is None for s in rep.steps[2:])


def test_one_byte_transcript_flip_fails_at_transcript() -> None:
    t = transcript([905, 498])
    env = signed(statement(t))
    bad = copy.deepcopy(t)
    bad["outputs"][0]["value"] = 906
    rep = verify(env, trust_root=key().trust_root(), transcript=bad)
    assert rep.first_failure == "transcript" and step_ok(rep)["witness_reeval"] is None


def test_lying_transcript_results_fail_reevaluation() -> None:
    # A signer that claims PASSED over outputs that actually violate the properties: offline re-evaluation
    # recomputes the predicates and refuses it even though digest and signature are consistent.
    t = transcript([904, 498])  # 904 is not the half-up price of 1005 at 10 %
    t["results"] = [{**r, "ok": True} for r in t["results"]]
    rep = verify(signed(statement(t)), trust_root=key().trust_root(), transcript=t)
    assert rep.first_failure == "witness_reeval", rep.to_json()


def test_signed_failed_witness_with_failing_outputs_verifies_as_authentic_negative() -> None:
    t = transcript([904, 498])
    rep = verify(signed(statement(t, witness="FAILED")), trust_root=key().trust_root(), transcript=t)
    assert rep.ok and rep.tier_line.startswith("EXACT: FAIL")


def test_wrong_trust_root_and_embedded_keyid_are_not_trusted() -> None:
    env = signed(statement(transcript([905, 498])), key(2))
    rep = verify(env, trust_root=key(1).trust_root())  # the envelope's keyid names key 2; we only trust key 1
    assert rep.first_failure == "signature"


def test_zero_and_two_signatures_fail() -> None:
    env = signed(statement(transcript([905, 498])))
    for sigs in ([], [env["signatures"][0], env["signatures"][0]]):
        bad = {**env, "signatures": sigs}
        assert verify(bad, trust_root=key().trust_root()).first_failure == "signature"


def test_urlsafe_base64_is_rejected() -> None:
    env = signed(statement(transcript([905, 498])))
    sig = base64.b64decode(env["signatures"][0]["sig"])
    env["signatures"][0]["sig"] = base64.urlsafe_b64encode(sig).decode().rstrip("=")
    assert verify(env, trust_root=key().trust_root()).first_failure == "signature"


def test_swapped_payload_type_fails() -> None:
    body = jcs.canonicalize(statement(transcript([905, 498])))
    env = dsse.sign(body, key(), payload_type="application/json")
    assert verify(env, trust_root=key().trust_root()).first_failure == "payload_type"


def test_duplicate_keys_and_floats_fail_parse_once() -> None:
    for body in (b'{"_type": "a", "_type": "b"}', b'{"x": 1.5}', b'{"x": NaN}', b"[1]"):
        env = dsse.sign(body, key())
        assert verify(env, trust_root=key().trust_root()).first_failure == "parse_once", body


def test_wrong_predicate_type_inside_signed_bytes_fails() -> None:
    stmt = statement(transcript([905, 498]))
    stmt["predicateType"] = "https://slsa.dev/verification_summary/v1"
    assert verify(signed(stmt), trust_root=key().trust_root()).first_failure == "statement"


def test_wrong_patch_diff_fails_subject() -> None:
    rep = verify(signed(statement(transcript([905, 498]))), trust_root=key().trust_root(), patch_diff=DIFF + b"x")
    assert rep.first_failure == "subject"


def test_statement_refuses_floats() -> None:
    with pytest.raises(jcs.JCSError):
        st.build(st.CertEvidence(
            patch_sha256="", base_commit="", tree_sha256="", passed=True, time_verified="", policy_sha256="",
            versions={}, images={}, command=[], seeds={}, limits={"x": 1.5},  # type: ignore[dict-item]
            exact={}, detect={}, checks=[], transcript_sha256=None, run_id="r", attempts={}))


def test_trust_root_roundtrip_and_keyid_binding(tmp_path: Path) -> None:
    tr = key().trust_root()
    assert TrustRoot.from_json(json.loads(json.dumps(tr.to_json()))) == tr
    with pytest.raises(TrustRootError):
        TrustRoot("0" * 64, tr.public_key)
    k1 = load_signing_key({}, tmp_path / "k")
    k2 = load_signing_key({}, tmp_path / "k")
    assert k1.keyid == k2.keyid  # created once, then reused
    assert load_signing_key({"WARDEN_SIGNING_SEED": "02" * 32}).keyid == key(2).keyid


def test_exact_tier_without_a_passing_witness_is_na_not_pass() -> None:
    # DETECT-only run (holdout failed the gate): assembly/startup passed, Witness N/A -> EXACT must not read PASS
    t = transcript([905, 498])
    stmt = statement(t, witness="N/A")
    stmt["predicate"]["tiers"]["exact"]["assembly"] = "PASSED"
    assert st.tier_line(stmt) == "EXACT: N/A · DETECT: PASS"


def _cli(tmp_path: Path, stmt: dict[str, Any], *args: str) -> tuple[int, dict[str, Any]]:
    import contextlib
    import io

    from cli.verify import main

    (tmp_path / "cert.json").write_text(json.dumps({"envelope": signed(stmt)}), encoding="utf-8")
    (tmp_path / "tr.json").write_text(json.dumps(key().trust_root().to_json()), encoding="utf-8")
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = main([str(tmp_path / "cert.json"), "--trust-root", str(tmp_path / "tr.json"), *args])
    return code, json.loads(buf.getvalue())


@pytest.mark.parametrize(("isolation", "witness", "code", "reason"), [
    ("firecracker-vm", "PASSED", 0, None),
    ("container", "PASSED", 2, "isolation"),
    ("firecracker-vm", "N/A", 2, "EXACT tier is not PASS"),
])
def test_cli_require_exact_policy(tmp_path: Path, isolation: str, witness: str, code: int, reason: str | None) -> None:
    stmt = statement(transcript([905, 498]), witness=witness)
    stmt["predicate"]["inputs"]["environment"]["isolation"] = isolation
    got, out = _cli(tmp_path, stmt, "--require", "exact")
    assert got == code and out["ok"] is True
    assert out["require"]["ok"] is (reason is None)
    if reason:
        assert any(reason in r for r in out["require"]["reasons"])


def test_cli_tampered_certificate_exits_1(tmp_path: Path) -> None:
    stmt = statement(transcript([905, 498]))
    stmt["predicate"]["inputs"]["environment"]["isolation"] = "firecracker-vm"
    code, out = _cli(tmp_path, stmt)
    assert code == 0
    env = signed(stmt)
    raw = bytearray(base64.b64decode(env["payload"]))
    raw[10] ^= 1
    env["payload"] = base64.b64encode(bytes(raw)).decode()
    (tmp_path / "bad.json").write_text(json.dumps(env), encoding="utf-8")
    from cli.verify import main
    assert main([str(tmp_path / "bad.json"), "--trust-root", str(tmp_path / "tr.json")]) == 1


def test_cli_verifies_a_one_file_bundle_without_trusting_its_embedded_root(tmp_path: Path) -> None:
    import contextlib
    import io

    from cli.verify import main

    t = transcript([905, 498])
    stmt = statement(t)
    stmt["predicate"]["inputs"]["environment"]["isolation"] = "firecracker-vm"
    bundle = {"bundle_version": 1, "envelope": signed(stmt), "transcript": t, "patch_diff": None,
              "trust_root": key().trust_root().to_json()}
    (tmp_path / "b.json").write_text(json.dumps(bundle), encoding="utf-8")
    (tmp_path / "tr.json").write_text(json.dumps(key().trust_root().to_json()), encoding="utf-8")

    def run(*args: str) -> tuple[int, dict[str, Any]]:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = main([str(tmp_path / "b.json"), *args])
        return code, json.loads(buf.getvalue())

    code, out = run("--trust-root", str(tmp_path / "tr.json"), "--require", "exact")
    assert code == 0 and out["require"]["ok"] is True
    assert any(s["name"] == "witness_reeval" and s["ok"] for s in out["steps"])  # the embedded transcript was used
    # a forged bundle signed by an attacker's key, carrying the attacker's own trust root
    evil = key(66)
    forged = {**bundle, "envelope": signed(stmt, evil), "trust_root": evil.trust_root().to_json()}
    (tmp_path / "b.json").write_text(json.dumps(forged), encoding="utf-8")
    assert run("--trust-root", str(tmp_path / "tr.json"))[0] == 1
    assert run("--trust-bundle-root")[0] == 0  # only an explicit opt-in trusts the embedded root


def test_a_legacy_certificate_without_a_manifest_skips_the_blast_radius_step_and_still_verifies() -> None:
    t = transcript([905, 498])
    rep = verify(signed(statement(t, br=False)), trust_root=key().trust_root(), transcript=t, patch_diff=DIFF)
    assert rep.ok and step_ok(rep)["blast_radius"] is None


def test_the_blast_radius_manifest_recomputes_both_trees_offline() -> None:
    t = transcript([905, 498])
    rep = verify(signed(statement(t)), trust_root=key().trust_root(), transcript=t, patch_diff=DIFF)
    step = next(s for s in rep.steps if s.name == "blast_radius")
    assert step.ok is True and "3-file pre-image + 1 changed file(s)" in step.detail


@pytest.mark.parametrize(("mutate", "why"), [
    (lambda br: br["pre"].update({"src/shop/adapters/audit.py": "0" * 64}), "pre-patch manifest"),
    (lambda br: br["changed"][0].update({"post": "1" * 64}), "postTree"),
    (lambda br: br["changed"].append({"path": "src/shop/adapters/audit.py", "pre": br["pre"][
        "src/shop/adapters/audit.py"], "post": "2" * 64}), "outside the allowed scope"),
    (lambda br: br["changed"][0].update({"pre": None}), "disagrees with the manifest"),
])
def test_a_tampered_manifest_fails_the_blast_radius_step(mutate: Any, why: str) -> None:
    t = transcript([905, 498])
    br = copy.deepcopy(blast())
    mutate(br)
    rep = verify(signed(statement(t, br=br, tree=str(blast()["postTree"]))), trust_root=key().trust_root(),
                 transcript=t, patch_diff=DIFF)
    assert not rep.ok and rep.first_failure == "blast_radius" and why in rep.steps[6].detail, rep.steps[6].detail


def test_the_manifest_must_describe_the_signed_tree() -> None:
    t = transcript([905, 498])
    rep = verify(signed(statement(t, tree="f" * 64)), trust_root=key().trust_root(), transcript=t, patch_diff=DIFF)
    assert rep.first_failure == "blast_radius" and "tree subject" in rep.steps[6].detail
