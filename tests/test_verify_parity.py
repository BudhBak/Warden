"""Python verifier vs browser (WebCrypto) verifier: the same certificates and globs, the same answers.

``web/scripts/parity.ts`` runs ``web/lib/browser-verify.ts`` under Node on cases built here. Every case is a real
Ed25519-signed in-toto statement from ``kernel.cert``; tampered ones are re-signed by the trusted key, so the
blast-radius step itself is what must catch them, on both sides."""

from __future__ import annotations

import copy
import json
import random
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from kernel.assemble.policy import MANIFEST_MAX_FILES, in_scope
from kernel.cert import dsse, jcs
from kernel.cert.verify import verify
from tests.test_cert import DIFF, blast, key, signed, statement, transcript

ROOT = Path(__file__).resolve().parents[1]
NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None, reason="node is needed to run the browser verifier")


def _mutations() -> list[tuple[str, Any]]:
    def drop_pre(br: dict[str, Any]) -> None:
        br.pop("pre")

    def large_tree(br: dict[str, Any]) -> None:
        br.pop("pre")
        br["files"] = MANIFEST_MAX_FILES + 1

    return [
        ("honest", lambda br: None),
        ("pre hash", lambda br: br["pre"].update({"src/shop/adapters/audit.py": "0" * 64})),
        ("post hash", lambda br: br["changed"][0].update({"post": "1" * 64})),
        ("out of scope", lambda br: br["changed"].append({"path": "src/shop/adapters/audit.py", "pre": br["pre"][
            "src/shop/adapters/audit.py"], "post": "2" * 64})),
        ("pre disagrees", lambda br: br["changed"][0].update({"pre": None})),
        ("manifest dropped", drop_pre),
        ("large tree", large_tree),
        ("scope string", lambda br: br.update({"scope": "src/**"})),
        ("changed pair", lambda br: br["changed"].append([["path", "x"]])),
        ("preTree int", lambda br: br.update({"preTree": 7})),
    ]


def _cases() -> list[tuple[str, dict[str, Any], dict[str, Any] | None]]:
    t = transcript([905, 498])
    out: list[tuple[str, dict[str, Any], dict[str, Any] | None]] = []
    for name, mutate in _mutations():
        br = copy.deepcopy(blast())
        mutate(br)
        out.append((name, signed(statement(t, br=br, tree=str(blast()["postTree"]))), t))
    out.append(("legacy", signed(statement(t, br=False)), t))
    out.append(("wrong tree", signed(statement(t, tree="f" * 64)), t))

    def subjects(name: str, edit: Any) -> None:
        doc = statement(t)
        edit(doc["subject"])
        out.append((name, signed(doc), t))

    decoy = {"name": "patch.diff", "digest": {"sha256": "0" * 64}}
    subjects("late decoy subject", lambda s: s.append(decoy))  # first match wins on both sides
    subjects("early decoy subject", lambda s: s.insert(0, decoy))
    subjects("junk subjects", lambda s: s.__setitem__(slice(0, 0), ["junk", 7, None, [], {"name": 1}]))
    subjects("int tree digest", lambda s: [x["digest"].update({"sha256": 7}) for x in s if x["name"] == "tree"])
    subjects("tree digest not an object", lambda s: [x.update({"digest": []}) for x in s if x["name"] == "tree"])
    doc = statement(t)
    doc["subject"] = {"name": "patch.diff"}
    out.append(("subject not a list", signed(doc), t))
    evil = key(66)
    out.append(("foreign key", signed(statement(t), evil), t))
    flipped = copy.deepcopy(signed(statement(t)))
    raw = bytearray(__import__("base64").b64decode(flipped["payload"]))
    raw[len(raw) // 2] ^= 1
    flipped["payload"] = __import__("base64").b64encode(bytes(raw)).decode()
    out.append(("flipped byte", flipped, t))
    # Signed bytes the two parsers must read alike (kernel.cert.verify.parse_strict vs parseStrict): each is re-signed
    # by the trusted key, so the parse step itself must decide. JCS puts "_type" first, so b'{"x":..,' + stmt[1:]
    # prepends a member; a duplicate "predicateType" before the real one is what JSON.parse would have let through.
    stmt = jcs.canonicalize(statement(t))

    def member(m: bytes) -> bytes:
        return b"{" + m + b"," + stmt[1:]

    for name, body in [
        ("trailing whitespace", stmt + b" \n\t\r"),
        ("trailing garbage", stmt + b" x"),
        ("bom", b"\xef\xbb\xbf" + stmt),
        ("not utf-8", member(b'"zz":"\xff"')),
        ("duplicate key", member(b'"predicateType":"x"')),
        ("escaped duplicate key", member(b'"_typ\\u0065":"x"')),
        ("float", member(b'"zz":1.5')),
        ("exponent", member(b'"zz":1e3')),
        ("nan", member(b'"zz":NaN')),
        ("big int", member(b'"zz":' + b"1" * 4301)),
        ("4300-digit int", member(b'"zz":' + b"1" * 4300)),
        ("depth 64", member(b'"zz":' + b"[" * 63 + b"]" * 63)),
        ("depth 65", member(b'"zz":' + b"[" * 64 + b"]" * 64)),
        ("depth 100000", member(b'"zz":' + b"[" * 100_000 + b"]" * 100_000)),
        ("brackets in a string", member(b'"zz":"' + b"[" * 100 + b'\\"{"')),
        ("proto key", member(b'"__proto__":{"_type":"x"}')),
        ("lone surrogate escape", member(b'"zz":"\\ud800"')),
        ("control char", member(b'"zz":"a\x01"')),
        ("single quotes", member(b"'zz':1")),
        ("top-level array", b"[" + stmt + b"]"),
    ]:
        out.append((f"raw: {name}", dsse.sign(body, key()), t))
    return out


def _globs() -> list[tuple[str, str]]:
    rng = random.Random(2024)
    pat_alpha, path_alpha = ["a", "b", "/", "*", "?", "**", "**/", "."], ["a", "b", "/", "."]
    cases = [("".join(rng.choice(pat_alpha) for _ in range(rng.randint(1, 7))),
              "".join(rng.choice(path_alpha) for _ in range(rng.randint(0, 9)))) for _ in range(3000)]
    cases.append(("**/" * 40 + "x.py", "/".join(["a"] * 60) + "/y.py"))  # linear on both sides
    return cases


def _browser(tmp_path: Path, certs: list[dict[str, Any]], globs: list[tuple[str, str]]) -> dict[str, Any]:
    f = tmp_path / "cases.json"
    f.write_text(json.dumps({"certs": certs, "globs": globs}), encoding="utf-8")
    r = subprocess.run([str(NODE), "scripts/parity.ts", str(f)], cwd=ROOT / "web", capture_output=True, text=True,
                       timeout=120, check=False)
    assert r.returncode == 0, r.stderr[-2000:]
    return dict(json.loads(r.stdout))


def test_python_and_browser_verifiers_agree_on_every_case(tmp_path: Path) -> None:
    cases = _cases()
    tr = key().trust_root()
    certs = [{"envelope": env, "trust_root": tr.to_json(), "patch_diff": DIFF.decode()} for _, env, _ in cases]
    globs = _globs()
    got = _browser(tmp_path, certs, globs)
    for (name, env, t), b in zip(cases, got["certs"], strict=True):
        py = verify(env, trust_root=tr, transcript=t, patch_diff=DIFF)
        py_steps = {s.name: s.ok for s in py.steps}
        if py_steps.get("parse_once") is False:  # the browser folds parsing into its statement check
            py_steps["statement"] = False
        br_steps = {c["name"]: c["ok"] for c in b["checks"]}
        for step in ("signature", "payload_type", "statement", "blast_radius", "subject"):
            if step in br_steps:  # the browser stops at its first failure, like Python
                assert br_steps[step] == py_steps.get(step), (name, step, br_steps, py_steps)
        assert b["ok"] == (py.first_failure not in {"signature", "payload_type", "parse_once", "statement",
                                                     "blast_radius", "subject"}), (name, b, py.first_failure)
    for (pat, path), b_match in zip(globs, got["globs"], strict=True):
        assert b_match is in_scope(path, [pat]), (pat, path)


def test_the_parity_cases_cover_both_outcomes() -> None:
    """Guard against a vacuous parity test: the corpus has passing and failing blast-radius steps."""
    tr = key().trust_root()
    outcomes = {verify(env, trust_root=tr, transcript=t, patch_diff=DIFF).ok for _, env, t in _cases()}
    assert outcomes == {True, False}
