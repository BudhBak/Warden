"""Committed evidence (no network, no Docker): certificates issued by runs on E2B Firecracker VMs.

``bench/results/e2b/*.bundle.json`` came from ``WARDEN_SANDBOX=e2b python -m bench.run_bench --only ...`` (M5).
They must keep verifying offline under ``--require exact`` (the only certificates that can: Docker ones record
``isolation=container``), and any 1-byte change must fail.
"""

from __future__ import annotations

import base64
import contextlib
import io
import json
from pathlib import Path
from typing import Any

import pytest

from cli.verify import main

E2B = Path(__file__).resolve().parents[1] / "bench" / "results" / "e2b"
BUNDLES = sorted(E2B.glob("*.bundle.json"))


def _run(path: Path, *args: str) -> tuple[int, dict[str, Any]]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = main([str(path), "--trust-root", str(E2B / "trust_root.json"), *args])
    return code, json.loads(buf.getvalue())


@pytest.mark.parametrize("bundle", BUNDLES, ids=[b.stem for b in BUNDLES])
def test_vm_certificate_meets_require_exact(bundle: Path) -> None:
    code, out = _run(bundle, "--require", "exact")
    assert code == 0, out
    assert out["tier_line"].startswith("EXACT: PASS")
    assert {s["name"] for s in out["steps"] if s["ok"]} >= {"signature", "subject", "transcript", "witness_reeval"}


@pytest.mark.parametrize("bundle", BUNDLES, ids=[b.stem for b in BUNDLES])
def test_one_byte_flip_in_a_vm_certificate_fails(bundle: Path, tmp_path: Path) -> None:
    doc = json.loads(bundle.read_text(encoding="utf-8"))
    raw = bytearray(base64.b64decode(doc["envelope"]["payload"]))
    raw[len(raw) // 2] ^= 1
    doc["envelope"]["payload"] = base64.b64encode(bytes(raw)).decode()
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps(doc), encoding="utf-8")
    assert _run(bad)[0] == 1


def test_there_is_vm_evidence() -> None:
    assert len(BUNDLES) >= 2
