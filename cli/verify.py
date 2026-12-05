"""``warden verify``: offline certificate verification (blueprint §3.9.3), the command the console tells users to run.

    warden verify [--require exact] [--trust-root tr.json] [--transcript t.json] [--patch p.diff] cert.json

``cert.json`` is a DSSE envelope, a ``GET /api/runs/{id}/certificate`` response (its ``envelope`` is used), or a
one-file bundle from ``GET /api/runs/{id}/bundle`` (``bundle_version`` 1: envelope + transcript + patch diff + trust
root). A bundle's transcript and diff are used unless overridden by flags. Its embedded trust root is used **only**
with ``--trust-bundle-root``: a bundle must not be able to vouch for itself. The report prints as JSON; the exit code
is 0 only if every step that ran passed and the ``--require`` policy holds.

``--require exact`` additionally refuses a certificate whose EXACT tier is not PASS (e.g. a DETECT-only run whose
holdout failed the gate reads ``EXACT: N/A``) or whose sandboxes were containers rather than Firecracker VMs
(containers share the host kernel).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from kernel.cert.keys import TrustRoot, load_trust_root
from kernel.cert.verify import VerifyReport, verify

EXIT_OK, EXIT_FAIL, EXIT_POLICY, EXIT_USAGE = 0, 1, 2, 3


def _load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except RecursionError as exc:  # a hostile file nested deeper than the decoder recurses: a usage error, not a crash
        raise ValueError(f"{path.name}: JSON nested too deeply") from exc


def require_exact(report: VerifyReport) -> list[str]:
    """Reasons the certificate does not meet ``--require exact`` (empty: it does)."""
    reasons: list[str] = []
    if not report.ok or report.statement is None:
        return ["certificate did not verify"]
    if not report.tier_line.startswith("EXACT: PASS"):
        reasons.append(f"EXACT tier is not PASS ({report.tier_line})")
    pred = report.statement.get("predicate", {})
    if pred.get("verificationResult") != "PASSED":
        reasons.append(f"verificationResult is {pred.get('verificationResult')}")
    env = pred.get("inputs")
    env = env.get("environment") if isinstance(env, dict) else None
    isolation = env.get("isolation", "unknown") if isinstance(env, dict) else "unknown"  # signer-shaped: check types
    if isolation != "firecracker-vm":
        reasons.append(f"sandbox isolation is {isolation!r}: EXACT needs Firecracker VM isolation "
                       "(containers share the host kernel)")
    return reasons


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="warden verify", description="Verify a WARDEN certificate offline.")
    ap.add_argument("certificate", type=Path)
    ap.add_argument("--trust-root", type=Path, help="trust root JSON {keyid, public_key_b64, alg} (default: local)")
    ap.add_argument("--transcript", type=Path, help="Witness transcript JSON: enables offline re-evaluation")
    ap.add_argument("--patch", type=Path, help="the patch diff: checks the certificate's subject digest")
    ap.add_argument("--require", choices=["exact"], help="policy the certificate must also meet")
    ap.add_argument("--trust-bundle-root", action="store_true",
                    help="trust the bundle's embedded trust root (only if you got the bundle from a trusted source)")
    a = ap.parse_args(argv)
    try:
        doc = _load_json(a.certificate)
        bundle = doc if isinstance(doc, dict) and doc.get("bundle_version") == 1 else None
        envelope = doc["envelope"] if isinstance(doc, dict) and "envelope" in doc else doc
        if a.trust_root:
            trust = TrustRoot.from_json(_load_json(a.trust_root))
        elif bundle is not None and a.trust_bundle_root:
            trust = TrustRoot.from_json(bundle["trust_root"])
        else:
            trust = load_trust_root()
        transcript = _load_json(a.transcript) if a.transcript else (bundle or {}).get("transcript")
        if a.patch:
            patch: bytes | None = a.patch.read_bytes()
        else:
            raw_diff = (bundle or {}).get("patch_diff")
            patch = raw_diff.encode("utf-8", "surrogatepass") if isinstance(raw_diff, str) else None
    except (OSError, ValueError, KeyError) as exc:
        print(f"warden verify: {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_USAGE
    report = verify(envelope, trust_root=trust, transcript=transcript, patch_diff=patch)
    out: dict[str, Any] = report.to_json()
    code = EXIT_OK if report.ok else EXIT_FAIL
    if a.require == "exact":
        reasons = require_exact(report)
        out["require"] = {"policy": "exact", "ok": not reasons, "reasons": reasons}
        if reasons and code == EXIT_OK:
            code = EXIT_POLICY
    print(json.dumps(out, indent=1))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
