"""``warden verify``: offline certificate verification (blueprint §3.9.3), the command the console tells users to run.

    warden verify [--require exact] [--trust-root tr.json] [--transcript t.json] [--patch p.diff] cert.json

``cert.json`` is a DSSE envelope, or a ``GET /api/runs/{id}/certificate`` response (its ``envelope`` is used). The
report prints as JSON; the exit code is 0 only if every step that ran passed and the ``--require`` policy holds.

``--require exact`` additionally refuses a certificate whose EXACT tier is not PASS (e.g. a DETECT-only run whose
holdout failed the gate reads ``EXACT: N/A``) or whose sandboxes were containers rather than VMs (assumption A1).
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
    return json.loads(path.read_text(encoding="utf-8"))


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
    isolation = pred.get("inputs", {}).get("environment", {}).get("isolation", "unknown")
    if isolation != "firecracker-vm":
        reasons.append(f"sandbox isolation is {isolation!r}; A1 requires a VM (firecracker-vm)")
    return reasons


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="warden verify", description="Verify a WARDEN certificate offline.")
    ap.add_argument("certificate", type=Path)
    ap.add_argument("--trust-root", type=Path, help="trust root JSON {keyid, public_key_b64, alg} (default: local)")
    ap.add_argument("--transcript", type=Path, help="Witness transcript JSON: enables offline re-evaluation")
    ap.add_argument("--patch", type=Path, help="the patch diff: checks the certificate's subject digest")
    ap.add_argument("--require", choices=["exact"], help="policy the certificate must also meet")
    a = ap.parse_args(argv)
    try:
        doc = _load_json(a.certificate)
        envelope = doc["envelope"] if isinstance(doc, dict) and "envelope" in doc else doc
        trust = TrustRoot.from_json(_load_json(a.trust_root)) if a.trust_root else load_trust_root()
        transcript = _load_json(a.transcript) if a.transcript else None
        patch = a.patch.read_bytes() if a.patch else None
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


def entry() -> None:
    """Console script ``warden``: ``warden verify ...``."""
    args = sys.argv[1:]
    if not args or args[0] != "verify":
        print("usage: warden verify [--require exact] [--trust-root F] [--transcript F] [--patch F] cert.json",
              file=sys.stderr)
        raise SystemExit(EXIT_USAGE)
    raise SystemExit(main(args[1:]))


if __name__ == "__main__":
    entry()
