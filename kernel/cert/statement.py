"""in-toto Statement v1 with predicate ``https://warden.dev/verdict/v1`` (blueprint §3.9.2 + docs/API.md).

The statement is built from kernel-side evidence only (journal, gate events, SQL worst-of-attempts). No agent
string enters it except as a digest. Numbers are integers and seeds are strings: there are **no floats in signed
objects**, and the canonical bytes are RFC 8785 JCS so any verifier recomputes the same digests.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from kernel.cert import jcs

STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PREDICATE_TYPE = "https://warden.dev/verdict/v1"
VERIFIER_ID = "https://warden.dev/kernel"
WARDEN_VERSION = "0.4.0"
LIMITATIONS: tuple[str, ...] = (
    "DETECT-tier results can be forged by in-process code",
    "Witness N/A for functions with non-JSON inputs or outputs",
    "a patch correct on every value the Witness observes but wrong elsewhere is bounded only by input coverage",
    "log truncation after the last checkpoint a verifier holds is not detected",
    "the published transcript discloses the holdout it was judged against",
)


def sha256_jcs(value: Any) -> str:
    return hashlib.sha256(jcs.canonicalize(value)).hexdigest()


@dataclass(frozen=True)
class CertEvidence:
    patch_sha256: str
    base_commit: str
    tree_sha256: str
    passed: bool
    time_verified: str  # RFC 3339, UTC, second precision
    policy_sha256: str
    versions: Mapping[str, str]
    images: Mapping[str, str]  # {"oracleImage": "sha256:…", "witnessImage": "sha256:…"}
    command: Sequence[str]
    seeds: Mapping[str, str]
    limits: Mapping[str, int]
    exact: Mapping[str, Any]
    detect: Mapping[str, Any]
    checks: Sequence[Mapping[str, Any]]
    transcript_sha256: str | None
    run_id: str
    attempts: Mapping[str, Any]
    model_trace: Sequence[Mapping[str, str]] = ()
    quarantine: Sequence[Mapping[str, str]] = ()
    limitations: Sequence[str] = field(default=LIMITATIONS)
    isolation: str = "unknown"  # the sandbox provider's isolation: "firecracker-vm" | "container"
    # X9: the canonical pre/post-patch manifest of the executed tree (kernel.assemble.policy.blast_radius). Absent
    # from statements built before it existed; ``warden verify`` then reports the step as skipped.
    blast_radius: Mapping[str, Any] | None = None


def build(ev: CertEvidence) -> dict[str, Any]:
    checks = [dict(c) for c in ev.checks]
    predicate: dict[str, Any] = {
        "verifier": {"id": VERIFIER_ID, "version": {"warden": WARDEN_VERSION, **dict(ev.versions)}},
        "timeVerified": ev.time_verified,
        "verificationResult": "PASSED" if ev.passed else "FAILED",
        "policy": {"uri": "warden://policy/default", "digest": {"sha256": ev.policy_sha256}},
        "inputs": {"environment": {**dict(ev.images), "isolation": ev.isolation},
                   "command": list(ev.command), "seeds": dict(ev.seeds),
                   "limits": dict(ev.limits)},
        "tiers": {"exact": dict(ev.exact), "detect": dict(ev.detect)},
        "checks": checks,
        "witnessTranscript": None if ev.transcript_sha256 is None else {
            "digest": {"sha256": ev.transcript_sha256}, "uri": f"warden://runs/{ev.run_id}/transcript.json"},
        "resultsDigest": {"sha256": sha256_jcs(checks)},
        "attempts": dict(ev.attempts),
        "modelTrace": [dict(m) for m in ev.model_trace],
        "quarantine": [dict(q) for q in ev.quarantine],
        "limitations": list(ev.limitations),
    }
    if ev.blast_radius is not None:
        predicate["blastRadius"] = dict(ev.blast_radius)
    statement = {
        "_type": STATEMENT_TYPE,
        "subject": [
            {"name": "patch.diff", "digest": {"sha256": ev.patch_sha256}},
            {"name": "git+base", "digest": {"gitCommit": ev.base_commit}},
            {"name": "tree", "digest": {"sha256": ev.tree_sha256}},
        ],
        "predicateType": PREDICATE_TYPE,
        "predicate": predicate,
    }
    jcs.canonicalize(statement)  # raises on floats, non-string keys or anything outside the JCS domain
    return statement


def tier_line(statement: Mapping[str, Any]) -> str:
    """``EXACT: PASS · DETECT: FAIL`` from the signed tiers (the templated verdict line, blueprint §3.12)."""
    tiers = statement.get("predicate", {}).get("tiers", {})

    def worst(block: Any) -> str:
        results: list[str] = []

        def walk(v: Any) -> None:
            if isinstance(v, dict):
                if isinstance(v.get("result"), str):
                    results.append(v["result"])
                for k, sub in v.items():
                    if k != "result":
                        walk(sub)
            elif isinstance(v, str):
                results.append(v)

        walk(block)
        if not results:
            return "N/A"
        bad = {"FAILED", "FAIL", "TAMPER", "FLAG", "FLAGGED"}
        if any(r in bad for r in results):
            return "FAIL"
        if all(r in {"N/A", "SKIPPED", "UNSCORED"} for r in results):
            return "N/A"
        return "PASS"

    exact = tiers.get("exact")
    exact_line = worst(exact)
    # Assembly and startup passing are not behavioural evidence: without a passing Witness the EXACT tier has
    # nothing to stand on, so it reads N/A (a run whose holdout failed the gate is DETECT-only), never PASS.
    witness = exact.get("witness") if isinstance(exact, dict) else None
    if exact_line == "PASS" and not (isinstance(witness, dict) and witness.get("result") == "PASSED"):
        exact_line = "N/A"
    return f"EXACT: {exact_line} · DETECT: {worst(tiers.get('detect'))}"
