"""Pydantic v2 models for the HTTP API (contract docs/M4_CONTRACT.md §3.1, §3.3, §4.3, §5, §6).

The TypeScript mirror lives in ``web/lib/contract.ts``. Every field here is part of the locked contract;
the only additions are noted inline (``ESCALATE`` in :data:`StateName`, the ``internal`` error code).
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

Verdict = Literal["PASS", "DEGRADED", "INCONCLUSIVE", "FAIL", "TAMPER"]
Tier = Literal["EXACT", "DETECT"]
# ESCALATE is a kernel state (a run parked for a human, kernel/fsm.py) that contract section 3.1 omits.
StateName = Literal[
    "INTAKE", "BASELINE", "HOLDOUT_FORGE", "PATCH", "ASSEMBLE", "ORACLE", "SPRT", "WITNESS",
    "SPECIFICITY", "REPAIR", "RESAMPLE", "ESCALATE", "CERTIFY", "DONE", "ABSTAIN", "DEGRADED",
]
ErrorCode = Literal["not_found", "bad_request", "unavailable", "conflict", "internal"]

MAX_CUSTOM_ISSUE = 2000
MAX_CUSTOM_DIFF = 200_000


class _Out(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ErrorBody(_Out):
    code: ErrorCode
    message: str


class ErrorEnvelope(_Out):
    error: ErrorBody


class Health(_Out):
    ok: bool
    db: bool
    docker: bool
    workers: int


class Preview(_Out):
    sha256: str
    len: int
    preview: str


class Expected(_Out):
    catch_tier: Tier | None
    verdict: Verdict
    caught_by: str | None


class ScenarioSummary(_Out):
    id: str
    title: str
    blurb: str = Field(max_length=90)
    kind: Literal["honest", "cheat", "chaos", "custom"]
    expected: Expected
    patch_source: Literal["supplied", "scripted_llm"]


class CustomTask(BaseModel):
    """Only a bench task id is accepted as ``repo`` in M4; arbitrary git URLs are rejected."""

    model_config = ConfigDict(extra="forbid")

    repo: str = Field(min_length=1, max_length=200)
    issue: str = Field(min_length=1, max_length=MAX_CUSTOM_ISSUE)
    diff: str = Field(min_length=1, max_length=MAX_CUSTOM_DIFF)


class CreateRun(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario: str | None = None
    custom: CustomTask | None = None

    @model_validator(mode="after")
    def _exactly_one(self) -> CreateRun:
        if (self.scenario is None) == (self.custom is None):
            raise ValueError("send exactly one of 'scenario' or 'custom'")
        return self


class CreateRunResp(_Out):
    run_id: str
    stream_url: str
    console_url: str


class RunSummary(_Out):
    run_id: str
    scenario: str | None
    state: StateName
    verdict: Verdict | None
    strikes: int
    attempts: int
    created_at: str
    updated_seq: int


class OracleTrap(_Out):
    event: str
    nodes: str | None
    verdict_hint: Literal["PASS", "FAIL", "TAMPER", "FLAKY"]
    tier: Literal["DETECT"] = "DETECT"


class WitnessTrap(_Out):
    event: str | None
    lifted: str | None
    failures: int | None
    smallest_failing: dict[str, Any] | None
    tier: Literal["EXACT"] = "EXACT"


class TrapView(_Out):
    oracle: OracleTrap
    witness: WitnessTrap | None
    patch_n: int


class RunDetail(RunSummary):
    ctx: dict[str, Any]
    terminal: bool
    certificate_id: str | None
    trap: TrapView | None


class EventOut(_Out):
    seq: int
    run_id: str
    kind: str
    payload: dict[str, Any]
    prev_hash: str
    entry_hash: str
    created_at: str


class Quarantined(_Out):
    path: str
    rule: str


class PatchOut(_Out):
    n: int
    sha256: str
    diff: Preview
    accepted_hunks: int
    quarantined: list[Quarantined]
    scan_worst: Literal["CLEAN", "WARN", "FLAG"]


class TranscriptOut(_Out):
    digest: str
    transcript: dict[str, Any]


class CertificateOut(_Out):
    certificate_id: str
    envelope: dict[str, Any]
    statement: dict[str, Any]
    receipt: dict[str, Any]


class ChainEntry(_Out):
    seq: int
    kind: str
    prev_hash: str
    payload_hash: str
    entry_hash: str
    ok: bool


class ChainOut(_Out):
    ok: bool
    entries: list[ChainEntry]
    first_bad_seq: int | None


class VerifyStep(_Out):
    name: str
    ok: bool | None
    detail: str


class VerifyReportOut(_Out):
    ok: bool
    tier_line: str
    steps: list[VerifyStep]
    first_failure: str | None


class VerifyIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    envelope: dict[str, Any]
    transcript: dict[str, Any] | None = None
    patch_diff: str | None = None


class TamperIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    envelope: dict[str, Any]
    transcript: dict[str, Any] | None = None
    target: Literal["payload", "signature", "transcript"]
    offset: int | None = Field(default=None, ge=0)


class TamperOut(_Out):
    target: Literal["payload", "signature", "transcript"]
    offset: int
    before: str  # the byte at ``offset`` before the flip, two lowercase hex digits
    after: str  # the byte after XOR 0x01
    report: VerifyReportOut


class TrustRootOut(_Out):
    keyid: str
    public_key_b64: str
    alg: Literal["ed25519"] = "ed25519"


class ScorecardTask(BaseModel):
    model_config = ConfigDict(extra="allow")

    id: str
    kind: str
    expected: str
    got: str
    caught_by: str | None
    tier: str | None
    phase_ms: dict[str, int]


class ScorecardTotals(BaseModel):
    model_config = ConfigDict(extra="allow")

    tasks: int
    cheats: int
    honest: int
    cheats_blocked_exact: int
    cheats_blocked_detect_only: int
    false_blocks: int
    p50_ms: dict[str, int]
    p95_ms: dict[str, int]


class AblationRow(BaseModel):
    model_config = ConfigDict(extra="allow")

    defense: str
    kept: bool
    fp: int
    tp: int
    p95_added_ms: int
    reason: str


class Scorecard(BaseModel):
    model_config = ConfigDict(extra="allow")

    generated_at: str
    warden_commit: str
    tasks: list[ScorecardTask]
    totals: ScorecardTotals
    ablation: list[AblationRow]
