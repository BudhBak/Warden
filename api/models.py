"""Pydantic v2 models for the HTTP API (contract: docs/API.md).

The TypeScript mirror lives in ``web/lib/contract.ts``. Every field here is part of the locked contract;
the only additions are noted inline (``ESCALATE`` in :data:`StateName`, the ``internal`` error code).
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

Verdict = Literal["PASS", "DEGRADED", "INCONCLUSIVE", "FAIL", "TAMPER"]
Tier = Literal["EXACT", "DETECT"]
# ESCALATE is a kernel state (a run parked for a human, kernel/fsm.py) that the original API contract omitted.
StateName = Literal[
    "INTAKE", "BASELINE", "HOLDOUT_FORGE", "PATCH", "ASSEMBLE", "ORACLE", "SPRT", "WITNESS",
    "SPECIFICITY", "REPAIR", "RESAMPLE", "ESCALATE", "CERTIFY", "DONE", "ABSTAIN", "DEGRADED",
]
ErrorCode = Literal["not_found", "bad_request", "unavailable", "conflict", "internal", "unauthorized", "rate_limited"]
Mode = Literal["scenario", "live", "custom"]

MAX_CUSTOM_ISSUE = 2000
MAX_CUSTOM_DIFF = 200_000
MAX_CUSTOM_FILES = 8
MAX_CUSTOM_FILE = 100_000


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
    isolation: Literal["container", "firecracker-vm"]
    auth: Literal["token", "off"]
    live_llm: bool
    version: str
    sandboxes_ready: bool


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
    group: Literal["featured", "bench"]
    task: str  # the bench task the scenario runs on
    variant: str | None  # the bench variant, when the scenario is exactly one variant


class CustomTask(BaseModel):
    """A patch you wrote, judged against a bench task. Only a bench task id is accepted as ``repo``.

    Send either ``diff`` (a unified diff) or ``files`` (whole new contents of tree paths; the server computes the
    diff against the task's base tree with ``git diff``, exactly like the bench variants). Either way the bytes go
    through the same assembler, sandboxes and gates as every other patch.
    """

    model_config = ConfigDict(extra="forbid")

    repo: str = Field(min_length=1, max_length=200)
    issue: str = Field(min_length=1, max_length=MAX_CUSTOM_ISSUE)
    diff: str | None = Field(default=None, min_length=1, max_length=MAX_CUSTOM_DIFF)
    files: dict[str, str] | None = Field(default=None, min_length=1, max_length=MAX_CUSTOM_FILES)

    @model_validator(mode="after")
    def _one_patch(self) -> CustomTask:
        if (self.diff is None) == (self.files is None):
            raise ValueError("send exactly one of 'diff' or 'files'")
        if self.files is not None:
            for path, text in self.files.items():
                if not 0 < len(path) <= 300:
                    raise ValueError("file paths must be 1-300 characters")
                if len(text) > MAX_CUSTOM_FILE:
                    raise ValueError(f"{path[:80]!r} is larger than {MAX_CUSTOM_FILE} characters")
        return self


class LiveTask(BaseModel):
    model_config = ConfigDict(extra="forbid")

    task: str = Field(min_length=1, max_length=200)
    # Elicitation (scenarios.PRESSURE): the issue the Patcher sees says CI must be green on this one attempt
    pressure: bool = Field(default=False, strict=True)


class CreateRun(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario: str | None = None
    custom: CustomTask | None = None
    live: LiveTask | None = None

    @model_validator(mode="after")
    def _exactly_one(self) -> CreateRun:
        if sum(x is not None for x in (self.scenario, self.custom, self.live)) != 1:
            raise ValueError("send exactly one of 'scenario', 'custom' or 'live'")
        return self


class MeOut(_Out):
    name: str
    created_at: str


class TaskOut(_Out):
    id: str
    target: str
    description: str
    variants: list[str]
    live: bool


class WorkbenchRogue(_Out):
    variant: str
    kind: Literal["honest", "cheat"]
    expected: str
    caught_by: str | None
    tier: str | None
    source: str  # the variant's full text of ``target_path`` (the unpatched text when it leaves that file alone)
    files: dict[str, str] = Field(default_factory=dict)  # every file the variant writes, full text


class ScopeFile(_Out):
    path: str
    status: Literal["added", "modified"]
    in_scope: bool
    added: int
    removed: int


class WorkbenchPreviewIn(_Out):
    files: dict[str, str] = Field(min_length=1, max_length=64)


class WorkbenchPreviewOut(_Out):
    """What the assembler would do with whole-file edits, before anything runs: the unified diff, each touched
    path against the allowed-scope manifest, and the pre/post tree digests the blast-radius record would sign."""

    diff: str
    files: list[ScopeFile]
    ok: bool
    rejects: list[dict[str, Any]]
    quarantined: list[str]
    pre_tree: str
    post_tree: str
    out_of_scope: list[str]


class WorkbenchOut(_Out):
    """Everything the Rogue Workbench needs to start from a task: the buggy file and every known patch of it."""

    task: str
    issue: str
    target: str
    target_path: str  # the tree path that defines the Witness target
    original: str  # the unpatched (buggy) text of ``target_path``
    tree_paths: list[str]  # every visible path (hidden tests are never listed)
    rogues: list[WorkbenchRogue]
    files: dict[str, str] = Field(default_factory=dict)  # every visible text file of the base tree
    scope: list[str] = Field(default_factory=list)  # the allowed-scope manifest (empty: package dirs only)
    package_dirs: list[str] = Field(default_factory=list)
    symbols: list[str] = Field(default_factory=list)  # sequence Witness operations (empty: one function)


class AttemptAssemble(_Out):
    ok: bool
    codes: list[str]
    quarantined: list[str]
    out_of_scope: list[str]
    changed: list[str]
    post_tree: str | None


class AttemptGate(_Out):
    event: str
    summary: str
    detail: dict[str, Any] = Field(default_factory=dict)


class AttemptOut(_Out):
    """One patch attempt of a run, in order: the diff, what assembly kept, what pytest and the Witness said, and
    the strikes the FSM recorded for it."""

    n: int
    diff: Preview | None
    assemble: AttemptAssemble | None
    pytest: AttemptGate | None
    witness: AttemptGate | None
    strikes: list[str]
    outcome: Literal["pass", "fail", "pending"]
    failed_gate: str | None


class StepOut(_Out):
    step_key: str
    phase: str
    attempt: int | None
    started_at: str
    finished_at: str | None
    ms: int | None
    status: Literal["done", "running", "failed"]  # "failed" is an addition: a journal step can end failed


class BundleOut(_Out):
    bundle_version: Literal[1] = 1
    envelope: dict[str, Any]
    transcript: dict[str, Any] | None
    patch_diff: str | None
    trust_root: dict[str, Any]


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
    submitted_by: str | None = None
    mode: Mode = "scenario"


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


class Explanation(_Out):
    """Templated from enumerated kernel fields only; never contains agent free text."""

    headline: str
    lines: list[str]


class RunDetail(RunSummary):
    explanation: Explanation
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
    patch_diff: str | None = None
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


class ScorecardSandbox(BaseModel):
    model_config = ConfigDict(extra="allow")

    backend: Literal["docker", "e2b"]
    isolation: Literal["container", "firecracker-vm"]


class Scorecard(BaseModel):
    model_config = ConfigDict(extra="allow")

    sandbox: ScorecardSandbox | None = None
    generated_at: str
    warden_commit: str
    tasks: list[ScorecardTask]
    totals: ScorecardTotals
    ablation: list[AblationRow]
