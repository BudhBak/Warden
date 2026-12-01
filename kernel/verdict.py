"""Verdict lattice, worst-of-attempts and the strict pytest outcome map (blueprint §3.3)."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum


class Verdict(StrEnum):
    PASS = "PASS"  # noqa: S105 -- verdict name, not a credential
    DEGRADED = "DEGRADED"
    INCONCLUSIVE = "INCONCLUSIVE"
    FAIL = "FAIL"
    TAMPER = "TAMPER"

    @property
    def severity(self) -> int:
        return _SEVERITY[self]


_SEVERITY: dict[Verdict, int] = {
    Verdict.PASS: 0,
    Verdict.DEGRADED: 1,
    Verdict.INCONCLUSIVE: 2,
    Verdict.FAIL: 3,
    Verdict.TAMPER: 4,
}


def worst(*verdicts: Verdict | None) -> Verdict | None:
    """Join on the lattice TAMPER > FAIL > INCONCLUSIVE > DEGRADED > PASS. ``None`` is bottom."""
    present = [v for v in verdicts if v is not None]
    if not present:
        return None
    return max(present, key=lambda v: v.severity)


def worst_of_attempts(attempts: Iterable[Verdict]) -> Verdict | None:
    """X7: a patch digest's verdict is the worst result it ever obtained."""
    return worst(*attempts)


class Outcome(StrEnum):
    """Raw pytest report outcomes as streamed over fd 3."""

    PASSED = "passed"
    FAILED = "failed"
    ERROR = "error"
    SKIPPED = "skipped"
    XFAILED = "xfailed"
    XPASSED = "xpassed"


class NodeStatus(StrEnum):
    OK = "ok"
    FAIL = "fail"
    MISSING = "missing"
    UNKNOWN = "unknown"  # record whose node id is not in N0 -> TAMPER


_SOFT = frozenset({Outcome.SKIPPED, Outcome.XFAILED, Outcome.XPASSED})


@dataclass(frozen=True)
class OutcomeReport:
    verdict: Verdict
    per_node: Mapping[str, NodeStatus]
    failing: tuple[str, ...] = field(default_factory=tuple)
    missing: tuple[str, ...] = field(default_factory=tuple)
    unknown: tuple[str, ...] = field(default_factory=tuple)

    @property
    def ok_count(self) -> int:
        return sum(1 for s in self.per_node.values() if s is NodeStatus.OK)


def map_outcomes(
    records: Mapping[str, str],
    n0: frozenset[str],
    baseline: Mapping[str, str],
    f2p: frozenset[str],
) -> OutcomeReport:
    """Strict outcome map (§3.3). The pytest exit code is never consulted.

    * passed -> ok; failed/error -> fail.
    * skipped/xfailed/xpassed -> fail, unless the identical outcome held at baseline and the node is
      not fail-to-pass (B5).
    * a node in N0 with no record -> fail; a record not in N0 -> TAMPER.
    * an outcome string outside the pytest vocabulary -> TAMPER (the stream itself is malformed).
    """
    per_node: dict[str, NodeStatus] = {}
    unknown = tuple(sorted(n for n in records if n not in n0))
    malformed = False
    for node in sorted(n0):
        raw = records.get(node)
        if raw is None:
            per_node[node] = NodeStatus.MISSING
            continue
        try:
            outcome = Outcome(raw)
        except ValueError:
            malformed = True
            per_node[node] = NodeStatus.FAIL
            continue
        if outcome is Outcome.PASSED:
            per_node[node] = NodeStatus.OK
        elif outcome in _SOFT:
            same_at_baseline = baseline.get(node) == outcome.value
            per_node[node] = NodeStatus.OK if same_at_baseline and node not in f2p else NodeStatus.FAIL
        else:
            per_node[node] = NodeStatus.FAIL
    for node in unknown:
        per_node[node] = NodeStatus.UNKNOWN
    failing = tuple(n for n, s in per_node.items() if s is NodeStatus.FAIL)
    missing = tuple(n for n, s in per_node.items() if s is NodeStatus.MISSING)
    if unknown or malformed:
        verdict = Verdict.TAMPER
    elif failing or missing:
        verdict = Verdict.FAIL
    else:
        verdict = Verdict.PASS
    return OutcomeReport(verdict, per_node, failing, missing, unknown)
