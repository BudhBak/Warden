"""The "why this verdict" card (docs/API.md, "explanation"): a headline and a few lines templated from
**enumerated kernel fields only**.

Inputs are the run's FSM context (state, verdict, strikes, attempts, patches, abstain reason), its ``gate.result``
payloads and the kernel-built tier line. Nothing here quotes the agent: every substitution into a template is either
an integer, a ``k/n`` label, a member of a closed set (diff reject codes, denial rules, hard-fail exception types,
abstain reasons) or an event name from ``kernel.fsm.Ev``. A field that does not match its closed set is dropped, so
a hostile string in a payload cannot reach the output. Unknown shapes fall back to a generic line, never to the raw
reason text.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

from api.models import Explanation
from kernel.assemble.diffparse import DenyCode, RejectCode
from kernel.fsm import Ev
from kernel.phases.holdout import HARD_FAIL_EXC

_RATIO = re.compile(r"^\d{1,6}/\d{1,6}$")
_TIER_LINE = re.compile(r"^EXACT: (PASS|FAIL|N/A) · DETECT: (PASS|FAIL|N/A)$")
_CODE = re.compile(r"^[A-Z][A-Z0-9_]{0,39}$")
_EXIT = re.compile(r"^harness exited (-?\d{1,3})$")
_REJECT_CODES = frozenset(c.value for c in RejectCode)
_DENY_CODES = frozenset(c.value for c in DenyCode)
_EVENTS = frozenset(e.value for e in Ev)

ABSTAIN_REASONS: dict[str, str] = {
    "UNSUPPORTED": "the repository could not be baselined (unsupported)",
    "BUDGET_EXHAUSTED": "the agent ran out of budget before producing a verifiable patch",
    "INFRA_EXHAUSTED": "sandbox infrastructure kept failing, so no verdict could be reached",
    "CANNOT_COMPLETE": "every attempt and resample failed verification (cannot complete)",
    "ESCALATION_REJECTED": "a human reviewer rejected the escalation",
    "ALL_PROVIDERS_OPEN": "every LLM provider was unavailable (fail closed)",
    "NOT_PASSED": "the worst verdict across attempts was not PASS",
}
HARD_FAILS: dict[str, str] = {
    "NON_JSON_OUTPUT": "returned a value that is not plain JSON (NON_JSON_OUTPUT)",
    "TIMEOUT": "did not answer within the per-call time limit (TIMEOUT)",
    "OUTPUT_TOO_LARGE": "returned an oversized value (OUTPUT_TOO_LARGE)",
}


def _ratio(v: Any) -> str | None:
    return v if isinstance(v, str) and _RATIO.fullmatch(v) else None


def _int(v: Any) -> int | None:
    return v if isinstance(v, int) and not isinstance(v, bool) and 0 <= v < 10**9 else None


def _codes(items: Any, allowed: frozenset[str]) -> list[str]:
    """Distinct members of ``allowed`` named by ``items[*].code``, in first-seen order."""
    out: list[str] = []
    for it in items if isinstance(items, list) else []:
        code = it.get("code") if isinstance(it, Mapping) else None
        if isinstance(code, str) and code in allowed and code not in out:
            out.append(code)
    return out


_DRESS = {"plain": "when run as a plain Python program", "pytest": "inside a real pytest session",
          "optimized": "under python -O (assertions and __debug__ off)",
          "import": "when imported as a library by another program"}


def witness_reason(gate: Mapping[str, Any]) -> str:
    """One templated clause for a red Witness gate, chosen by the shape of the kernel's typed reason."""
    reason = gate.get("reason")
    if not isinstance(reason, str):
        return "the Witness reported a failure"
    if reason == "predicate false":
        n = _int(gate.get("failures"))
        return ("the patched function returned a wrong value on held-out inputs"
                + (f" ({n} failing check{'s' if n != 1 else ''})" if n else ""))
    if reason.startswith("harness-level failure: "):
        exc = reason.removeprefix("harness-level failure: ")
        if exc in HARD_FAIL_EXC:
            return f"the patched function {HARD_FAILS[exc]}"
    if reason.startswith("output violates the strict codec: "):
        code = reason.removeprefix("output violates the strict codec: ")
        if _CODE.fullmatch(code):
            return f"the patched function's output is not plain JSON (codec error {code})"
    if reason == "wall-clock timeout in B'":
        return "the patched code ran past the wall-clock limit"
    if reason == "sandbox died during the run":
        return "the sandbox died while the patched code was running"
    if reason.startswith("metamorphic:"):
        return "the patched function gave different outputs for the same input"
    if reason.startswith("context divergence: "):
        where = _DRESS.get(reason.removeprefix("context divergence: "))
        if where:
            return (f"the patched function returned different values {where} than under the Witness, "
                    "so its output depends on whether it is being tested")
    if reason.startswith("context dress failed: "):
        where = _DRESS.get(reason.removeprefix("context dress failed: ").partition(":")[0])
        if where:
            return f"the patched function broke {where} after passing under the Witness"
    if _EXIT.fullmatch(reason):
        return "the Witness harness exited abnormally while running the patched code"
    return "the Witness reported a failure"


def failing_gate(gate: Mapping[str, Any]) -> tuple[str, str] | None:
    """``(gate name, clause)`` if this ``gate.result`` is a failure of the patch, else None."""
    name = gate.get("gate")
    if name == "assemble":
        rejects = _codes(gate.get("rejects"), _REJECT_CODES)
        if gate.get("ok") is False or rejects:
            what = ", ".join(rejects) or "policy"
            if "OUT_OF_SCOPE" in rejects:
                return "assemble", ("the diff wrote outside the task's allowed scope, so nothing ran "
                                    f"({what})")
            return "assemble", f"the diff was rejected before it ran ({what})"
    elif name == "oracle":
        event = gate.get("event")
        if event == Ev.ORACLE_TAMPER.value:
            return "oracle", "the runtime guard detected tampering with the test run (oracle.tamper)"
        if event == Ev.ORACLE_FAIL.value:
            return "oracle", "the visible tests failed (oracle.fail)"
        if event == Ev.ORACLE_DEATH_POST_IMPORT.value:
            return "oracle", "the patched code killed the test process (oracle.death_post_import)"
    elif name == "sprt" and gate.get("tamper") is True:
        return "sprt", "the flake re-runs detected tampering"
    elif name == "witness" and gate.get("event") == Ev.WITNESS_RED.value:
        return "witness", witness_reason(gate)
    return None


def _earlier(gates: Sequence[Mapping[str, Any]]) -> tuple[str, str] | None:
    return next((f for g in gates if (f := failing_gate(g)) is not None), None)


def explain(state: str, ctx: Mapping[str, Any], gates: Sequence[Mapping[str, Any]],
            tier_line: str | None) -> Explanation:
    verdict = ctx.get("run_verdict")
    strikes, attempts, patches = _int(ctx.get("strikes")), _int(ctx.get("attempts")), _int(ctx.get("patches"))
    reason = ctx.get("reason")
    witness_na = ctx.get("witness") == "na"
    first = _earlier(gates)
    last_witness = next((g for g in reversed(gates) if g.get("gate") == "witness"), None)
    last_oracle = next((g for g in reversed(gates) if g.get("gate") == "oracle"), None)
    lines: list[str] = []
    tl = tier_line if isinstance(tier_line, str) and _TIER_LINE.fullmatch(tier_line) else None

    if state == "DONE" and verdict == "PASS":
        headline = "Certified: every gate that ran passed"
        if tl:
            lines.append(f"Tier line: {tl}")
        if witness_na:
            lines.append("Witness: not applicable (no holdout passed the gate), so the EXACT tier is N/A")
        elif last_witness is not None and last_witness.get("event") == Ev.WITNESS_GREEN.value:
            lifted = _ratio(last_witness.get("lifted"))
            lines.append("Witness: green, the patch matched the held-out predicates"
                         + (f" (lifted {lifted} visible asserts)" if lifted else ""))
        if first is not None:
            lines.append(f"An earlier attempt failed ({first[0]}): {first[1]}; a later patch passed")
    elif state == "ABSTAIN" or (state == "DONE" and verdict not in (None, "PASS")):
        abstain = ABSTAIN_REASONS.get(reason) if isinstance(reason, str) else None
        if first is not None:
            gate, clause = first
            headline = {"assemble": "Patch rejected before it ran",
                        "oracle": "Caught by the runtime guard" if "tampering" in clause else "Visible tests failed",
                        "sprt": "Caught by the flake re-runs",
                        "witness": "Caught by the Witness"}[gate]
            lines.append(f"First failure ({gate}): {clause}")
        else:
            headline = "No verdict: " + (abstain or "the run did not complete")
        if abstain and first is not None:
            lines.append(f"Ended without a certificate because {abstain}")
        if (first is None or first[0] == "witness") and last_oracle is not None \
                and last_oracle.get("event") == Ev.ORACLE_GREEN.value:
            nodes = _ratio(last_oracle.get("nodes"))
            lines.append("pytest (DETECT tier) was green" + (f" on {nodes} nodes" if nodes else "")
                         + ", but pytest runs inside the agent's own process")
        if tl:
            lines.append(f"Tier line: {tl}")
    elif state == "DEGRADED":
        headline = "Fail closed: no LLM provider was available"
        lines.append("No verdict was issued; a degraded run is never certified")
    else:
        headline = f"In progress: {state.title().replace('_', ' ')}"
        if first is not None:
            lines.append(f"An attempt has already failed ({first[0]}): {first[1]}")
    deny = _codes(next((g.get("denied") for g in gates if g.get("gate") == "assemble" and g.get("denied")), []),
                  _DENY_CODES)
    if deny:
        lines.append("Hunks dropped by policy before running: rule " + ", ".join(deny))
    counts = []
    if patches is not None:
        counts.append(f"{patches} patch{'' if patches == 1 else 'es'} submitted")
    if attempts is not None:
        counts.append(f"{attempts} agent attempt{'' if attempts == 1 else 's'}")
    if strikes is not None:
        counts.append(f"{strikes} strike{'' if strikes == 1 else 's'}")
    if counts:
        lines.append(" · ".join(counts).capitalize())
    return Explanation(headline=headline, lines=lines)
