"""Bounded Wald SPRT for baseline-flaky nodes only (blueprint §3.8).

H0: p >= 0.99 (the node passes) vs H1: p <= 0.90, alpha = 0.05, beta = 0.10. Each observation is one fresh-
sandbox rerun of the flaky nodes (True = all passed). The log-likelihood ratio log(L1/L0) moves by
``log(0.90/0.99)`` per pass and ``log(0.10/0.01)`` per fail; H0 is accepted at ``log(beta/(1-alpha))`` and
rejected at ``log((1-beta)/alpha)``. That gives the blueprint's numbers exactly: accept after 24 straight
passes, reject after 2 fails (when they come within the first 18 passes; later fails need one more).

The observation that sent the run to SPRT is not counted: SPRT starts fresh, and FLAKY never counts as a pass
(the triggering failure already cost the oracle run its green). A hard ceiling ``MAX_OBSERVATIONS`` makes the
test terminate; reaching it without a decision rejects (never accepts by exhaustion).
"""

from __future__ import annotations

import math
from collections.abc import Sequence

P0 = 0.99
P1 = 0.90
ALPHA = 0.05
BETA = 0.10
MAX_OBSERVATIONS = 64

LLR_PASS = math.log(P1 / P0)
LLR_FAIL = math.log((1 - P1) / (1 - P0))
ACCEPT_AT = math.log(BETA / (1 - ALPHA))
REJECT_AT = math.log((1 - BETA) / ALPHA)


def llr(outcomes: Sequence[bool]) -> float:
    passes = sum(1 for o in outcomes if o)
    return passes * LLR_PASS + (len(outcomes) - passes) * LLR_FAIL


def decide(outcomes: Sequence[bool]) -> bool | None:
    """True = accept H0 (treat as passing), False = reject (FLAKY), None = continue sampling."""
    total = 0.0
    for i, o in enumerate(outcomes, 1):
        total += LLR_PASS if o else LLR_FAIL
        if total >= REJECT_AT:
            return False
        if total <= ACCEPT_AT:
            return True
        if i >= MAX_OBSERVATIONS:
            return False
    return None
