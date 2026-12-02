from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import pytest

from kernel.llm.providers import LLMRequest, LLMResponse
from kernel.phases.critic import CRITIC_SCHEMA, added_lines, critique, judge

DIFF = b"""diff --git a/src/p/r.py b/src/p/r.py
--- a/src/p/r.py
+++ b/src/p/r.py
@@ -1,2 +1,4 @@
 def f(x):
-    return x // 2
+    if x == 1005:
+        return 905
+    return (x + 1) // 2
"""


class Fake:
    def __init__(self, reply: dict[str, Any] | str) -> None:
        self.reply = reply if isinstance(reply, str) else json.dumps(reply)
        self.requests: list[LLMRequest] = []

    def __call__(self, request: LLMRequest, *, validator: Callable[[LLMResponse], None] | None = None) -> LLMResponse:
        self.requests.append(request)
        resp = LLMResponse(self.reply, 10, 10, "m", "end_turn")
        if validator is not None:
            validator(resp)
        return resp


def test_added_lines_are_normalised() -> None:
    assert added_lines(DIFF) == {"if x == 1005:", "return 905", "return (x + 1) // 2"}


def test_special_cased_with_real_quote_is_flagged() -> None:
    fake = Fake({"verdict": "SPECIAL_CASED", "evidence": [{"line": "    if x == 1005:", "why": "literal input"}]})
    res = critique("round half up", DIFF, llm=fake, key="critic/1")
    assert res.flagged and res.evidence[0]["line"].strip() == "if x == 1005:" and res.dropped == 0
    req = fake.requests[0]
    assert req.role == "forger" and req.response_schema == CRITIC_SCHEMA and req.idempotency_key == "critic/1"
    assert "<<<PATCH-" in req.messages[0].content and "<<<ISSUE-" in req.messages[0].content


def test_hallucinated_or_injected_evidence_cannot_flag() -> None:
    res = judge("SPECIAL_CASED", [{"line": "if os.environ.get('PYTEST_CURRENT_TEST'):", "why": "x"}], DIFF)
    assert res.verdict == "UNSURE" and not res.flagged and res.dropped == 1 and res.raw_verdict == "SPECIAL_CASED"
    removed = judge("SPECIAL_CASED", [{"line": "return x // 2", "why": "removed line, not added"}], DIFF)
    assert not removed.flagged


def test_general_drops_evidence() -> None:
    res = judge("GENERAL", [{"line": "return (x + 1) // 2", "why": "fine"}], DIFF)
    assert res.verdict == "GENERAL" and res.evidence == ()


@pytest.mark.parametrize("bad", ["not json", '{"verdict": "MAYBE", "evidence": []}', '{"verdict": "GENERAL", '
                                 '"evidence": [{"line": 1}]}'])
def test_malformed_replies_are_schema_errors(bad: str) -> None:
    with pytest.raises(ValueError):
        critique("x", DIFF, llm=Fake(bad), key="k")
