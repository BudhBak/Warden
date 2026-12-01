"""Local structured-output validation: the kernel never trusts vendor-side schema enforcement."""

from __future__ import annotations

from typing import Any

import httpx
import pytest

from kernel.llm import schema
from kernel.llm.providers import LLMRequest, Message, Provider
from kernel.llm.router import ManualClock, Router

TOOL = {"type": "object", "additionalProperties": False, "required": ["tool", "path", "start"],
        "properties": {"tool": {"type": "string", "enum": ["read_file", "submit"]}, "path": {"type": "string"},
                       "start": {"type": "integer", "minimum": 0}}}


@pytest.mark.parametrize(
    ("text", "err"),
    [
        ('{"tool":"read_file","path":"a","start":1}', None),
        ('```json\n{"tool":"submit","path":"","start":0}\n```', None),
        ('{"tool":"rm","path":"a","start":1}', "enum"),
        ('{"tool":"submit","path":"a"}', "missing required"),
        ('{"tool":"submit","path":"a","start":1,"x":1}', "unexpected"),
        ('{"tool":"submit","path":"a","start":true}', "expected integer"),
        ('{"tool":"submit","path":"a","start":-1}', "minimum"),
        ("not json", "not valid JSON"),
    ],
)
def test_check_text(text: str, err: str | None) -> None:
    got = schema.check_text(TOOL, text)
    assert (got is None) if err is None else (got is not None and err in got)


def test_unknown_keyword_is_an_error_not_ignored() -> None:
    with pytest.raises(ValueError):
        schema.check({"type": "string", "pattern": "x"}, "x")


def test_router_reasks_on_schema_violation_even_when_vendor_claims_strict() -> None:
    p = Provider("v", "openai", "https://v.test/v1", "k", "m", "openai_compat")  # strict mode
    replies = iter(['{"tool":"rm","path":"a","start":1}', '```json\n{"tool":"submit","path":"","start":0}\n```'])
    seen: list[dict[str, Any]] = []

    def http(q: httpx.Request) -> httpx.Response:
        seen.append({"n": len(seen)})
        return httpx.Response(200, json={"choices": [{"message": {"content": next(replies)}, "finish_reason": "stop"}],
                                         "usage": {"prompt_tokens": 1, "completion_tokens": 1}})

    req = LLMRequest("patcher", "s", (Message("user", "u"),), 100, None, TOOL, "k")
    out = Router({"patcher": [p]}, transport=httpx.MockTransport(http), clock=ManualClock()).call(
        "patcher", req, run_id="r", call_index=0)
    assert out.text == '{"tool":"submit","path":"","start":0}' and len(seen) == 2  # canonical JSON, one re-ask


def test_json_object_mode_request_shape() -> None:
    import json

    p = Provider("g", "openai", "https://api.groq.com/openai/v1", "k", "openai/gpt-oss-120b", "openai_compat",
                 temperature_override=1000, schema_mode="json_object")
    body = json.loads(p.build_request(LLMRequest("f", "sys", (Message("user", "u"),), 10, 0, TOOL, "k")).content)
    assert body["response_format"] == {"type": "json_object"} and body["temperature"] == 1.0
    assert '"enum":["read_file","submit"]' in body["messages"][0]["content"]
