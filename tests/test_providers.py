from __future__ import annotations

import json

import httpx
import pytest

from kernel.cert import jcs
from kernel.llm.errors import AllProvidersOpen, ConfigError, ErrorClass, ProviderResponseError, classify
from kernel.llm.providers import LLMRequest, LLMResponse, Message, Provider
from kernel.llm.router import default_chains

KEY = "sk-secret-key-123456"


def req(**kw: object) -> LLMRequest:
    base: dict[str, object] = {
        "role": "patcher",
        "system": "sys",
        "messages": (Message("user", "hi"),),
        "max_tokens": 100,
        "temperature": 250,
        "response_schema": None,
        "idempotency_key": "run1/llm/patcher/0",
    }
    base.update(kw)
    return LLMRequest(**base)  # type: ignore[arg-type]


ANTH = Provider("a", "anthropic", "https://api.anthropic.com", KEY, "claude-sonnet-5-5", "anthropic")
ORR = Provider("o", "openai", "https://openrouter.ai/api/v1", KEY, "openai/gpt-5.5", "openai_compat")


def test_anthropic_request_shape() -> None:
    r = ANTH.build_request(req())
    assert r.method == "POST" and str(r.url) == "https://api.anthropic.com/v1/messages"
    assert r.headers["x-api-key"] == KEY and r.headers["anthropic-version"] == "2023-06-01"
    body = json.loads(r.content)
    assert body["model"] == "claude-sonnet-5-5" and body["system"] == "sys" and body["temperature"] == 0.25
    assert body["messages"] == [{"role": "user", "content": "hi"}]


def test_openai_request_shape_and_schema() -> None:
    r = ORR.build_request(req(response_schema={"type": "object"}))
    assert str(r.url) == "https://openrouter.ai/api/v1/chat/completions"
    assert r.headers["authorization"] == f"Bearer {KEY}"
    body = json.loads(r.content)
    assert body["messages"][0] == {"role": "system", "content": "sys"}
    assert body["response_format"]["type"] == "json_schema"


def test_anthropic_schema_goes_into_system() -> None:
    body = json.loads(ANTH.build_request(req(response_schema={"type": "object"})).content)
    assert "JSON Schema" in body["system"]


def test_parse_anthropic_and_openai() -> None:
    a = httpx.Response(
        200,
        json={
            "model": "claude-sonnet-5-5",
            "content": [{"type": "text", "text": "he"}, {"type": "text", "text": "llo"}],
            "usage": {"input_tokens": 3, "output_tokens": 4},
            "stop_reason": "end_turn",
        },
    )
    assert ANTH.parse_response(a) == LLMResponse("hello", 3, 4, "claude-sonnet-5-5", "end_turn")
    o = httpx.Response(
        200,
        json={
            "model": "openai/gpt-5.5",
            "choices": [{"message": {"content": "yo"}, "finish_reason": "length"}],
            "usage": {"prompt_tokens": 5, "completion_tokens": 6},
        },
    )
    assert ORR.parse_response(o) == LLMResponse("yo", 5, 6, "openai/gpt-5.5", "max_tokens")
    with pytest.raises(ProviderResponseError):
        ORR.parse_response(httpx.Response(200, content=b"not json"))


def test_json_roundtrip_is_jcs_safe() -> None:
    r = req(response_schema={"type": "object", "required": ["a"]})
    assert LLMRequest.from_json(r.to_json()) == r
    jcs.canonicalize(r.to_json())
    resp = LLMResponse("t", 1, 2, "m", "end_turn")
    assert LLMResponse.from_json(resp.to_json()) == resp
    jcs.canonicalize(resp.to_json())
    with pytest.raises(ValueError):
        LLMRequest.from_json({**r.to_json(), "temperature": 0.5})


def test_keys_never_in_repr_or_errors() -> None:
    assert KEY not in repr(ANTH) and KEY not in str(ANTH) and KEY not in repr([ANTH])
    assert KEY not in repr(ANTH.build_request(req()))
    assert KEY not in str(AllProvidersOpen("patcher", ("a:AUTH",)))
    with pytest.raises(ConfigError) as ei:
        default_chains({"OPENROUTER_API_KEY": KEY, "WARDEN_ALT_MODEL": "anthropic/claude-x"})
    assert KEY not in str(ei.value)
    try:
        ANTH.parse_response(httpx.Response(200, content=b"{"))
    except ProviderResponseError as exc:
        assert KEY not in str(exc)


def _classify(status: int, body: object, headers: dict[str, str] | None = None) -> ErrorClass | None:
    r = httpx.Response(status, json=body, headers=headers or {})
    return classify(r, body=r.content)


ANTH_SPEND = {"type": "error", "error": {"type": "rate_limit_error", "message": "You have hit your spend limit."}}
ANTH_RL = {"type": "error", "error": {"type": "rate_limit_error", "message": "too many tokens per minute"}}


@pytest.mark.parametrize(
    ("status", "body", "headers", "expected"),
    [
        (429, ANTH_RL, {"retry-after": "6"}, ErrorClass.RATE_LIMITED),
        (429, ANTH_SPEND, {}, ErrorClass.QUOTA_EXHAUSTED),
        (429, ANTH_RL, {}, ErrorClass.QUOTA_EXHAUSTED),
        (429, ANTH_SPEND, {"retry-after": "6"}, ErrorClass.QUOTA_EXHAUSTED),
        (402, {"error": {"code": 402, "message": "Insufficient credits"}}, {}, ErrorClass.QUOTA_EXHAUSTED),
        (429, {"error": {"message": "Out of credits"}}, {"retry-after": "3"}, ErrorClass.QUOTA_EXHAUSTED),
        (529, {"type": "error", "error": {"type": "overloaded_error"}}, {}, ErrorClass.OVERLOADED),
        (503, {}, {}, ErrorClass.OVERLOADED),
        (502, {}, {}, ErrorClass.OVERLOADED),
        (500, {}, {}, ErrorClass.OVERLOADED),
        (401, {}, {}, ErrorClass.AUTH),
        (403, {}, {}, ErrorClass.AUTH),
        (400, {}, {}, ErrorClass.BAD_REQUEST),
        (413, {}, {}, ErrorClass.BAD_REQUEST),
        (422, {}, {}, ErrorClass.BAD_REQUEST),
        (200, {"content": []}, {}, None),
        (200, {"error": {"code": 429, "message": "x"}}, {"retry-after": "2"}, ErrorClass.RATE_LIMITED),
        (529, {}, {"x-should-retry": "false"}, ErrorClass.BAD_REQUEST),
        (429, ANTH_RL, {"retry-after": "6", "x-should-retry": "false"}, ErrorClass.QUOTA_EXHAUSTED),
    ],
)
def test_classify_responses(status: int, body: object, headers: dict[str, str], expected: ErrorClass | None) -> None:
    assert _classify(status, body, headers) == expected


def test_classify_exceptions_and_stream() -> None:
    rq = httpx.Request("POST", "https://x")
    assert classify(httpx.ReadTimeout("t", request=rq)) == ErrorClass.TIMEOUT_AFTER_DISPATCH
    assert classify(httpx.ConnectError("c", request=rq)) == ErrorClass.CONNECT_ERROR
    assert classify(httpx.ConnectTimeout("c", request=rq)) == ErrorClass.CONNECT_ERROR
    assert classify(ValueError("x")) is None
    sse = b'event: error\ndata: {"type":"error","error":{"type":"overloaded_error"}}\n\n'
    r = httpx.Response(200, headers={"content-type": "text/event-stream"}, content=sse)
    assert classify(r, body=sse) == ErrorClass.STREAM_ABORTED
    ok = b'event: message_start\ndata: {"type":"message_start"}\n\n'
    r2 = httpx.Response(200, headers={"content-type": "text/event-stream"}, content=ok)
    assert classify(r2, body=ok) is None
