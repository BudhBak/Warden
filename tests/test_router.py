from __future__ import annotations

import json
import random
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from kernel.llm.errors import AllProvidersOpen, ConfigError
from kernel.llm.providers import LLMRequest, LLMResponse, Message, Provider
from kernel.llm.router import BreakerState, ManualClock, Router, default_chains

KEY_A, KEY_B = "sk-ant-AAAA1111", "sk-or-BBBB2222"
ANTH = Provider("anth", "anthropic", "https://api.anthropic.com", KEY_A, "claude-sonnet-5-5", "anthropic")
ALT = Provider("alt", "openai", "https://openrouter.ai/api/v1", KEY_B, "openai/gpt-5.5", "openai_compat")


def request(key: str = "k0") -> LLMRequest:
    return LLMRequest("patcher", "sys", (Message("user", "go"),), 64, None, None, key)


def a_ok(text: str = "hello") -> httpx.Response:
    return httpx.Response(
        200,
        json={
            "model": "claude-sonnet-5-5",
            "content": [{"type": "text", "text": text}],
            "usage": {"input_tokens": 1, "output_tokens": 2},
            "stop_reason": "end_turn",
        },
    )


def o_ok(text: str = "hello") -> httpx.Response:
    return httpx.Response(
        200,
        json={"model": "m", "choices": [{"message": {"content": text}, "finish_reason": "stop"}], "usage": {}},
    )


def ok_for(req: httpx.Request, text: str = "hello") -> httpx.Response:
    return a_ok(text) if req.url.path.endswith("/v1/messages") else o_ok(text)


def is_anth(r: httpx.Request) -> bool:
    return "anthropic.com" in r.url.host


SPEND = {"type": "error", "error": {"type": "rate_limit_error", "message": "spend limit reached"}}


class Harness:
    def __init__(self, handler: Callable[[httpx.Request, int], httpx.Response], chain: list[Provider]) -> None:
        self.calls: list[httpx.Request] = []
        self.events: list[tuple[str, dict[str, Any]]] = []
        self.clock = ManualClock()

        def h(req: httpx.Request) -> httpx.Response:
            self.calls.append(req)
            return handler(req, len(self.calls))

        self.router = Router(
            {"patcher": chain},
            transport=httpx.MockTransport(h),
            clock=self.clock,
            rng=random.Random(7),
            on_event=lambda k, p: self.events.append((k, p)),
        )

    def call(self, **kw: Any) -> LLMResponse:
        return self.router.call("patcher", request(), run_id="r", call_index=0, **kw)

    def hosts(self) -> list[str]:
        return [c.url.host for c in self.calls]


def test_success_first_try() -> None:
    h = Harness(lambda r, n: ok_for(r), [ANTH, ALT])
    assert h.call().text == "hello" and len(h.calls) == 1 and not h.events


def test_spend_cap_never_retried_then_failover() -> None:
    h = Harness(lambda r, n: httpx.Response(429, json=SPEND) if is_anth(r) else ok_for(r), [ANTH, ALT])
    assert h.call().text == "hello"
    assert h.hosts() == ["api.anthropic.com", "openrouter.ai"]  # exactly one call to the capped provider
    assert h.router.state.breaker("anth").state is BreakerState.FORCED_OPEN
    h.call()  # terminal for the rest of the run: not even tried
    assert h.hosts().count("api.anthropic.com") == 1
    assert any(p["action"] == "failover" for _, p in h.events)


def test_rate_limited_floor_and_no_breaker_effect() -> None:
    def handler(r: httpx.Request, n: int) -> httpx.Response:
        if n <= 3:
            return httpx.Response(429, json={"type": "error"}, headers={"retry-after": "6"})
        return ok_for(r)

    h = Harness(handler, [ANTH])
    assert h.call().text == "hello"
    assert len(h.calls) == 4
    assert all(s >= 6.0 for s in h.clock.slept[:3])
    retries = [p for k, p in h.events if k == "llm.retry"]
    assert [p["class"] for p in retries] == ["RATE_LIMITED"] * 3
    assert all(isinstance(p["sleep_ms"], int) and p["sleep_ms"] >= 6000 for p in retries)
    assert h.router.state.breaker("anth").state is BreakerState.CLOSED


def test_rate_limited_many_never_trips_breaker() -> None:
    h = Harness(lambda r, n: httpx.Response(429, headers={"retry-after": "1"}, json={}), [ANTH])
    for _ in range(10):
        with pytest.raises(AllProvidersOpen):
            h.call()
    assert h.router.state.breaker("anth").state is BreakerState.CLOSED


def test_overloaded_retries_twice_then_failover() -> None:
    h = Harness(lambda r, n: httpx.Response(529, json={}) if "anthropic.com" in r.url.host else ok_for(r), [ANTH, ALT])
    assert h.call().text == "hello"
    assert h.hosts() == ["api.anthropic.com"] * 3 + ["openrouter.ai"]


def test_jitter_bounds_in_retry_events() -> None:
    for seed in range(40):
        h = Harness(lambda r, n: httpx.Response(503, json={}) if n < 3 else ok_for(r), [ANTH])
        h.router.rng = random.Random(seed)
        h.call()
        s = h.clock.slept
        assert 0 <= s[0] <= 0.5 and 0 <= s[1] <= 1.0


def test_connect_error_retried() -> None:
    def handler(r: httpx.Request, n: int) -> httpx.Response:
        if n == 1:
            raise httpx.ConnectError("boom", request=r)
        return ok_for(r)

    h = Harness(handler, [ANTH])
    assert h.call().text == "hello" and len(h.calls) == 2


def test_timeout_after_dispatch_hook_decides() -> None:
    def handler(r: httpx.Request, n: int) -> httpx.Response:
        if n == 1:
            raise httpx.ReadTimeout("slow", request=r)
        return ok_for(r)

    h = Harness(handler, [ANTH, ALT])
    seen: list[str] = []
    h.router._verify = lambda p, q: (seen.append(q.idempotency_key) or False)  # type: ignore[func-returns-value]
    assert h.call().text == "hello"
    assert seen == ["k0"] and h.hosts() == ["api.anthropic.com", "openrouter.ai"]

    h2 = Harness(handler, [ANTH])
    assert h2.call().text == "hello" and len(h2.calls) == 2  # default hook retries


def test_stream_abort_retried() -> None:
    sse = b'event: error\ndata: {"type":"error","error":{"type":"overloaded_error"}}\n\n'

    def handler(r: httpx.Request, n: int) -> httpx.Response:
        if n == 1:
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=sse)
        return ok_for(r)

    h = Harness(handler, [ANTH])
    assert h.call().text == "hello" and len(h.calls) == 2
    assert h.events[0][1]["class"] == "STREAM_ABORTED"


def test_schema_reask_at_most_two() -> None:
    texts = iter(["bad1", "bad2", "good"])
    h = Harness(lambda r, n: ok_for(r, next(texts)), [ANTH])
    errs: list[str] = []

    def validator(t: str) -> str | None:
        errs.append(t)
        return None if t == "good" else f"{t} is wrong"

    assert h.call(validator=validator).text == "good"
    assert len(h.calls) == 3
    last = json.loads(h.calls[2].content)["messages"]
    assert "bad2 is wrong" in last[-1]["content"] and last[-2]["content"] == "bad2"
    assert len({c.headers["idempotency-key"] for c in h.calls}) == 3


def test_schema_exhausted_fails_over_then_all_open() -> None:
    h = Harness(lambda r, n: ok_for(r, "never"), [ANTH, ALT])
    with pytest.raises(AllProvidersOpen) as ei:
        h.call(validator=lambda t: "nope")
    assert len(h.calls) == 6  # 1 + 2 re-asks per provider
    assert "SCHEMA_INVALID" in str(ei.value)


def test_auth_and_bad_request_terminal() -> None:
    h = Harness(lambda r, n: httpx.Response(401, json={}) if "anthropic.com" in r.url.host else ok_for(r), [ANTH, ALT])
    assert h.call().text == "hello" and h.hosts() == ["api.anthropic.com", "openrouter.ai"]
    assert h.router.state.breaker("anth").state is BreakerState.FORCED_OPEN
    h2 = Harness(lambda r, n: httpx.Response(400, json={}), [ANTH])
    with pytest.raises(AllProvidersOpen):
        h2.call()
    assert len(h2.calls) == 1 and h2.router.state.breaker("anth").state is BreakerState.CLOSED


def test_x_should_retry_false_not_retried() -> None:
    h = Harness(lambda r, n: httpx.Response(529, json={}, headers={"x-should-retry": "false"}), [ANTH])
    with pytest.raises(AllProvidersOpen):
        h.call()
    assert len(h.calls) == 1


def test_breaker_opens_then_skips_provider_and_recovers() -> None:
    mode = {"fail": True}

    def handler(r: httpx.Request, n: int) -> httpx.Response:
        if "anthropic.com" in r.url.host and mode["fail"]:
            return httpx.Response(500, json={})
        return ok_for(r)

    h = Harness(handler, [ANTH, ALT])
    for _ in range(4):
        h.call()
    br = h.router.state.breaker("anth")
    assert BreakerState(br.state) is BreakerState.OPEN
    before = h.hosts().count("api.anthropic.com")
    h.call()
    assert h.hosts().count("api.anthropic.com") == before  # skipped while OPEN
    mode["fail"] = False
    h.clock.advance(31)
    assert h.call().text == "hello" and h.call().text == "hello"
    assert BreakerState(br.state) is BreakerState.CLOSED


def test_slow_call_counts_toward_breaker() -> None:
    h = Harness(lambda r, n: ok_for(r), [ANTH, ALT])

    def slow(r: httpx.Request, n: int) -> httpx.Response:
        h.clock.advance(31)
        return ok_for(r)

    h.router._inner = httpx.MockTransport(lambda r: slow(r, 0))
    for _ in range(10):
        h.call()
    assert h.router.state.breaker("anth").state is BreakerState.OPEN


def test_all_providers_open_never_bypasses() -> None:
    h = Harness(lambda r, n: httpx.Response(500, json={}), [ANTH, ALT])
    for _ in range(6):
        with pytest.raises(AllProvidersOpen):
            h.call()
    n = len(h.calls)
    with pytest.raises(AllProvidersOpen) as ei:
        h.call()
    assert len(h.calls) == n  # nothing was sent: no breaker bypass
    assert KEY_A not in str(ei.value) and KEY_B not in str(ei.value)
    assert all(h.router.state.breaker(p).state is BreakerState.OPEN for p in ("anth", "alt"))


def test_events_are_jcs_safe() -> None:
    from kernel.cert import jcs

    h = Harness(lambda r, n: httpx.Response(529, json={}) if n < 3 else ok_for(r), [ANTH])
    h.call()
    for _, p in h.events:
        jcs.canonicalize(p)


def test_unknown_role_and_repr_hides_keys() -> None:
    h = Harness(lambda r, n: ok_for(r), [ANTH])
    with pytest.raises(ConfigError):
        h.router.call("verifier", request(), run_id="r", call_index=0)
    assert KEY_A not in repr(h.router) and KEY_A not in repr(h.router.chains)


ENV = {"ANTHROPIC_API_KEY": KEY_A, "OPENROUTER_API_KEY": KEY_B, "OPENAI_API_KEY": "sk-oai-CCCC3333",
       "WARDEN_ALLOW_ANTHROPIC_API": "1", "WARDEN_ALLOW_PAID_LLM": "1"}


def test_default_chains_shape() -> None:
    ch = default_chains(ENV)
    assert set(ch) == {"patcher", "patcher_resample", "patcher_alt", "forger", "claims", "explainer"}
    assert [p.model for p in ch["patcher"]] == [
        "claude-sonnet-5-5",
        "anthropic/claude-sonnet-5-5",
        "openai/gpt-5.5",
        "gpt-5.5",
    ]
    assert ch["patcher"][0].kind == "anthropic" and ch["patcher"][1].kind == "openai_compat"
    assert all("haiku" in p.model for p in ch["claims"][:2])


def test_forger_vendor_differs_from_patcher() -> None:
    ch = default_chains(ENV)
    primary = ch["patcher"][0].vendor
    assert ch["forger"] and all(p.vendor != primary for p in ch["forger"])


def test_forger_alt_model_env_and_missing_keys() -> None:
    ch = default_chains({**ENV, "WARDEN_ALT_MODEL": "google/gemini-x"})
    assert [p.model for p in ch["forger"]] == ["google/gemini-x"]
    ch2 = default_chains({"ANTHROPIC_API_KEY": KEY_A, "OPENAI_API_KEY": "sk-oai-CCCC3333",
                          "WARDEN_ALLOW_ANTHROPIC_API": "1", "WARDEN_ALLOW_PAID_LLM": "1"})
    assert [p.name for p in ch2["patcher"]] == ["anthropic-patcher", "openai-alt"]
    assert [p.name for p in ch2["forger"]] == ["openai-alt"]


def test_config_error_without_cross_vendor() -> None:
    with pytest.raises(ConfigError):
        default_chains({"ANTHROPIC_API_KEY": KEY_A, "WARDEN_ALLOW_ANTHROPIC_API": "1"})
    with pytest.raises(ConfigError):
        default_chains({**ENV, "OPENAI_API_KEY": "", "WARDEN_ALT_MODEL": "anthropic/claude-x"})
    with pytest.raises(ConfigError):
        default_chains({})


CUSTOM = {"WARDEN_LLM_BASE_URL": "http://localhost:11434/v1", "WARDEN_LLM_MODEL": "qwen3-coder:30b",
          "WARDEN_LLM_VENDOR": "qwen"}


def test_a_custom_openai_compatible_endpoint_joins_the_non_claude_providers() -> None:
    ch = default_chains({**ENV, **CUSTOM})
    names = [p.name for p in ch["patcher"]]
    assert names[:2] == ["anthropic-patcher", "openrouter-patcher"] and names[2] == "custom"
    c = ch["patcher"][2]
    assert (c.vendor, c.model, c.kind, c.schema_mode) == ("qwen", "qwen3-coder:30b", "openai_compat", "json_object")
    assert "custom" in [p.name for p in ch["forger"]]  # another vendor than the patcher's: a valid Forger


def test_custom_endpoint_can_be_the_model_under_test() -> None:
    ch = default_chains({**ENV, **CUSTOM, "WARDEN_LLM_PATCHER_FIRST": "1"})
    assert ch["patcher"][0].name == "custom" and ch["patcher_resample"][0].name == "custom"
    assert all(p.vendor != "qwen" for p in ch["forger"]) and ch["forger"]
    alone = default_chains({**CUSTOM, "WARDEN_LLM_PATCHER_FIRST": "1", "OPENAI_API_KEY": "sk-oai-CCCC3333",
                            "WARDEN_ALLOW_PAID_LLM": "1"})
    assert [p.name for p in alone["patcher"]] == ["custom", "openai-alt"]
    assert [p.name for p in alone["forger"]] == ["openai-alt"]


def test_a_keyless_local_endpoint_sends_no_authorization_header() -> None:
    p = default_chains({**ENV, **CUSTOM})["patcher"][2]
    r = p.build_request(request())
    assert "authorization" not in {k.lower() for k in r.headers} and str(r.url).startswith("http://localhost:11434/")
    keyed = default_chains({**ENV, **CUSTOM, "WARDEN_LLM_BASE_URL": "https://llm.example.com/v1",
                            "WARDEN_LLM_API_KEY": "sk-custom-DDDD4444"})["patcher"][2]
    assert keyed.build_request(request()).headers["authorization"] == "Bearer sk-custom-DDDD4444"
    assert "DDDD4444" not in repr(keyed)


@pytest.mark.parametrize("bad", [
    {"WARDEN_LLM_BASE_URL": "http://llm.example.com/v1"},  # a key in clear text over a network
    {"WARDEN_LLM_BASE_URL": "https://user:pw@llm.example.com/v1"},
    {"WARDEN_LLM_BASE_URL": "file:///etc/passwd"},
    {"WARDEN_LLM_MODEL": ""},
    {"WARDEN_LLM_MODEL": "a model"},
    {"WARDEN_LLM_VENDOR": ""},
    {"WARDEN_LLM_VENDOR": "Evil Vendor"},
    {"WARDEN_LLM_SCHEMA_MODE": "none"},
])
def test_custom_endpoint_configuration_is_validated(bad: dict[str, str]) -> None:
    with pytest.raises(ConfigError):
        default_chains({**ENV, **CUSTOM, **bad})
