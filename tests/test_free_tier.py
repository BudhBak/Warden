"""Zero-cost multi-provider routing: NVIDIA NIM, Groq and Google AI Studio free tiers, paced, with 429/503 backoff.

No network: every provider call is answered by an ``httpx.MockTransport`` and time is a ``ManualClock``.
"""

from __future__ import annotations

import json
import random
from collections.abc import Callable

import httpx
import pytest

from bench.free_sweep import (
    FREE_HOSTS,
    FreeTierGuard,
    NotFreeTier,
    catalogue_ids,
    chains_for,
    forger_for,
    split_spec,
)
from kernel.llm.errors import AllProvidersOpen, ConfigError, ErrorClass, classify, retry_hint
from kernel.llm.providers import GEMINI_URL, GROQ_URL, NVIDIA_URL, LLMRequest, Message, Provider, org_vendor
from kernel.llm.router import (
    PACED_BURST,
    ManualClock,
    Router,
    default_chains,
    free_backoff,
    free_tier_provider,
)

NV, GQ, GM, OR = "nvapi-test-NNNN1111", "gsk_test_GGGG2222", "AIza-test-MMMM3333", "sk-or-test-OOOO4444"
SCHEMA = {"type": "object", "properties": {"ok": {"type": "boolean"}}, "required": ["ok"]}


def req(key: str = "k0") -> LLMRequest:
    return LLMRequest("patcher", "sys", (Message("user", "hi"),), 64, None, SCHEMA, key)


def ok(text: str = '{"ok":true}', model: str = "m") -> httpx.Response:
    return httpx.Response(200, json={"choices": [{"message": {"content": text}, "finish_reason": "stop"}],
                                     "usage": {"prompt_tokens": 3, "completion_tokens": 2}, "model": model})


def router(handler: Callable[[httpx.Request], httpx.Response], chain: list[Provider],
           clock: ManualClock | None = None) -> tuple[Router, ManualClock, list[httpx.Request]]:
    seen: list[httpx.Request] = []

    def h(r: httpx.Request) -> httpx.Response:
        seen.append(r)
        return handler(r)

    clk = clock or ManualClock()
    return (Router({"patcher": chain}, transport=httpx.MockTransport(h), clock=clk, rng=random.Random(0)), clk,
            seen)


# --- providers and chains ---------------------------------------------------------------------------------------

def test_org_vendor_maps_hosted_ids_to_their_lab() -> None:
    assert org_vendor("meta/llama-3.3-70b-instruct") == "meta"
    assert org_vendor("qwen/qwen3-coder-480b-a35b-instruct") == "alibaba"
    assert org_vendor("deepseek-ai/deepseek-v3.1") == "deepseek"
    assert org_vendor("someorg/new-model") == "someorg"
    with pytest.raises(ValueError):
        org_vendor("no-slash")


def test_free_tier_provider_settings() -> None:
    nv = free_tier_provider("nvidia", "meta/llama-3.3-70b-instruct", NV, {})
    assert (nv.base_url, nv.vendor, nv.rpm, nv.bucket_key, nv.schema_mode) == (
        NVIDIA_URL, "meta", 36, "nvidia", "json_object")
    assert nv.free_tier and nv.temperature_override is None
    gq = free_tier_provider("groq", "openai/gpt-oss-120b", GQ, {"WARDEN_GROQ_RPM": "20"})
    assert (gq.base_url, gq.vendor, gq.rpm, gq.temperature_override) == (GROQ_URL, "openai", 20, 1000)
    assert gq.bucket_key == gq.name  # Groq limits are per model
    gm = free_tier_provider("gemini", "gemini-2.5-flash-lite", GM, {})
    assert (gm.base_url, gm.vendor, gm.rpm) == (GEMINI_URL, "google", 8)
    r = gm.build_request(req())
    body = json.loads(r.content)
    assert str(r.url) == f"{GEMINI_URL}/chat/completions" and body["response_format"] == {"type": "json_object"}
    assert set(body) <= {"model", "max_tokens", "messages", "response_format", "temperature"}  # portable fields only
    for p in (nv, gq, gm):
        assert NV not in repr(p) and GQ not in repr(p) and GM not in repr(p)
    with pytest.raises(ConfigError):
        free_tier_provider("openrouter", "x/y", OR, {})
    with pytest.raises(ConfigError):
        free_tier_provider("nvidia", "m", NV, {"WARDEN_NVIDIA_RPM": "fast"})
    with pytest.raises(ConfigError):
        free_tier_provider("nvidia", "no-org-model", NV, {})


def test_one_nvidia_key_alone_satisfies_cross_vendor_independence() -> None:
    ch = default_chains({"NVIDIA_API_KEY": NV})
    assert [p.name for p in ch["patcher"]] == ["nvidia-primary", "nvidia-secondary"]
    assert ch["patcher"][0].model == "mistralai/mistral-large-4-1t-a52b" and ch["patcher"][0].vendor == "mistral"
    assert [p.name for p in ch["forger"]] == ["nvidia-secondary"] and ch["forger"][0].vendor == "zhipu"
    assert {p.bucket_key for p in ch["patcher"]} == {"nvidia"}  # one key's quota, one pacer


def test_free_tiers_order_and_gemini_serves_low_volume_roles() -> None:
    ch = default_chains({"NVIDIA_API_KEY": NV, "GROQ_API_KEY": GQ, "GOOGLE_API_KEY": GM})
    names = [p.name for p in ch["patcher"]]
    assert names == ["nvidia-primary", "nvidia-secondary", "groq-primary", "groq-fast", "groq-secondary"]
    assert "gemini" in [p.name for p in ch["forger"]] and "gemini" in [p.name for p in ch["claims"]]
    assert all(p.free_tier for role in ch.values() for p in role)
    opted = default_chains({"NVIDIA_API_KEY": NV, "GEMINI_API_KEY": GM, "WARDEN_GEMINI_PATCHER": "1"})
    assert [p.name for p in opted["patcher"]][-1] == "gemini"
    assert opted["forger"][0].vendor != opted["patcher"][0].vendor
    for env in ({"GEMINI_API_KEY": GM}, {"GEMINI_API_KEY": GM, "WARDEN_GEMINI_PATCHER": "1"}):
        with pytest.raises(ConfigError):  # Gemini alone cannot be both the patcher's lab and another lab (X4)
            default_chains(env)


def test_paid_gateways_are_ignored_unless_explicitly_allowed() -> None:
    ch = default_chains({"NVIDIA_API_KEY": NV, "OPENROUTER_API_KEY": OR, "OPENAI_API_KEY": "sk-oai-x"})
    assert all("openrouter" not in p.base_url and "openai.com" not in p.base_url
               for role in ch.values() for p in role)
    with pytest.raises(ConfigError) as ei:
        default_chains({"OPENROUTER_API_KEY": OR})
    assert OR not in str(ei.value)
    paid = default_chains({"NVIDIA_API_KEY": NV, "OPENROUTER_API_KEY": OR, "WARDEN_ALLOW_PAID_LLM": "1"})
    assert any("openrouter.ai" in p.base_url for p in paid["patcher"])


# --- classification ---------------------------------------------------------------------------------------------

GEMINI_MINUTE = json.dumps([{"error": {"code": 429, "status": "RESOURCE_EXHAUSTED",
                                       "message": "You exceeded your current quota.", "details": [
                                           {"violations": [{"quotaId": "GenerateRequestsPerMinutePerProjectPerModel-"
                                                                       "FreeTier"}]},
                                           {"@type": "type.googleapis.com/google.rpc.RetryInfo",
                                            "retryDelay": "23s"}]}}]).encode()
GEMINI_DAY = GEMINI_MINUTE.replace(b"PerMinute", b"PerDay")
GROQ_TPD = (b'{"error":{"message":"Rate limit reached for model openai/gpt-oss-120b on tokens per day (TPD): '
            b'Limit 200000, Used 199000. Please try again in 7m12s.","type":"tokens","code":"rate_limit_exceeded"}}')


def test_free_tier_429_without_retry_after_is_a_minute_window_not_a_spent_quota() -> None:
    bare = httpx.Response(429, content=b'{"error":"Too Many Requests"}')
    assert classify(bare) is ErrorClass.QUOTA_EXHAUSTED  # paid gateways: unchanged, fail over
    assert classify(bare, free_tier=True) is ErrorClass.RATE_LIMITED


def test_gemini_per_minute_quota_wording_is_rate_limited_with_its_retry_delay() -> None:
    r = httpx.Response(429, content=GEMINI_MINUTE)
    assert classify(r, free_tier=True) is ErrorClass.RATE_LIMITED
    assert retry_hint(r) == 23.0
    assert classify(r) is ErrorClass.QUOTA_EXHAUSTED  # "quota" + no header still means spent on a paid route


def test_named_daily_caps_and_long_waits_fail_over() -> None:
    assert classify(httpx.Response(429, content=GEMINI_DAY), free_tier=True) is ErrorClass.QUOTA_EXHAUSTED
    assert classify(httpx.Response(429, content=GROQ_TPD), free_tier=True) is ErrorClass.QUOTA_EXHAUSTED
    long_wait = httpx.Response(429, headers={"retry-after": "600"}, content=b"{}")
    assert classify(long_wait, free_tier=True) is ErrorClass.QUOTA_EXHAUSTED
    short = httpx.Response(429, headers={"retry-after": "3"}, content=b"{}")
    assert classify(short, free_tier=True) is ErrorClass.RATE_LIMITED


def test_retry_hint_reads_http_date_form() -> None:
    r = httpx.Response(429, headers={"retry-after": "Sun, 06 Dec 2026 10:00:30 GMT",
                                     "date": "Sun, 06 Dec 2026 10:00:00 GMT"})
    assert retry_hint(r) == 30.0
    assert retry_hint(httpx.Response(429)) is None


def test_503_is_overloaded_and_auth_is_terminal_on_free_tiers() -> None:
    assert classify(httpx.Response(503), free_tier=True) is ErrorClass.OVERLOADED
    assert classify(httpx.Response(401), free_tier=True) is ErrorClass.AUTH


# --- pacing and backoff in the router ---------------------------------------------------------------------------

def test_paced_provider_spaces_calls_under_its_rpm() -> None:
    p = free_tier_provider("groq", "openai/gpt-oss-120b", GQ, {"WARDEN_GROQ_RPM": "30"})
    rt, clk, seen = router(lambda r: ok(), [p])
    for i in range(PACED_BURST + 2):
        rt.call("patcher", req(f"k{i}"), run_id="r", call_index=i)
    assert len(seen) == PACED_BURST + 2
    assert clk.slept == pytest.approx([2.0, 2.0])  # a burst of two, then one call per 60/30 s


def test_all_nim_models_share_one_pacer() -> None:
    a = free_tier_provider("nvidia", "meta/llama-3.3-70b-instruct", NV, {"WARDEN_NVIDIA_RPM": "60"})
    b = free_tier_provider("nvidia", "qwen/qwen3-coder-480b-a35b-instruct", NV, {"WARDEN_NVIDIA_RPM": "60"})
    clk = ManualClock()
    ra, _, _ = router(lambda r: ok(), [a], clk)
    ra.chains["other"] = (b,)
    for i in range(2):
        ra.call("patcher", req(f"a{i}"), run_id="r", call_index=i)
    ra.call("other", req("b0"), run_id="r", call_index=2)
    assert clk.slept == pytest.approx([1.0])  # b waited on the tokens a used


def test_429_without_a_hint_waits_an_exponential_floor_then_succeeds() -> None:
    p = free_tier_provider("nvidia", "meta/llama-3.3-70b-instruct", NV, {})
    replies = iter([httpx.Response(429), httpx.Response(429), ok()])
    rt, clk, seen = router(lambda r: next(replies), [p])
    assert rt.call("patcher", req(), run_id="r", call_index=0).text == '{"ok":true}'
    assert len(seen) == 3
    assert clk.slept[0] >= free_backoff(36, 1) and clk.slept[1] >= free_backoff(36, 2)
    assert free_backoff(36, 1) == pytest.approx(60 / 36 * 2) and free_backoff(1, 9) == 60.0


def test_retry_after_and_retry_delay_are_honoured() -> None:
    p = free_tier_provider("gemini", "gemini-2.5-flash-lite", GM, {})
    replies = iter([httpx.Response(429, content=GEMINI_MINUTE), httpx.Response(503, headers={"retry-after": "9"}),
                    ok()])
    rt, clk, _ = router(lambda r: next(replies), [p])
    rt.call("patcher", req(), run_id="r", call_index=0)
    assert clk.slept[0] >= 23.0 and clk.slept[1] >= 9.0


def test_transient_503_backs_off_and_recovers() -> None:
    p = free_tier_provider("groq", "openai/gpt-oss-120b", GQ, {})
    replies = iter([httpx.Response(503), ok()])
    rt, clk, seen = router(lambda r: next(replies), [p])
    rt.call("patcher", req(), run_id="r", call_index=0)
    assert len(seen) == 2 and clk.slept[0] >= free_backoff(28, 1)


def test_daily_cap_fails_over_immediately_to_the_next_free_provider() -> None:
    gm = free_tier_provider("gemini", "gemini-2.5-flash-lite", GM, {})
    nv = free_tier_provider("nvidia", "meta/llama-3.3-70b-instruct", NV, {})
    rt, clk, seen = router(lambda r: httpx.Response(429, content=GEMINI_DAY) if "googleapis" in str(r.url)
                           else ok(), [gm, nv])
    rt.call("patcher", req(), run_id="r", call_index=0)
    assert [r.url.host for r in seen] == ["generativelanguage.googleapis.com", "integrate.api.nvidia.com"]
    assert clk.slept == []


def test_a_persistent_minute_limit_gives_up_after_bounded_retries() -> None:
    p = free_tier_provider("groq", "openai/gpt-oss-120b", GQ, {})
    rt, _, seen = router(lambda r: httpx.Response(429), [p])
    with pytest.raises(AllProvidersOpen):
        rt.call("patcher", req(), run_id="r", call_index=0)
    assert len(seen) == 4  # first try + 3 RATE_LIMITED retries


# --- the zero-cost sweep ----------------------------------------------------------------------------------------

def test_guard_refuses_every_non_free_host_unsent_and_caps_calls() -> None:
    sent: list[str] = []

    def answer(r: httpx.Request) -> httpx.Response:
        sent.append(r.url.host)
        return ok()

    guard = FreeTierGuard(httpx.MockTransport(answer), max_calls=2)
    with httpx.Client(transport=guard) as c:
        with pytest.raises(NotFreeTier):
            c.post("https://openrouter.ai/api/v1/chat/completions", content=b"{}")
        c.post(f"{NVIDIA_URL}/chat/completions", content=b'{"model":"meta/x"}')
        c.get(f"{GROQ_URL}/models")
        with pytest.raises(NotFreeTier):
            c.post(f"{NVIDIA_URL}/chat/completions", content=b"{}")
    assert sent == ["integrate.api.nvidia.com", "api.groq.com"] and guard.refused == 2 and guard.calls == 2
    assert guard.log[0]["model"] == "meta/x" and guard.log[0]["head"] == '{"ok":true}'
    assert FREE_HOSTS == {"integrate.api.nvidia.com", "api.groq.com", "generativelanguage.googleapis.com"}


def test_sweep_chains_use_only_the_model_under_test_and_a_forger_of_another_lab() -> None:
    env = {"NVIDIA_API_KEY": NV, "GROQ_API_KEY": GQ}
    mistral, glm = "nvidia:mistralai/mistral-large-4-1t-a52b", "nvidia:z-ai/glm-5.3-flash"
    usable = {mistral, glm}
    assert forger_for("groq:openai/gpt-oss-120b", env, usable) == mistral
    assert forger_for(mistral, env, usable) == glm  # never the model under test's own lab
    assert forger_for(mistral, env, {mistral}) is None
    ch = chains_for("groq:openai/gpt-oss-120b", mistral, env)
    assert [p.model for p in ch["patcher"]] == ["openai/gpt-oss-120b"] == [p.model for p in ch["patcher_alt"]]
    assert ch["forger"][0].vendor == "mistral" and all(p.free_tier for r in ch.values() for p in r)
    with pytest.raises(ConfigError):
        chains_for("nvidia:meta/a", "nvidia:meta/b", env)
    with pytest.raises(ConfigError):
        split_spec("openrouter:openai/gpt-5.5")
    with pytest.raises(ConfigError):
        chains_for("gemini:gemini-2.5-flash-lite", "nvidia:meta/a", env)  # no Gemini key


def test_catalogue_ids_accept_gemini_model_prefixes() -> None:
    ids = catalogue_ids({"data": [{"id": "models/gemini-2.5-flash-lite"}, {"id": "meta/llama-3.3-70b-instruct"}]})
    assert {"gemini-2.5-flash-lite", "meta/llama-3.3-70b-instruct"} <= ids
    assert catalogue_ids({}) == set() and catalogue_ids(None) == set()
