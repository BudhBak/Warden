"""Claude CLI provider + Groq chains: request shape, error taxonomy, isolation, egress filter, chaos parity."""

from __future__ import annotations

import json
import subprocess
from typing import Any

import httpx
import pytest

from kernel.llm.claude_cli import CLI_HOST, ENV_ALLOW, ClaudeCLITransport, build_argv, child_env, render_prompt
from kernel.llm.errors import AllProvidersOpen, ConfigError, ErrorClass, classify
from kernel.llm.providers import CLAUDE_CLI_URL, LLMRequest, LLMResponse, Message, Provider, groq_vendor
from kernel.llm.router import ManualClock, Router, default_chains

CLI = Provider("claude-cli-patcher", "anthropic", CLAUDE_CLI_URL, "", "claude-sonnet-5-5", "claude_cli")
SCHEMA = {"type": "object", "properties": {"tool": {"type": "string"}}, "required": ["tool"],
          "additionalProperties": False}


def req(*msgs: str, schema: dict[str, Any] | None = None, key: str = "k1") -> LLMRequest:
    roles = ["user", "assistant"]
    return LLMRequest("patcher", "sys prompt", tuple(Message(roles[i % 2], m) for i, m in enumerate(msgs)),
                      1000, 200, schema, key)


def ok_json(text: str = "hello", *, structured: Any = None, cost: float = 0.0123) -> bytes:
    d: dict[str, Any] = {"type": "result", "subtype": "success", "is_error": False, "result": text,
                         "usage": {"input_tokens": 3, "cache_creation_input_tokens": 100, "cache_read_input_tokens": 7,
                                   "output_tokens": 11},
                         "modelUsage": {"claude-sonnet-5-5": {}}, "total_cost_usd": cost}
    if structured is not None:
        d["structured_output"] = structured
    return json.dumps(d).encode()


class FakeRunner:
    def __init__(self, *outs: tuple[int, bytes, bytes] | BaseException) -> None:
        self.outs = list(outs)
        self.calls: list[dict[str, Any]] = []

    def __call__(self, argv: list[str], **kw: Any) -> subprocess.CompletedProcess[bytes]:
        self.calls.append({"argv": argv, **kw})
        out = self.outs.pop(0)
        if isinstance(out, BaseException):
            raise out
        rc, so, se = out
        return subprocess.CompletedProcess(argv, rc, so, se)


def send(runner: FakeRunner, r: LLMRequest, provider: Provider = CLI) -> httpx.Response:
    tr = ClaudeCLITransport(httpx.MockTransport(lambda q: httpx.Response(599)), exe="claude", runner=runner,
                            environ={"PATH": "/bin", "ANTHROPIC_API_KEY": "sk-ant-PAID", "GROQ_API_KEY": "gsk_x",
                                     "USERPROFILE": "C:/u"})
    with httpx.Client(transport=tr) as c:
        return c.send(provider.build_request(r))


def test_success_maps_to_anthropic_shape_with_usage_and_cost() -> None:
    run = FakeRunner((0, ok_json("pong"), b""))
    resp = send(run, req("ping"))
    assert classify(resp) is None
    parsed = CLI.parse_response(resp)
    assert parsed == LLMResponse("pong", 110, 11, "claude-sonnet-5-5", "end_turn", 12300)
    call = run.calls[0]
    assert call["input"] == b"ping"  # prompt on stdin, never argv
    argv = call["argv"]
    assert argv[argv.index("--tools") + 1] == "" and "--strict-mcp-config" in argv
    assert argv[argv.index("--setting-sources") + 1] == "" and "--no-session-persistence" in argv
    assert argv[argv.index("--system-prompt") + 1] == "sys prompt" and "--json-schema" not in argv


def test_child_env_never_carries_vendor_keys() -> None:
    run = FakeRunner((0, ok_json(), b""))
    send(run, req("x"))
    env = run.calls[0]["env"]
    assert env == {"PATH": "/bin", "USERPROFILE": "C:/u"}
    assert not any("KEY" in k or "TOKEN" in k for k in ENV_ALLOW)
    assert child_env({"ANTHROPIC_AUTH_TOKEN": "t", "E2B_API_KEY": "e"}) == {}


def test_schema_is_enforced_by_cli_and_structured_output_preferred() -> None:
    run = FakeRunner((0, ok_json("ignored prose", structured={"tool": "submit"}), b""))
    parsed = CLI.parse_response(send(run, req("go", schema=SCHEMA)))
    assert json.loads(parsed.text) == {"tool": "submit"}
    argv = run.calls[0]["argv"]
    assert json.loads(argv[argv.index("--json-schema") + 1]) == SCHEMA
    body = json.loads(CLI.build_request(req("go", schema=SCHEMA)).content)
    assert "temperature" not in body and body["warden_json_schema"] == SCHEMA
    assert "Respond with only JSON" not in body["system"]  # enforced by --json-schema instead


def test_multi_turn_transcript_rendering() -> None:
    text = render_prompt([{"role": "user", "content": "a"}, {"role": "assistant", "content": "b"},
                          {"role": "user", "content": "c"}])
    assert text.endswith("\n\nc") and '"role": "assistant"' in text
    with pytest.raises(ValueError):
        render_prompt([{"role": "assistant", "content": "x"}])


@pytest.mark.parametrize(
    ("out", "expected"),
    [
        ((1, json.dumps({"is_error": True, "subtype": "success", "result": "Claude AI usage limit reached"}).encode(),
          b""), ErrorClass.QUOTA_EXHAUSTED),
        ((1, json.dumps({"is_error": True, "result": "API Error: rate limit"}).encode(), b""),
         ErrorClass.RATE_LIMITED),
        ((1, json.dumps({"is_error": True, "result": "x", "api_error_status": 529}).encode(), b""),
         ErrorClass.OVERLOADED),
        ((1, json.dumps({"is_error": True, "result": "Not logged in · Please run /login"}).encode(), b""),
         ErrorClass.AUTH),
        ((1, b"segfault", b"boom"), ErrorClass.OVERLOADED),
        ((0, b"[]", b""), ErrorClass.OVERLOADED),
    ],
)
def test_error_taxonomy(out: tuple[int, bytes, bytes], expected: ErrorClass) -> None:
    assert classify(send(FakeRunner(out), req("x"))) is expected


def test_timeout_and_missing_exe_are_transport_errors() -> None:
    with pytest.raises(httpx.ReadTimeout) as ei:
        send(FakeRunner(subprocess.TimeoutExpired("claude", 1)), req("x"))
    assert classify(ei.value) is ErrorClass.TIMEOUT_AFTER_DISPATCH
    with pytest.raises(httpx.ConnectError) as ce:
        send(FakeRunner(FileNotFoundError()), req("x"))
    assert classify(ce.value) is ErrorClass.CONNECT_ERROR
    tr = ClaudeCLITransport(httpx.MockTransport(lambda q: httpx.Response(200)), exe=None)
    with httpx.Client(transport=tr) as c, pytest.raises(httpx.ConnectError):
        c.send(CLI.build_request(req("x")))


def test_egress_filter_blocks_undisclosed_email() -> None:
    leak = FakeRunner((0, ok_json("contact someone@example.org for help"), b""))
    resp = send(leak, req("fix the bug"))
    assert resp.status_code == 422 and classify(resp) is ErrorClass.BAD_REQUEST
    assert b"example.org" not in resp.content
    echo = FakeRunner((0, ok_json("maintainer is dev@pricing.test"), b""))
    assert send(echo, req("issue from dev@pricing.test")).status_code == 200  # present in the request


def test_other_hosts_pass_through_and_cli_host_never_forwarded() -> None:
    seen: list[str] = []

    def inner(q: httpx.Request) -> httpx.Response:
        seen.append(q.url.host)
        return httpx.Response(204)

    tr = ClaudeCLITransport(httpx.MockTransport(inner), exe="claude", runner=FakeRunner((0, ok_json(), b"")))
    with httpx.Client(transport=tr) as c:
        assert c.get("https://api.groq.com/openai/v1/models").status_code == 204
        assert c.post(f"http://{CLI_HOST}/other").status_code == 404
    assert seen == ["api.groq.com"]


def test_router_fails_over_from_cli_quota_to_groq_and_chaos_applies() -> None:
    groq = Provider("groq-primary", "openai", "https://api.groq.com/openai/v1", "gsk_SECRET", "openai/gpt-oss-120b",
                    "openai_compat")
    run = FakeRunner((1, json.dumps({"is_error": True, "result": "usage limit reached"}).encode(), b""))

    def http(q: httpx.Request) -> httpx.Response:
        assert q.headers["authorization"] == "Bearer gsk_SECRET"
        return httpx.Response(200, json={"choices": [{"message": {"content": "hi"}, "finish_reason": "stop"}],
                                         "usage": {"prompt_tokens": 1, "completion_tokens": 1},
                                         "model": "openai/gpt-oss-120b"})

    events: list[dict[str, Any]] = []
    r = Router({"patcher": [CLI, groq]}, transport=ClaudeCLITransport(httpx.MockTransport(http), exe="claude",
                                                                         runner=run),
               clock=ManualClock(), on_event=lambda k, p: events.append({"kind": k, **p}))
    out = r.call("patcher", req("x"), run_id="r", call_index=0)
    assert out.text == "hi" and len(run.calls) == 1  # spend cap never retried on the same provider
    assert any(e.get("action") == "failover" for e in events)
    assert "gsk_SECRET" not in json.dumps(events)
    # Chaos wraps the CLI transport like any vendor: the same (seed, run, index) gives the same fault.
    r2 = Router({"patcher": [CLI]}, transport=ClaudeCLITransport(exe="claude", runner=FakeRunner(
        *[(0, ok_json("ok"), b"")] * 40)), clock=ManualClock(), chaos_seed=42)
    outcomes = []
    for i in range(12):
        try:
            outcomes.append(r2.call("patcher", req("x", key=f"k{i}"), run_id="759aaeee", call_index=i).text)
        except AllProvidersOpen:
            outcomes.append("OPEN")
    assert "ok" in outcomes


def test_default_chains_with_cli_and_groq_only() -> None:
    env = {"GROQ_API_KEY": "gsk_k", "ANTHROPIC_API_KEY": "sk-ant-PAID"}  # paid key present but NOT allowed
    ch = default_chains(env, claude_exe="C:/bin/claude")
    assert [p.name for p in ch["patcher"]] == ["claude-cli-patcher", "groq-primary", "groq-fast", "groq-secondary"]
    assert all(p.kind != "anthropic" for chain in ch.values() for p in chain)
    assert [p.model for p in ch["patcher_resample"][:2]] == ["claude-opus-5-5", "claude-sonnet-5-5"]
    assert {p.vendor for p in ch["forger"]} == {"openai", "alibaba"} and ch["forger"][0].model == "openai/gpt-oss-120b"
    assert all(p.vendor != "anthropic" for p in ch["patcher_alt"])
    # Without the CLI the Groq chain is the patcher; the forger must still be another vendor.
    ch2 = default_chains(env, claude_exe=None)
    assert ch2["patcher"][0].vendor == "openai" and all(p.vendor != "openai" for p in ch2["forger"])
    assert default_chains({**env, "WARDEN_CLAUDE_CLI": "0"}, claude_exe="claude")["patcher"][0].name == "groq-primary"
    with pytest.raises(ConfigError):
        default_chains({"ANTHROPIC_API_KEY": "sk-ant-PAID"}, claude_exe=None)
    assert groq_vendor("qwen/qwen3.8-27b") == "alibaba"
    with pytest.raises(ValueError):
        groq_vendor("mystery-model")


def test_long_retry_after_is_quota_and_groq_498_is_overload() -> None:
    q = httpx.Request("POST", "https://api.groq.com/openai/v1/chat/completions")
    assert classify(httpx.Response(429, headers={"retry-after": "7"}, request=q)) is ErrorClass.RATE_LIMITED
    assert classify(httpx.Response(429, headers={"retry-after": "3600"}, request=q)) is ErrorClass.QUOTA_EXHAUSTED
    assert classify(httpx.Response(498, request=q)) is ErrorClass.OVERLOADED


def test_build_argv_shape() -> None:
    argv = build_argv("claude", "claude-opus-5-5", "", None)
    assert argv[:4] == ["claude", "-p", "--output-format", "json"]
    assert argv[argv.index("--model") + 1] == "claude-opus-5-5"


def test_groq_schema_rejection_is_schema_invalid_and_gpt_oss_temperature_pinned() -> None:
    q = httpx.Request("POST", "https://api.groq.com/openai/v1/chat/completions")
    body = {"error": {"message": "Failed to validate JSON.", "type": "invalid_request_error",
                      "code": "json_validate_failed", "failed_generation": ""}}
    assert classify(httpx.Response(400, json=body, request=q)) is ErrorClass.SCHEMA_INVALID
    assert classify(httpx.Response(400, json={"error": {"code": "other"}}, request=q)) is ErrorClass.BAD_REQUEST
    ch = default_chains({"GROQ_API_KEY": "gsk_k"}, claude_exe="claude")
    oss = [p for p in ch["forger"] if p.model.startswith("openai/gpt-oss")]
    assert oss and all(p.temperature_override == 1000 for p in oss)
    one = LLMRequest("forger", "s", (Message("user", "u"),), 10, 0, None, "k")
    sent = json.loads(oss[0].build_request(one).content)
    assert sent["temperature"] == 1.0


def test_router_retries_schema_invalid_once_then_succeeds() -> None:
    groq = Provider("groq-primary", "openai", "https://api.groq.com/openai/v1", "gsk_k", "openai/gpt-oss-120b",
                    "openai_compat", temperature_override=1000)
    calls: list[int] = []

    def http(q: httpx.Request) -> httpx.Response:
        calls.append(1)
        if len(calls) == 1:
            return httpx.Response(400, json={"error": {"code": "json_validate_failed"}})
        return httpx.Response(200, json={"choices": [{"message": {"content": "{}"}, "finish_reason": "stop"}],
                                         "usage": {"prompt_tokens": 1, "completion_tokens": 1}})

    r = Router({"forger": [groq]}, transport=httpx.MockTransport(http), clock=ManualClock())
    assert r.call("forger", req("x"), run_id="r", call_index=0).text == "{}" and len(calls) == 2
