"""Provider descriptions, request building and response normalisation.

No vendor SDKs: requests are plain ``httpx.Request`` objects. Nothing journaled contains a float
(temperature is an int of thousandths) so ``to_json`` output is JCS-safe. API keys are excluded
from ``repr``/``str`` and never placed in exceptions or events.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

import httpx

from kernel.llm.claude_cli import CLI_URL
from kernel.llm.errors import ProviderResponseError

Kind = Literal["anthropic", "openai_compat", "claude_cli"]
SchemaMode = Literal["strict", "json_object"]

ANTHROPIC_VERSION = "2023-06-01"
ANTHROPIC_URL = "https://api.anthropic.com"
OPENROUTER_URL = "https://openrouter.ai/api/v1"
OPENAI_URL = "https://api.openai.com/v1"
GROQ_URL = "https://api.groq.com/openai/v1"
NVIDIA_URL = "https://integrate.api.nvidia.com/v1"
GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta/openai"
CLAUDE_CLI_URL = CLI_URL

GROQ_PRIMARY_MODEL = "openai/gpt-oss-120b"  # forger primary / patcher cross-vendor fallback
GROQ_FAST_MODEL = "openai/gpt-oss-20b"
# The requested secondary fallback, llama-3.3-70b-versatile, is not served to this Groq key (model list,
# Dec 1); qwen3.8-27b is the only other-vendor chat model it serves. Override with WARDEN_GROQ_SECONDARY_MODEL.
GROQ_SECONDARY_MODEL = "qwen/qwen3.8-27b"
GROQ_VENDORS = {"openai/": "openai", "qwen/": "alibaba", "llama": "meta", "meta-llama/": "meta",
                "moonshotai/": "moonshot"}
# NVIDIA NIM (build.nvidia.com) serves many labs' models behind one key, so one key alone can satisfy the Forger's
# cross-vendor rule (X4): the patcher is one lab's model and the Forger another's. Ids are "<org>/<model>". NIM
# retires models (meta/llama-3.3-70b-instruct answered 410 Gone, end of life 2026-08-26); both defaults were in NIM's
# public /v1/models list on 2026-12-06. Override with WARDEN_NVIDIA_PRIMARY_MODEL / WARDEN_NVIDIA_SECONDARY_MODEL.
NVIDIA_PRIMARY_MODEL = "mistralai/mistral-large-4-1t-a52b"
NVIDIA_SECONDARY_MODEL = "z-ai/glm-5.3-flash"
# Google AI Studio's OpenAI-compatible endpoint. Unverified here (no key was configured); override with
# WARDEN_GEMINI_MODEL. Free-tier daily request caps are small, so Gemini serves the low-volume roles by default.
GEMINI_MODEL = "gemini-2.5-flash-lite"
# Free-tier requests per minute, set a little under each provider's published or observed ceiling: NVIDIA's free
# build key allows about 40 RPM in total (all models share it), Groq's free plan 30 RPM per model, and Gemini's free
# tier is ~10-15 RPM per model. Override with WARDEN_NVIDIA_RPM / WARDEN_GROQ_RPM / WARDEN_GEMINI_RPM.
NVIDIA_RPM = 36
GROQ_RPM = 28
GEMINI_RPM = 8
# The lab behind an "<org>/<model>" id (NIM, Groq and OpenRouter style), for X4. Unknown orgs stand for themselves.
ORG_VENDORS = {"meta": "meta", "meta-llama": "meta", "qwen": "alibaba", "openai": "openai", "mistralai": "mistral",
               "deepseek-ai": "deepseek", "deepseek": "deepseek", "nvidia": "nvidia", "google": "google",
               "moonshotai": "moonshot", "microsoft": "microsoft", "ibm": "ibm", "z-ai": "zhipu", "zai-org": "zhipu",
               "minimaxai": "minimax", "minimax": "minimax", "anthropic": "anthropic", "mistral": "mistral",
               "stepfun-ai": "stepfun", "perplexity-ai": "perplexity"}
CLI_SONNET = "claude-sonnet-5-5"
CLI_OPUS = "claude-opus-5-5"


def groq_vendor(model: str) -> str:
    """Vendor of the *model* behind a Groq route (Groq only hosts it)."""
    for prefix, vendor in GROQ_VENDORS.items():
        if model.startswith(prefix):
            return vendor
    raise ValueError(f"unknown vendor for Groq model {model!r}")


def org_vendor(model: str) -> str:
    """Vendor of an ``<org>/<model>`` id: the org's lab, or the org itself when it is not in ``ORG_VENDORS``."""
    org, sep, rest = model.partition("/")
    if not sep or not org or not rest:
        raise ValueError(f"model id {model!r} is not <org>/<model>")
    org = org.lower()
    return ORG_VENDORS.get(org, org)

DEFAULT_PATCHER_MODEL = "claude-sonnet-5-5"
DEFAULT_HAIKU_MODEL = "claude-haiku-5-5"
DEFAULT_ALT_MODEL = "openai/gpt-5.5"


@dataclass(frozen=True)
class Message:
    role: str
    content: str


@dataclass(frozen=True)
class LLMRequest:
    role: str
    system: str
    messages: tuple[Message, ...]
    max_tokens: int
    temperature: int | None  # thousandths (0..2000); None = provider default
    response_schema: dict[str, Any] | None
    idempotency_key: str

    def to_json(self) -> dict[str, Any]:
        return {
            "role": self.role,
            "system": self.system,
            "messages": [{"role": m.role, "content": m.content} for m in self.messages],
            "max_tokens": self.max_tokens,
            "temperature": self.temperature,
            "response_schema": self.response_schema,
            "idempotency_key": self.idempotency_key,
        }

    @classmethod
    def from_json(cls, obj: Mapping[str, Any]) -> LLMRequest:
        temp = obj["temperature"]
        if temp is not None and (isinstance(temp, bool) or not isinstance(temp, int)):
            raise ValueError("temperature must be an int of thousandths or null")
        return cls(
            role=str(obj["role"]),
            system=str(obj["system"]),
            messages=tuple(Message(str(m["role"]), str(m["content"])) for m in obj["messages"]),
            max_tokens=int(obj["max_tokens"]),
            temperature=temp,
            response_schema=obj["response_schema"],
            idempotency_key=str(obj["idempotency_key"]),
        )


@dataclass(frozen=True)
class LLMResponse:
    text: str
    input_tokens: int
    output_tokens: int
    model: str
    stop_reason: str
    cost_microusd: int = 0  # notional list price when the provider reports it (claude CLI does); 0 otherwise

    def to_json(self) -> dict[str, Any]:
        return {
            "text": self.text,
            "usage": {"input_tokens": self.input_tokens, "output_tokens": self.output_tokens,
                      "cost_microusd": self.cost_microusd},
            "model": self.model,
            "stop_reason": self.stop_reason,
        }

    @classmethod
    def from_json(cls, obj: Mapping[str, Any]) -> LLMResponse:
        usage = obj["usage"]
        return cls(
            text=str(obj["text"]),
            input_tokens=int(usage["input_tokens"]),
            output_tokens=int(usage["output_tokens"]),
            model=str(obj["model"]),
            stop_reason=str(obj["stop_reason"]),
            cost_microusd=int(usage.get("cost_microusd", 0)),
        )


@dataclass(frozen=True)
class Provider:
    name: str
    vendor: str  # vendor of the *model* (an OpenRouter route to Claude has vendor "anthropic")
    base_url: str
    api_key: str = field(repr=False)
    model: str
    kind: Kind
    temperature_override: int | None = None  # thousandths; replaces the request's temperature for this model
    # openai_compat only. "strict": vendor-enforced json_schema. "json_object": JSON mode plus the schema in the
    # system prompt. Either way the router validates the output locally (kernel.llm.schema).
    schema_mode: SchemaMode = "strict"
    # Free-tier pacing: requests per minute this process sends on ``rate_key`` (0: unpaced, the router default).
    # Providers that share a quota share a rate_key (every NIM model draws on one key's ~40 RPM). A paced provider is
    # treated as a free tier: a 429 is a per-minute window (wait and retry) unless its body names a daily cap.
    rpm: int = 0
    rate_key: str = ""

    @property
    def free_tier(self) -> bool:
        return self.rpm > 0

    @property
    def bucket_key(self) -> str:
        return self.rate_key or self.name

    def __repr__(self) -> str:
        return f"Provider(name={self.name!r}, vendor={self.vendor!r}, model={self.model!r}, kind={self.kind!r})"

    __str__ = __repr__

    def build_request(self, req: LLMRequest) -> httpx.Request:
        base = self.base_url.rstrip("/")
        body: dict[str, Any]
        if self.kind in ("anthropic", "claude_cli"):
            system = req.system
            if req.response_schema is not None and self.kind == "anthropic":
                schema_text = json.dumps(req.response_schema, sort_keys=True, separators=(",", ":"))
                system = f"{system}\n\nRespond with only JSON conforming to this JSON Schema: {schema_text}".strip()
            body = {
                "model": self.model,
                "max_tokens": req.max_tokens,
                "messages": [{"role": m.role, "content": m.content} for m in req.messages],
            }
            if system:
                body["system"] = system
            if self.kind == "claude_cli":
                # Local subprocess (kernel.llm.claude_cli): enforced structured output, no credential in the request.
                if req.response_schema is not None:
                    body["warden_json_schema"] = req.response_schema
                headers = {}
            else:
                headers = {"x-api-key": self.api_key, "anthropic-version": ANTHROPIC_VERSION}
            url = f"{base}/v1/messages"
        else:
            msgs: list[dict[str, str]] = []
            sys_text = req.system
            if req.response_schema is not None and self.schema_mode == "json_object":
                schema_text = json.dumps(req.response_schema, sort_keys=True, separators=(",", ":"))
                sys_text = f"{sys_text}\n\nReply with only a JSON object conforming to this JSON Schema: {schema_text}"
                sys_text = sys_text.strip()
            if sys_text:
                msgs.append({"role": "system", "content": sys_text})
            msgs.extend({"role": m.role, "content": m.content} for m in req.messages)
            body = {"model": self.model, "max_tokens": req.max_tokens, "messages": msgs}
            if req.response_schema is not None and self.schema_mode == "json_object":
                body["response_format"] = {"type": "json_object"}
            elif req.response_schema is not None:
                body["response_format"] = {
                    "type": "json_schema",
                    "json_schema": {"name": "warden_output", "schema": req.response_schema, "strict": True},
                }
            headers = {"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}
            url = f"{base}/chat/completions"
        temperature = self.temperature_override if self.temperature_override is not None else req.temperature
        if temperature is not None and self.kind != "claude_cli":  # the CLI has no temperature control
            body["temperature"] = temperature / 1000
        headers["content-type"] = "application/json"
        headers["idempotency-key"] = req.idempotency_key
        content = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        return httpx.Request("POST", url, headers=headers, content=content)

    def parse_response(self, resp: httpx.Response) -> LLMResponse:
        try:
            data = json.loads(resp.content)
            if self.kind in ("anthropic", "claude_cli"):
                text = "".join(b.get("text", "") for b in data["content"] if b.get("type") == "text")
                usage = data["usage"]
                return LLMResponse(
                    text,
                    int(usage["input_tokens"]),
                    int(usage["output_tokens"]),
                    str(data["model"]),
                    str(data.get("stop_reason") or "unknown"),
                    int(usage.get("cost_microusd", 0)),
                )
            choice = data["choices"][0]
            usage = data.get("usage") or {}
            finish = {"stop": "end_turn", "length": "max_tokens", "tool_calls": "tool_use"}
            raw_finish = str(choice.get("finish_reason") or "unknown")
            return LLMResponse(
                str((choice.get("message") or {}).get("content") or ""),
                int(usage.get("prompt_tokens", 0)),
                int(usage.get("completion_tokens", 0)),
                str(data.get("model") or self.model),
                finish.get(raw_finish, raw_finish),
            )
        except (ValueError, KeyError, IndexError, TypeError, AttributeError) as exc:
            raise ProviderResponseError(f"unparseable {self.kind} response from {self.name}") from exc
