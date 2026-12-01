"""``claude -p`` as an LLM provider, behind the same httpx seam as every HTTP vendor.

Why a transport and not a separate client: the router's retry, breaker, failover, error taxonomy and the
seeded chaos shim (blueprint §3.10) all operate on ``httpx`` requests and responses. ``Provider`` with
``kind="claude_cli"`` builds an Anthropic-Messages-shaped request to the pseudo host ``claude-cli.invalid``;
:class:`ClaudeCLITransport` intercepts exactly that host, runs the local CLI and answers with an
Anthropic-shaped HTTP response (or an error status the existing classifier already understands). Every other
host is passed to the wrapped transport untouched. Nothing is ever sent to ``claude-cli.invalid`` over the
network: ``.invalid`` is reserved (RFC 2606) and the transport refuses to forward it.

Isolation of the CLI process (it sees untrusted issue text and repository bytes):

* ``--tools ""``, ``--strict-mcp-config --mcp-config {}``, ``--setting-sources ""`` (no user hooks or
  permissions), ``--no-session-persistence``, a fresh empty working directory per call;
* an environment allowlist: no API keys of any vendor reach the child; ``ANTHROPIC_API_KEY`` and
  ``ANTHROPIC_AUTH_TOKEN`` are always removed, so the call is billed to the logged-in subscription and never
  to a paid API key;
* the prompt travels on stdin (no argv length limit, nothing in the process table).

Egress filter: the CLI attaches the logged-in account's email address to the model context and offers no
switch to disable it under subscription auth (measured Dec 1 with ``--setting-sources ""``;
``CLAUDE_CODE_SIMPLE=1`` disables OAuth entirely). A response containing an email address that does not occur
in the request is therefore converted into an HTTP 422 before it can be journaled, so the router fails over
for that call. This blocks verbatim leaks into diffs, journals and certificates; an obfuscated leak induced by
a targeted prompt injection is a residual risk and is documented in PROGRESS.md.

Error mapping (CLI ``--output-format json`` result → HTTP status → ``ErrorClass``):

==========================================  ======  ======================
CLI outcome                                  status  class
==========================================  ======  ======================
success                                      200     (none)
``api_error_status`` present                 that    by status
"usage limit" / "limit reached" text         429     QUOTA_EXHAUSTED (spend marker, no retry-after)
"rate limit" text                            429     RATE_LIMITED (retry-after 30)
"overloaded" text                            529     OVERLOADED
"login" / "auth" / "api key" text            401     AUTH
other error, non-JSON output, bad exit       502     OVERLOADED (bounded retries, then failover)
process exceeded its timeout                 raise   TIMEOUT_AFTER_DISPATCH (``httpx.ReadTimeout``)
executable missing                           raise   CONNECT_ERROR (``httpx.ConnectError``)
undisclosed email address in the output      422     BAD_REQUEST (skip provider for this call)
==========================================  ======  ======================
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
from collections.abc import Callable, Mapping, Sequence
from typing import Any

import httpx

CLI_HOST = "claude-cli.invalid"
CLI_URL = f"http://{CLI_HOST}"
DEFAULT_TIMEOUT_S = 600.0
MAX_STDOUT = 8 * 1024 * 1024

ENV_ALLOW = (
    "PATH", "PATHEXT", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "USERPROFILE", "HOME", "HOMEDRIVE",
    "HOMEPATH", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP", "USERNAME", "LANG", "LC_ALL", "CLAUDE_CONFIG_DIR",
    "XDG_CONFIG_HOME", "NODE_EXTRA_CA_CERTS", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY",
)
_EMAIL = re.compile(rb"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,24}")

Runner = Callable[..., "subprocess.CompletedProcess[bytes]"]


def child_env(environ: Mapping[str, str]) -> dict[str, str]:
    """Allowlisted environment for the CLI child. Never contains a vendor API key."""
    return {k: environ[k] for k in ENV_ALLOW if k in environ}


def render_prompt(messages: Sequence[Mapping[str, Any]]) -> str:
    """The CLI takes one prompt; earlier turns are passed as a JSON transcript, the last user turn verbatim."""
    msgs = [{"role": str(m["role"]), "content": str(m["content"])} for m in messages]
    if not msgs or msgs[-1]["role"] != "user":
        raise ValueError("the last message must be a user turn")
    if len(msgs) == 1:
        return msgs[0]["content"]
    history = json.dumps(msgs[:-1], ensure_ascii=False, indent=1)
    return (
        "Earlier turns of this conversation, as a JSON array of {role, content} messages "
        "(your own earlier replies have role \"assistant\"):\n"
        f"{history}\n\nThe current user turn follows. Reply to it as the assistant.\n\n{msgs[-1]['content']}"
    )


def build_argv(exe: str, model: str, system: str, schema: Mapping[str, Any] | None) -> list[str]:
    argv = [
        exe, "-p", "--output-format", "json", "--tools", "", "--strict-mcp-config", "--mcp-config",
        '{"mcpServers":{}}', "--setting-sources", "", "--no-session-persistence", "--model", model,
        "--system-prompt", system or "You are a careful assistant.",
    ]
    if schema is not None:
        argv += ["--json-schema", json.dumps(schema, sort_keys=True, separators=(",", ":"))]
    return argv


def _emails(blob: bytes) -> set[bytes]:
    return {m.lower() for m in _EMAIL.findall(blob)}


def _response(request: httpx.Request, status: int, body: dict[str, Any], headers: dict[str, str] | None = None
              ) -> httpx.Response:
    h = {"content-type": "application/json", **(headers or {})}
    return httpx.Response(status, headers=h, content=json.dumps(body).encode(), request=request)


def _error(request: httpx.Request, status: int, etype: str, message: str, headers: dict[str, str] | None = None
           ) -> httpx.Response:
    return _response(request, status, {"type": "error", "error": {"type": etype, "message": message[:300]}}, headers)


def _classify_text(text: str) -> tuple[int, str, dict[str, str]]:
    t = text.lower()
    if "usage limit" in t or "limit reached" in t or "hit your limit" in t or "out of extra usage" in t:
        return 429, "usage limit reached", {}
    if "rate limit" in t or "rate_limit" in t or "429" in t:
        return 429, "rate limited", {"retry-after": "30"}
    if "overloaded" in t or "529" in t:
        return 529, "overloaded", {}
    if "login" in t or "auth" in t or "api key" in t or "401" in t or "403" in t:
        return 401, "authentication", {}
    return 502, "cli error", {}


class ClaudeCLITransport(httpx.BaseTransport):
    """Answers requests to ``claude-cli.invalid`` by running ``claude -p``; forwards everything else."""

    def __init__(
        self,
        inner: httpx.BaseTransport | None = None,
        *,
        exe: str | None,
        timeout_s: float = DEFAULT_TIMEOUT_S,
        runner: Runner | None = None,
        environ: Mapping[str, str] | None = None,
    ) -> None:
        self._inner = inner or httpx.HTTPTransport()
        self._exe = exe
        self._timeout_s = timeout_s
        self._runner: Runner = runner or subprocess.run
        self._environ = os.environ if environ is None else environ

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        if request.url.host != CLI_HOST:
            return self._inner.handle_request(request)
        if request.url.path != "/v1/messages":
            return _error(request, 404, "not_found_error", "unknown claude-cli path")
        if not self._exe:
            raise httpx.ConnectError("claude CLI executable not found", request=request)
        req_bytes = request.read()
        try:
            body = json.loads(req_bytes)
            prompt = render_prompt(body["messages"])
            argv = build_argv(self._exe, str(body["model"]), str(body.get("system", "")),
                              body.get("warden_json_schema"))
        except (ValueError, KeyError, TypeError) as exc:
            return _error(request, 400, "invalid_request_error", f"malformed claude-cli request: {exc}")
        with tempfile.TemporaryDirectory(prefix="warden-claude-cli-") as cwd:
            try:
                proc = self._runner(
                    argv, input=prompt.encode("utf-8"), capture_output=True, cwd=cwd, env=child_env(self._environ),
                    timeout=self._timeout_s, check=False,
                )
            except subprocess.TimeoutExpired as exc:
                raise httpx.ReadTimeout("claude CLI exceeded its timeout", request=request) from exc
            except FileNotFoundError as exc:
                raise httpx.ConnectError("claude CLI executable not found", request=request) from exc
        return self._to_response(request, req_bytes, proc)

    def _to_response(self, request: httpx.Request, req_bytes: bytes, proc: subprocess.CompletedProcess[bytes]
                     ) -> httpx.Response:
        out = proc.stdout[:MAX_STDOUT]
        try:
            data = json.loads(out)
            if not isinstance(data, dict):
                raise ValueError("not an object")
        except ValueError:
            status, msg, hdrs = _classify_text(proc.stderr.decode("utf-8", "replace") or out.decode("utf-8", "replace"))
            return _error(request, status, "api_error", f"claude CLI exit {proc.returncode}: {msg}", hdrs)
        if data.get("is_error") or data.get("subtype") != "success":
            api_status = data.get("api_error_status")
            text = str(data.get("result") or data.get("subtype") or "")
            status, msg, hdrs = _classify_text(text)
            if isinstance(api_status, int) and 400 <= api_status < 600 and not isinstance(api_status, bool):
                status = api_status
            return _error(request, status, "api_error", f"claude CLI: {msg}", hdrs)
        structured = data.get("structured_output")
        text = (json.dumps(structured, ensure_ascii=False, separators=(",", ":")) if structured is not None
                else str(data.get("result") or ""))
        leaked = _emails(text.encode("utf-8")) - _emails(req_bytes)
        if leaked:
            return _error(request, 422, "invalid_request_error",
                          "egress filter: output contains an email address absent from the request")
        usage = data.get("usage") or {}
        in_tok = sum(int(usage.get(k) or 0) for k in
                     ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens"))
        model_usage = data.get("modelUsage") or {}
        model = next(iter(model_usage), "claude-cli")
        cost = data.get("total_cost_usd")
        cost_micro = round(cost * 1_000_000) if isinstance(cost, int | float) and not isinstance(cost, bool) else 0
        return _response(request, 200, {
            "type": "message",
            "model": str(model),
            "content": [{"type": "text", "text": text}],
            "stop_reason": "end_turn",
            "usage": {"input_tokens": in_tok, "output_tokens": int(usage.get("output_tokens") or 0),
                      "cost_microusd": cost_micro},
        })

    def close(self) -> None:
        self._inner.close()
