# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Model provider clients (ADR 0033): small, owned, on httpx; no provider SDK.

One interface for every provider: ``complete(messages, schema, *, model, ...)`` returns the
answer parsed into ``schema`` with token usage, latency and the provider's request id, or
raises :class:`ProviderError` with a snake_case ``code``. The answer is validated with
pydantic whatever the provider claims to support.

The provider is outside our trust boundary: its answers are sized, parsed and validated
like any ingested data, its error bodies are third-party text (shortened and IP-redacted
before they reach a message), redirects are never followed so the key cannot be sent to
another host, and the key never appears in an error.
"""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Literal, Protocol, TypedDict

import httpx2 as httpx
from pydantic import BaseModel, ValidationError

from teufelsberg.ai.presets import reported_location
from teufelsberg.plugins.api import redact_ips

TIMEOUT_S = 60.0
LOCAL_TIMEOUT_S = 300.0  # a model on your network often runs on a CPU: minutes per answer
MAX_ANSWER_BYTES = 1_000_000  # a triage answer is a few kB; anything bigger is refused
MAX_TOKENS = 2_000
RETRY_AFTER_CAP_S = 10.0
ERROR_TEXT_CHARS = 200

ErrorCode = Literal[
    "auth",  # 401/403: the key is wrong or lacks access
    "billing",  # 402: the provider account cannot pay for the call
    "rate_limited",  # 429 after one retry
    "server_error",  # 5xx (Anthropic's 529 "overloaded" included) after one retry
    "unreachable",  # connection failed after one retry
    "timeout",  # no answer in time, after one retry
    "bad_request",  # another 4xx: model unknown, request refused
    "redirected",  # a 3xx: never followed, the key stays with the configured host
    "too_large",  # the answer exceeds MAX_ANSWER_BYTES
    "truncated",  # the model stopped at the token limit
    "context_exceeded",  # the request did not fit the model's context window
    "refused",  # the model declined; ``detail`` holds the provider's category, if any
    "invalid_answer",  # not JSON, or not the schema
]
TRANSIENT: frozenset[str] = frozenset({"rate_limited", "server_error", "unreachable", "timeout"})


class ProviderError(Exception):
    """A failed call. ``code`` goes to records and evidence; ``detail`` is redacted text."""

    def __init__(self, code: ErrorCode, detail: str = "", *, retry_after: float | None = None):
        self.code: ErrorCode = code
        self.detail = _clean(detail)
        self.retry_after = retry_after
        super().__init__(f"{code}: {self.detail}" if self.detail else code)


class Message(TypedDict):
    role: Literal["system", "user", "assistant"]
    content: str


@dataclass(frozen=True)
class Completion[T: BaseModel]:
    answer: T
    model: str  # as the provider reports it: a pinned id may resolve to a dated one
    input_tokens: int
    output_tokens: int  # thinking included where the provider bills it as output
    latency_ms: int
    request_id: str | None
    # Where the provider says inference ran, when it says so (Anthropic's
    # usage.inference_geo); None when the provider does not report it.
    reported_location: str | None = None


class Provider(Protocol):
    async def models(self) -> list[str]: ...

    async def complete[T: BaseModel](
        self,
        messages: Sequence[Message],
        schema: type[T],
        *,
        model: str,
        max_tokens: int | None = None,
    ) -> Completion[T]: ...


def _clean(text: str) -> str:
    """Third-party text made safe for a message: one line, no addresses, short."""
    one_line = " ".join(text.split())
    return redact_ips(one_line)[:ERROR_TEXT_CHARS]


def schema_name(schema: type[BaseModel]) -> str:
    return "".join(c if c.isalnum() or c in "_-" else "_" for c in schema.__name__)[:64]


def parse_answer[T: BaseModel](text: str, schema: type[T]) -> T:
    """The model's text as ``schema``; a fenced block is tolerated, nothing else is."""
    body = text.strip()
    if body.startswith("```"):
        body = body.strip("`").removeprefix("json").strip()
    try:
        return schema.model_validate(json.loads(body))
    except (ValueError, ValidationError) as exc:
        # The validation message may quote the answer; keep only its shape.
        kind = "not JSON" if isinstance(exc, json.JSONDecodeError) else "schema mismatch"
        raise ProviderError("invalid_answer", kind) from None


class _HttpProvider:
    """Transport shared by the clients: sized reads, no redirects, one retry, error codes."""

    def __init__(
        self,
        base_url: str,
        api_key: str | None,
        *,
        timeout: float,
        transport: httpx.AsyncBaseTransport | None,
    ) -> None:
        self._base = base_url.rstrip("/")
        self._key = api_key or None
        self._timeout = timeout
        self._transport = transport

    def _auth_headers(self) -> dict[str, str]:
        raise NotImplementedError

    def _client(self) -> httpx.AsyncClient:
        headers = {"Accept": "application/json", "User-Agent": "seetact", **self._auth_headers()}
        return httpx.AsyncClient(
            base_url=self._base,
            headers=headers,
            timeout=self._timeout,
            follow_redirects=False,
            transport=self._transport,
        )

    async def _call(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None,
        params: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """One request, retried once when the failure is transient."""
        try:
            return await self._once(method, path, body, params)
        except ProviderError as exc:
            if exc.code not in TRANSIENT:
                raise
            await asyncio.sleep(min(exc.retry_after or 1.0, RETRY_AFTER_CAP_S))
        return await self._once(method, path, body, params)

    async def _once(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None,
        params: dict[str, str] | None,
    ) -> dict[str, Any]:
        try:
            async with (
                self._client() as http,
                http.stream(method, path, json=body, params=params) as resp,
            ):
                raw = await _read_capped(resp)
                status, headers = resp.status_code, resp.headers
        except httpx.TimeoutException:
            raise ProviderError("timeout") from None
        except httpx.TransportError as exc:
            raise ProviderError("unreachable", type(exc).__name__) from None
        if 300 <= status < 400:
            raise ProviderError("redirected", f"HTTP {status}")
        if status >= 400:
            raise _http_error(status, headers, raw)
        try:
            data = json.loads(raw)
        except ValueError:
            raise ProviderError("invalid_answer", "not JSON") from None
        if not isinstance(data, dict):
            raise ProviderError("invalid_answer", "not an object")
        request_id = headers.get("request-id") or headers.get("x-request-id")
        if request_id:
            data["_request_id"] = request_id
        return data


class OpenAICompatible(_HttpProvider):
    """``POST /v1/chat/completions`` and ``GET /v1/models`` (Mistral, Ollama, vLLM, ...).

    ``base_url`` is the provider root without ``/v1`` (``https://api.mistral.ai``).
    Structured output is asked as ``response_format`` with a strict JSON schema; a provider
    that refuses it gets JSON mode with the schema in a system message, and the client
    remembers that for its lifetime.
    """

    def __init__(
        self,
        base_url: str,
        api_key: str | None,
        *,
        timeout: float = TIMEOUT_S,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        super().__init__(base_url, api_key, timeout=timeout, transport=transport)
        self.json_schema_supported = True

    def _auth_headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self._key}"} if self._key else {}

    async def models(self) -> list[str]:
        data = await self._call("GET", "/v1/models", None)
        items = data.get("data")
        if not isinstance(items, list):
            raise ProviderError("invalid_answer", "no model list")
        return sorted({str(m["id"]) for m in items if isinstance(m, dict) and m.get("id")})

    async def complete[T: BaseModel](
        self,
        messages: Sequence[Message],
        schema: type[T],
        *,
        model: str,
        max_tokens: int | None = None,
    ) -> Completion[T]:
        started = time.monotonic()
        limit = max_tokens or MAX_TOKENS
        path = "/v1/chat/completions"
        if self.json_schema_supported:
            try:
                data = await self._call(
                    "POST", path, self._body(messages, schema, model, limit, strict=True)
                )
            except ProviderError as exc:
                if exc.code != "bad_request" or not _about_response_format(exc.detail):
                    raise
                self.json_schema_supported = False
        if not self.json_schema_supported:
            data = await self._call(
                "POST", path, self._body(messages, schema, model, limit, strict=False)
            )
        latency = int((time.monotonic() - started) * 1000)
        return _chat_completion(data, schema, model, latency)

    def _body(
        self,
        messages: Sequence[Message],
        schema: type[BaseModel],
        model: str,
        max_tokens: int,
        *,
        strict: bool,
    ) -> dict[str, Any]:
        shape = schema.model_json_schema()
        sent: list[dict[str, str]] = [
            {"role": m["role"], "content": m["content"]} for m in messages
        ]
        if strict:
            response_format: dict[str, Any] = {
                "type": "json_schema",
                "json_schema": {"name": schema_name(schema), "schema": shape, "strict": True},
            }
        else:
            response_format = {"type": "json_object"}
            sent.insert(
                0,
                {
                    "role": "system",
                    "content": "Answer with one JSON object that follows this JSON schema, "
                    "and nothing else:\n" + json.dumps(shape, separators=(",", ":")),
                },
            )
        return {
            "model": model,
            "messages": sent,
            "temperature": 0,
            "max_tokens": max_tokens,
            "response_format": response_format,
        }


# --- Anthropic Messages API ------------------------------------------------------------

ANTHROPIC_VERSION = "2026-10-21"
ANTHROPIC_TIMEOUT_S = 120.0  # adaptive thinking runs on every current model
# Thinking counts toward max_tokens on current models, so the limit leaves it room; the
# answer itself stays a few hundred tokens.
ANTHROPIC_MAX_TOKENS = 16_000
MODEL_PAGES = 5
# Keywords structured outputs do not accept (sent raw, the schema must leave them out);
# pydantic still enforces them on the answer.
_UNSUPPORTED_KEYWORDS = frozenset(
    {
        "minLength",
        "maxLength",
        "minimum",
        "maximum",
        "exclusiveMinimum",
        "exclusiveMaximum",
        "multipleOf",
        "maxItems",
    }
)


def anthropic_schema(schema: type[BaseModel]) -> dict[str, Any]:
    """The pydantic schema in the subset Anthropic's structured outputs accept.

    Numeric and length constraints and ``maxItems`` are dropped, ``minItems`` is kept only
    as 0 or 1, and ``oneOf`` becomes ``anyOf``. Objects must forbid extra keys: a model
    that allows them is a programming error, refused here rather than by the provider.
    """

    def walk(node: Any) -> Any:
        if isinstance(node, list):
            return [walk(item) for item in node]
        if not isinstance(node, dict):
            return node
        out: dict[str, Any] = {}
        for key, value in node.items():
            if key in _UNSUPPORTED_KEYWORDS:
                continue
            if key == "minItems" and value not in (0, 1):
                out[key] = 1
                continue
            if key in ("properties", "$defs"):  # names, not keywords, at this level
                out[key] = {name: walk(sub) for name, sub in value.items()}
                continue
            out["anyOf" if key == "oneOf" else key] = walk(value)
        if out.get("type") == "object" and out.get("additionalProperties") is not False:
            raise ValueError("structured outputs need objects that forbid extra keys")
        return out

    result: dict[str, Any] = walk(schema.model_json_schema())
    return result


class Anthropic(_HttpProvider):
    """Anthropic's Messages API: ``POST /v1/messages`` and ``GET /v1/models``.

    API version ``2026-10-21``: no sampling parameters (they are refused), the JSON schema
    in ``output_config.format``, and adaptive thinking on every current model, so answers
    may start with ``thinking`` blocks that are skipped here and ``max_tokens`` leaves them
    room. System messages go to the top-level ``system`` parameter. ``inference_geo``
    (``"us"``) asks for US-only inference; without it inference runs globally.
    """

    def __init__(
        self,
        base_url: str,
        api_key: str | None,
        *,
        inference_geo: str | None = None,
        timeout: float = ANTHROPIC_TIMEOUT_S,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        super().__init__(base_url, api_key, timeout=timeout, transport=transport)
        self._inference_geo = inference_geo

    def _auth_headers(self) -> dict[str, str]:
        headers = {"anthropic-version": ANTHROPIC_VERSION}
        if self._key:
            headers["x-api-key"] = self._key
        return headers

    async def models(self) -> list[str]:
        ids: set[str] = set()
        params = {"limit": "1000"}
        for _ in range(MODEL_PAGES):
            data = await self._call("GET", "/v1/models", None, params)
            items = data.get("data")
            if not isinstance(items, list):
                raise ProviderError("invalid_answer", "no model list")
            ids |= {str(m["id"]) for m in items if isinstance(m, dict) and m.get("id")}
            last = data.get("last_id")
            if data.get("has_more") is not True or not isinstance(last, str) or not last:
                break
            params = {"limit": "1000", "after_id": last}
        return sorted(ids)

    async def complete[T: BaseModel](
        self,
        messages: Sequence[Message],
        schema: type[T],
        *,
        model: str,
        max_tokens: int | None = None,
    ) -> Completion[T]:
        started = time.monotonic()
        system = "\n\n".join(m["content"] for m in messages if m["role"] == "system")
        body: dict[str, Any] = {
            "model": model,
            "max_tokens": max_tokens or ANTHROPIC_MAX_TOKENS,
            "messages": [
                {"role": m["role"], "content": m["content"]}
                for m in messages
                if m["role"] != "system"
            ],
            "output_config": {
                "format": {"type": "json_schema", "schema": anthropic_schema(schema)}
            },
        }
        if system:
            body["system"] = system
        if self._inference_geo:
            body["inference_geo"] = self._inference_geo
        data = await self._call("POST", "/v1/messages", body)
        latency = int((time.monotonic() - started) * 1000)
        return _anthropic_completion(data, schema, model, latency)


def _anthropic_completion[T: BaseModel](
    data: dict[str, Any], schema: type[T], model: str, latency_ms: int
) -> Completion[T]:
    stop = data.get("stop_reason")
    if stop == "refusal":
        details = data.get("stop_details")
        category = details.get("category") if isinstance(details, dict) else None
        raise ProviderError("refused", str(category) if isinstance(category, str) else "")
    if stop == "max_tokens":
        raise ProviderError("truncated")
    if stop == "model_context_window_exceeded":
        raise ProviderError("context_exceeded")
    if stop != "end_turn":  # tool_use, pause_turn, stop_sequence: nothing we asked for
        raise ProviderError("invalid_answer", f"stopped: {stop}")
    blocks = data.get("content")
    if not isinstance(blocks, list):
        raise ProviderError("invalid_answer", "no content")
    # Thinking blocks come first and carry no answer; only text blocks do.
    text = "".join(
        str(b.get("text", "")) for b in blocks if isinstance(b, dict) and b.get("type") == "text"
    )
    if not text.strip():
        raise ProviderError("invalid_answer", "empty answer")
    usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
    assert isinstance(usage, dict)
    # Total input is input_tokens plus the cache writes and reads (none are asked for).
    input_tokens = sum(
        _int(usage.get(k))
        for k in ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens")
    )
    return Completion(
        answer=parse_answer(text, schema),
        model=str(data.get("model") or model),
        input_tokens=input_tokens,
        output_tokens=_int(usage.get("output_tokens")),
        latency_ms=latency_ms,
        request_id=str(data.get("_request_id") or data.get("id") or "") or None,
        reported_location=reported_location(usage.get("inference_geo")),
    )


# --- shared helpers ----------------------------------------------------------------------


async def _read_capped(resp: httpx.Response) -> bytes:
    declared = resp.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > MAX_ANSWER_BYTES:
        raise ProviderError("too_large")
    chunks: list[bytes] = []
    size = 0
    async for chunk in resp.aiter_bytes():
        size += len(chunk)
        if size > MAX_ANSWER_BYTES:
            raise ProviderError("too_large")
        chunks.append(chunk)
    return b"".join(chunks)


def _http_error(status: int, headers: httpx.Headers, raw: bytes) -> ProviderError:
    detail = f"HTTP {status} " + _error_text(raw)
    if status in (401, 403):
        return ProviderError("auth", f"HTTP {status}")  # the body may echo the key
    if status == 402:
        return ProviderError("billing", f"HTTP {status}")
    if status == 429:
        return ProviderError("rate_limited", detail, retry_after=_retry_after(headers))
    if status >= 500:  # Anthropic's 529 "overloaded" included
        return ProviderError("server_error", detail, retry_after=_retry_after(headers))
    return ProviderError("bad_request", detail)


def _error_text(raw: bytes) -> str:
    """The message of an error body: OpenAI style, Anthropic style or plain text."""
    text = raw[:2000].decode("utf-8", "replace")
    try:
        data = json.loads(text)
    except ValueError:
        return text
    if isinstance(data, dict):
        err = data.get("error", data.get("message", data.get("detail", "")))
        if isinstance(err, dict):
            kind, message = err.get("type"), err.get("message", "")
            err = f"{kind}: {message}" if isinstance(kind, str) and kind else message
        return str(err)
    return text


def _retry_after(headers: httpx.Headers) -> float | None:
    value = headers.get("retry-after", "")
    try:
        return max(0.0, float(value))
    except ValueError:
        return None


def _about_response_format(detail: str) -> bool:
    lowered = detail.lower()
    return "response_format" in lowered or "json_schema" in lowered


def _chat_completion[T: BaseModel](
    data: dict[str, Any], schema: type[T], model: str, latency_ms: int
) -> Completion[T]:
    choices = data.get("choices")
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
        raise ProviderError("invalid_answer", "no choice")
    choice = choices[0]
    if choice.get("finish_reason") == "length":
        raise ProviderError("truncated")
    message = choice.get("message") or {}
    content = message.get("content") if isinstance(message, dict) else None
    if isinstance(content, list):  # content parts: keep the text ones
        content = "".join(
            str(p.get("text", ""))
            for p in content
            if isinstance(p, dict) and p.get("type") == "text"
        )
    if not isinstance(content, str) or not content.strip():
        raise ProviderError("invalid_answer", "empty answer")
    usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
    assert isinstance(usage, dict)
    return Completion(
        answer=parse_answer(content, schema),
        model=str(data.get("model") or model),
        input_tokens=_int(usage.get("prompt_tokens")),
        output_tokens=_int(usage.get("completion_tokens")),
        latency_ms=latency_ms,
        request_id=str(data.get("_request_id") or data.get("id") or "") or None,
    )


def _int(value: object) -> int:
    return value if isinstance(value, int) and value >= 0 else 0
