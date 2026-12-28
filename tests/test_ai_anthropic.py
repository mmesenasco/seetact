"""The Anthropic Messages API client (ADR 0033) against a fake provider.

Request and answer shapes follow Anthropic's API reference for API version 2026-10-21
(checked 2026-12-04): ``output_config.format`` for the JSON schema, no sampling parameters,
adaptive thinking blocks before the text, ``stop_reason`` values including ``refusal`` and
``model_context_window_exceeded``, paged ``GET /v1/models``. No test reaches the network.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any, Literal

import httpx2 as httpx
import pytest
from pydantic import BaseModel, ConfigDict, Field

from teufelsberg.ai import providers
from teufelsberg.ai.providers import (
    ANTHROPIC_MAX_TOKENS,
    ANTHROPIC_VERSION,
    Anthropic,
    Message,
    ProviderError,
    anthropic_schema,
)

FIXTURES = Path(__file__).parent / "fixtures" / "ai"
KEY = "sk-ant-test-0123456789abcdef"
MESSAGES: list[Message] = [
    {"role": "system", "content": "You triage security episodes."},
    {"role": "system", "content": "Answer in English."},
    {"role": "user", "content": "Episode: ip-1 tried 40 passwords on host-1."},
]


class Verdict(BaseModel):
    model_config = ConfigDict(extra="forbid")
    hypothesis: Literal["benign_scan", "intrusion_attempt", "unknown"]
    summary: str = Field(max_length=200)


class Nested(BaseModel):
    model_config = ConfigDict(extra="forbid")
    checks: list[str] = Field(min_length=2, max_length=5)
    confidence: int = Field(ge=0, le=100)
    verdict: Verdict


class Loose(BaseModel):  # extra keys allowed: not usable with structured outputs
    note: str


Handler = Callable[[httpx.Request], httpx.Response]


def _fixture(name: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    return data


def _client(handler: Handler, inference_geo: str | None = None) -> Anthropic:
    return Anthropic(
        "https://api.anthropic.com",
        KEY,
        inference_geo=inference_geo,
        transport=httpx.MockTransport(handler),
    )


def _message(**changes: Any) -> dict[str, Any]:
    data = _fixture("anthropic_message_ok.json")
    data.update(changes)
    return data


@pytest.fixture(autouse=True)
def slept(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    record: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        record.append(seconds)

    monkeypatch.setattr(providers.asyncio, "sleep", fake_sleep)
    return record


async def test_a_message_follows_api_version_2026_10_21() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json=_message(), headers={"request-id": "req_011CabcDEF"})

    done = await _client(handler).complete(MESSAGES, Verdict, model="claude-opus-5-5")
    assert done.answer == Verdict(hypothesis="intrusion_attempt", summary="Password guessing.")
    assert done.request_id == "req_011CabcDEF"
    assert done.model == "claude-opus-5-5"

    (request,) = seen
    assert request.url == "https://api.anthropic.com/v1/messages"
    assert request.headers["anthropic-version"] == ANTHROPIC_VERSION == "2026-10-21"
    assert request.headers["x-api-key"] == KEY
    assert "authorization" not in request.headers
    body = json.loads(request.content)
    assert body["model"] == "claude-opus-5-5"
    assert body["max_tokens"] == ANTHROPIC_MAX_TOKENS  # room for adaptive thinking
    # Sampling parameters are refused with a 400 on this API version.
    assert not {"temperature", "top_p", "top_k"} & body.keys()
    # No "system" role in messages: system text goes to the top-level parameter.
    assert body["system"] == "You triage security episodes.\n\nAnswer in English."
    assert body["messages"] == [MESSAGES[2]]
    fmt = body["output_config"]["format"]
    assert fmt["type"] == "json_schema"
    assert fmt["schema"] == anthropic_schema(Verdict)
    assert "inference_geo" not in body  # global, the API's default
    assert done.reported_location == "global"  # usage.inference_geo


async def test_us_only_inference_is_asked_and_its_report_kept() -> None:
    seen: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(request.content))
        answer = _message()
        answer["usage"]["inference_geo"] = "us"
        return httpx.Response(200, json=answer)

    done = await _client(handler, inference_geo="us").complete(MESSAGES, Verdict, model="m")
    assert seen[0]["inference_geo"] == "us"
    assert done.reported_location == "us"


async def test_thinking_blocks_are_skipped_and_all_input_tokens_counted() -> None:
    done = await _client(lambda r: httpx.Response(200, json=_message())).complete(
        MESSAGES, Verdict, model="claude-opus-5-5"
    )
    # input_tokens + cache_creation_input_tokens + cache_read_input_tokens
    assert done.input_tokens == 412
    assert done.output_tokens == 310  # thinking included: it is billed as output


async def test_a_message_without_system_text_sends_no_system() -> None:
    seen: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(request.content))
        return httpx.Response(200, json=_message())

    await _client(handler).complete([MESSAGES[2]], Verdict, model="m", max_tokens=4000)
    assert "system" not in seen[0]
    assert seen[0]["max_tokens"] == 4000


@pytest.mark.parametrize(
    ("changes", "code", "detail"),
    [
        (
            {"stop_reason": "refusal", "stop_details": {"type": "refusal", "category": "cyber"}},
            "refused",
            "cyber",
        ),
        ({"stop_reason": "refusal", "stop_details": None}, "refused", ""),
        ({"stop_reason": "max_tokens"}, "truncated", ""),
        ({"stop_reason": "model_context_window_exceeded"}, "context_exceeded", ""),
        ({"stop_reason": "tool_use"}, "invalid_answer", "stopped: tool_use"),
        ({"stop_reason": "pause_turn"}, "invalid_answer", "stopped: pause_turn"),
        (
            {"content": [{"type": "thinking", "thinking": "", "signature": "x"}]},
            "invalid_answer",
            "empty answer",
        ),
        ({"content": "not a list"}, "invalid_answer", "no content"),
        (
            {"content": [{"type": "text", "text": '{"hypothesis": "Ransomware", "summary": "x"}'}]},
            "invalid_answer",
            "schema mismatch",
        ),
    ],
)
async def test_a_message_that_is_not_an_answer_is_an_error(
    changes: dict[str, Any], code: str, detail: str
) -> None:
    with pytest.raises(ProviderError) as exc:
        await _client(lambda r: httpx.Response(200, json=_message(**changes))).complete(
            MESSAGES, Verdict, model="m"
        )
    assert exc.value.code == code
    assert exc.value.detail == detail


async def test_overloaded_is_retried_once(slept: list[float]) -> None:
    overloaded = {
        "type": "error",
        "error": {"type": "overloaded_error", "message": "Overloaded"},
        "request_id": "req_1",
    }
    answers = iter([httpx.Response(529, json=overloaded), httpx.Response(200, json=_message())])
    done = await _client(lambda r: next(answers)).complete(MESSAGES, Verdict, model="m")
    assert done.answer.hypothesis == "intrusion_attempt"
    assert slept == [1.0]

    calls = 0

    def always(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(529, json=overloaded)

    with pytest.raises(ProviderError) as exc:
        await _client(always).complete(MESSAGES, Verdict, model="m")
    assert exc.value.code == "server_error"
    assert "overloaded_error" in exc.value.detail
    assert calls == 2


@pytest.mark.parametrize(
    ("status", "kind", "code"),
    [
        (401, "authentication_error", "auth"),
        (403, "permission_error", "auth"),
        (402, "billing_error", "billing"),
        (404, "not_found_error", "bad_request"),
        (413, "request_too_large", "bad_request"),
    ],
)
async def test_errors_are_named_and_not_retried(status: int, kind: str, code: str) -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        body = {
            "type": "error",
            "error": {"type": kind, "message": f"key {KEY} from 203.0.113.9"},
            "request_id": "req_2",
        }
        return httpx.Response(status, json=body)

    with pytest.raises(ProviderError) as exc:
        await _client(handler).complete(MESSAGES, Verdict, model="m")
    assert exc.value.code == code
    assert calls == 1
    assert "203.0.113.9" not in str(exc.value)
    if code in ("auth", "billing"):
        assert KEY not in str(exc.value)  # the body is never read for these


async def test_a_bad_request_says_what_anthropic_said() -> None:
    body = {
        "type": "error",
        "error": {
            "type": "invalid_request_error",
            "message": "temperature: Extra inputs are not permitted",
        },
        "request_id": "req_3",
    }
    with pytest.raises(ProviderError) as exc:
        await _client(lambda r: httpx.Response(400, json=body)).complete(
            MESSAGES, Verdict, model="m"
        )
    assert exc.value.code == "bad_request"
    assert exc.value.detail.startswith("HTTP 400 invalid_request_error: temperature")


async def test_models_are_listed_across_pages() -> None:
    seen: list[httpx.URL] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url)
        assert request.headers["anthropic-version"] == "2026-10-21"
        page = "2" if request.url.params.get("after_id") else "1"
        return httpx.Response(200, json=_fixture(f"anthropic_models_page{page}.json"))

    assert await _client(handler).models() == [
        "claude-haiku-5-5",
        "claude-opus-5-5",
        "claude-sonnet-5-5",
    ]
    assert [u.params.get("after_id") for u in seen] == [None, "claude-haiku-5-5"]
    assert all(u.params["limit"] == "1000" for u in seen)


async def test_model_paging_is_bounded() -> None:
    calls = 0

    def endless(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        page = {"data": [{"id": f"m{calls}"}], "has_more": True, "last_id": f"m{calls}"}
        return httpx.Response(200, json=page)

    assert len(await _client(endless).models()) == providers.MODEL_PAGES
    assert calls == providers.MODEL_PAGES


def test_the_schema_leaves_out_what_structured_outputs_refuse() -> None:
    schema = anthropic_schema(Nested)
    text = json.dumps(schema)
    for keyword in ("maxLength", "maxItems", "minimum", "maximum"):
        assert f'"{keyword}"' not in text
    checks = schema["properties"]["checks"]
    assert checks["minItems"] == 1  # only 0 or 1 is accepted
    assert schema["additionalProperties"] is False
    assert schema["$defs"]["Verdict"]["additionalProperties"] is False


def test_the_schema_keeps_a_property_named_like_a_keyword() -> None:
    class Bounds(BaseModel):
        model_config = ConfigDict(extra="forbid")
        minimum: int
        maxLength: str  # a property name, not the keyword

    schema = anthropic_schema(Bounds)
    assert set(schema["properties"]) == {"minimum", "maxLength"}


def test_one_of_becomes_any_of() -> None:
    class Choice(BaseModel):
        model_config = ConfigDict(extra="forbid")
        value: int | str = Field(
            json_schema_extra={"oneOf": [{"type": "integer"}, {"type": "string"}]}
        )

    text = json.dumps(anthropic_schema(Choice))
    assert '"oneOf"' not in text
    assert '"anyOf"' in text


def test_an_open_object_is_refused_before_any_call() -> None:
    with pytest.raises(ValueError, match="forbid extra keys"):
        anthropic_schema(Loose)
