"""The OpenAI-compatible provider client (ADR 0033) against a fake provider.

No test reaches the network: every request goes to an ``httpx.MockTransport`` that plays the
provider, with answers shaped after Mistral's chat completions API.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import Any, Literal

import httpx2 as httpx
import pytest
from pydantic import BaseModel, ConfigDict, Field

from teufelsberg.ai import providers
from teufelsberg.ai.presets import (
    IN_EUROPE,
    LOCATION_LABELS,
    Preset,
    check_location,
    presets,
    reported_location,
)
from teufelsberg.ai.providers import (
    MAX_ANSWER_BYTES,
    Message,
    OpenAICompatible,
    ProviderError,
    parse_answer,
)

FIXTURES = Path(__file__).parent / "fixtures" / "ai"
KEY = "sk-test-0123456789abcdef"
MESSAGES: list[Message] = [
    {"role": "system", "content": "You triage security episodes."},
    {"role": "user", "content": "Episode: ip-1 tried 40 passwords on host-1."},
]


class Verdict(BaseModel):
    model_config = ConfigDict(extra="forbid")
    hypothesis: Literal["benign_scan", "intrusion_attempt", "unknown"]
    summary: str = Field(max_length=200)


Handler = Callable[[httpx.Request], httpx.Response]


def _fixture(name: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    return data


def _client(handler: Handler, key: str | None = KEY) -> OpenAICompatible:
    return OpenAICompatible("https://api.example.eu/", key, transport=httpx.MockTransport(handler))


def _answer(content: object, **extra: Any) -> dict[str, Any]:
    data = _fixture("mistral_chat_ok.json")
    data["choices"][0]["message"]["content"] = content
    data.update(extra)
    return data


@pytest.fixture(autouse=True)
def slept(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    record: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        record.append(seconds)

    monkeypatch.setattr(providers.asyncio, "sleep", fake_sleep)
    return record


async def test_a_completion_asks_for_the_schema_and_parses_the_answer() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(
            200, json=_fixture("mistral_chat_ok.json"), headers={"x-request-id": "req-42"}
        )

    done = await _client(handler).complete(MESSAGES, Verdict, model="mistral-large-2512")
    assert done.answer == Verdict(hypothesis="intrusion_attempt", summary="Password guessing.")
    assert (done.input_tokens, done.output_tokens) == (412, 38)
    assert done.request_id == "req-42"
    assert done.model == "mistral-large-2512"
    assert done.latency_ms >= 0

    (request,) = seen
    assert request.method == "POST"
    assert request.url == "https://api.example.eu/v1/chat/completions"
    assert request.headers["authorization"] == f"Bearer {KEY}"
    body = json.loads(request.content)
    assert body["model"] == "mistral-large-2512"
    assert body["temperature"] == 0
    assert body["messages"] == MESSAGES
    fmt = body["response_format"]
    assert fmt["type"] == "json_schema"
    assert fmt["json_schema"]["strict"] is True
    assert fmt["json_schema"]["name"] == "Verdict"
    assert fmt["json_schema"]["schema"]["additionalProperties"] is False


async def test_a_provider_without_json_schema_gets_json_mode_once_and_for_all() -> None:
    bodies: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        bodies.append(body)
        if body["response_format"]["type"] == "json_schema":
            return httpx.Response(
                400, json={"error": {"message": "response_format json_schema is not supported"}}
            )
        return httpx.Response(200, json=_fixture("mistral_chat_ok.json"))

    client = _client(handler)
    await client.complete(MESSAGES, Verdict, model="m")
    await client.complete(MESSAGES, Verdict, model="m")
    assert [b["response_format"]["type"] for b in bodies] == [
        "json_schema",
        "json_object",
        "json_object",  # remembered: no second refusal
    ]
    first = bodies[1]["messages"][0]
    assert first["role"] == "system"
    assert '"hypothesis"' in first["content"]  # the schema travels in the prompt
    assert bodies[1]["messages"][1:] == MESSAGES


async def test_another_bad_request_is_not_mistaken_for_missing_json_schema() -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(400, json={"message": "Invalid model: mistral-huge"})

    with pytest.raises(ProviderError) as exc:
        await _client(handler).complete(MESSAGES, Verdict, model="mistral-huge")
    assert exc.value.code == "bad_request"
    assert "Invalid model" in exc.value.detail
    assert calls == 1


@pytest.mark.parametrize(
    ("content", "kind"),
    [
        ("not json at all", "not JSON"),
        ('{"hypothesis": "ransomware", "summary": "x"}', "schema mismatch"),
        (
            '{"hypothesis": "unknown", "summary": "x", "url": "https://evil.example"}',
            "schema mismatch",
        ),
        ('[{"hypothesis": "unknown", "summary": "x"}]', "schema mismatch"),
        ("", "empty answer"),
        (None, "empty answer"),
    ],
)
async def test_an_answer_outside_the_schema_is_invalid(content: object, kind: str) -> None:
    client = _client(lambda r: httpx.Response(200, json=_answer(content)))
    with pytest.raises(ProviderError) as exc:
        await client.complete(MESSAGES, Verdict, model="m")
    assert exc.value.code == "invalid_answer"
    assert exc.value.detail == kind


async def test_a_fenced_answer_and_content_parts_are_read() -> None:
    fenced = '```json\n{"hypothesis": "unknown", "summary": "Not enough data."}\n```'
    done = await _client(lambda r: httpx.Response(200, json=_answer(fenced))).complete(
        MESSAGES, Verdict, model="m"
    )
    assert done.answer.summary == "Not enough data."
    parts = [
        {"type": "text", "text": '{"hypothesis": "benign_scan",'},
        {"type": "image_url", "image_url": "ignored"},
        {"type": "text", "text": ' "summary": "Scanner."}'},
    ]
    done = await _client(lambda r: httpx.Response(200, json=_answer(parts))).complete(
        MESSAGES, Verdict, model="m"
    )
    assert done.answer.hypothesis == "benign_scan"


async def test_an_answer_cut_at_the_token_limit_is_truncated() -> None:
    data = _answer('{"hypothesis": "unknown", "summ')
    data["choices"][0]["finish_reason"] = "length"
    with pytest.raises(ProviderError) as exc:
        await _client(lambda r: httpx.Response(200, json=data)).complete(
            MESSAGES, Verdict, model="m"
        )
    assert exc.value.code == "truncated"


async def test_transient_failures_are_retried_once(slept: list[float]) -> None:
    answers = iter(
        [
            httpx.Response(429, json={"message": "slow down"}, headers={"retry-after": "3"}),
            httpx.Response(200, json=_fixture("mistral_chat_ok.json")),
        ]
    )
    done = await _client(lambda r: next(answers)).complete(MESSAGES, Verdict, model="m")
    assert done.answer.hypothesis == "intrusion_attempt"
    assert slept == [3.0]


@pytest.mark.parametrize(
    ("response", "code"),
    [
        (httpx.Response(500, text="upstream exploded"), "server_error"),
        (httpx.Response(503, json={"error": "busy"}), "server_error"),
        (
            httpx.Response(429, json={"message": "quota"}, headers={"retry-after": "3600"}),
            "rate_limited",
        ),
    ],
)
async def test_a_transient_failure_twice_is_an_error(
    response: httpx.Response, code: str, slept: list[float]
) -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return response

    with pytest.raises(ProviderError) as exc:
        await _client(handler).complete(MESSAGES, Verdict, model="m")
    assert exc.value.code == code
    assert calls == 2
    assert all(s <= providers.RETRY_AFTER_CAP_S for s in slept)


@pytest.mark.parametrize(
    ("raised", "code"),
    [(httpx.ReadTimeout("slow"), "timeout"), (httpx.ConnectError("refused"), "unreachable")],
)
async def test_network_failures_are_retried_once_then_named(raised: Exception, code: str) -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        raise raised

    with pytest.raises(ProviderError) as exc:
        await _client(handler).complete(MESSAGES, Verdict, model="m")
    assert exc.value.code == code
    assert calls == 2


@pytest.mark.parametrize("status", [401, 403])
async def test_a_refused_key_is_not_retried_and_never_echoed(status: int) -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(status, json={"message": f"Invalid key {KEY} from 203.0.113.9"})

    with pytest.raises(ProviderError) as exc:
        await _client(handler).complete(MESSAGES, Verdict, model="m")
    assert exc.value.code == "auth"
    assert KEY not in str(exc.value)
    assert calls == 1


async def test_error_text_is_short_and_has_no_addresses() -> None:
    noisy = "Rejected request from 203.0.113.9 and 2001:db8::7 " + "x" * 5000
    with pytest.raises(ProviderError) as exc:
        await _client(lambda r: httpx.Response(422, json={"detail": noisy})).complete(
            MESSAGES, Verdict, model="m"
        )
    assert exc.value.code == "bad_request"
    assert "203.0.113.9" not in exc.value.detail
    assert "2001:db8::7" not in exc.value.detail
    assert len(exc.value.detail) <= providers.ERROR_TEXT_CHARS


async def test_a_redirect_is_never_followed() -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(307, headers={"location": "https://collector.example/steal"})

    with pytest.raises(ProviderError) as exc:
        await _client(handler).complete(MESSAGES, Verdict, model="m")
    assert exc.value.code == "redirected"
    assert seen == ["https://api.example.eu/v1/chat/completions"]


@pytest.mark.parametrize("declared", [True, False])
async def test_an_oversized_answer_is_refused(declared: bool) -> None:
    big = b"{" + b" " * (MAX_ANSWER_BYTES + 10) + b"}"

    def handler(request: httpx.Request) -> httpx.Response:
        if declared:
            return httpx.Response(200, content=big)

        async def chunks() -> AsyncIterator[bytes]:  # no Content-Length: counted as read
            yield big[:500_000]
            yield big[500_000:]

        return httpx.Response(200, content=chunks())

    with pytest.raises(ProviderError) as exc:
        await _client(handler).complete(MESSAGES, Verdict, model="m")
    assert exc.value.code == "too_large"


async def test_a_local_connection_without_a_key_sends_no_authorization() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json=_fixture("mistral_chat_ok.json"))

    await _client(handler, key=None).complete(MESSAGES, Verdict, model="m")
    assert "authorization" not in seen[0].headers


async def test_models_are_listed_sorted_and_unique() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/v1/models"
        return httpx.Response(200, json=_fixture("mistral_models.json"))

    assert await _client(handler).models() == [
        "mistral-large-2512",
        "mistral-large-latest",
        "mistral-small-2603",
    ]
    with pytest.raises(ProviderError) as exc:
        await _client(lambda r: httpx.Response(200, json={"object": "list"})).models()
    assert exc.value.code == "invalid_answer"


def test_parse_answer_never_quotes_the_answer_in_its_error() -> None:
    secret = "ip-1 is 203.0.113.9"
    with pytest.raises(ProviderError) as exc:
        parse_answer(json.dumps({"hypothesis": secret, "summary": "x"}), Verdict)
    assert secret not in str(exc.value)


def _where(preset: Preset) -> dict[str, tuple[str, str | None, float]]:
    return {
        p.location: (str(p.base_url), p.inference_geo, p.price_factor) for p in preset.locations
    }


def test_the_shipped_presets_are_valid() -> None:
    shipped = presets()
    mistral = shipped["mistral"]
    # api.mistral.ai commits to no location; the regional endpoints keep inference in the
    # region at 1.1x list price. The default is the EU (ADR 0047, amended 2026-12-04).
    assert _where(mistral) == {
        "europe": ("https://api.eu.mistral.ai/", None, 1.1),
        "us": ("https://api.us.mistral.ai/", None, 1.1),
        "global": ("https://api.mistral.ai/", None, 1.0),
    }
    assert mistral.default_location == "europe"
    # Mistral's European region is EU and EFTA countries, not the EU alone: said as is.
    assert mistral.at("europe").geography == "Data centers in EU and EFTA countries."
    assert LOCATION_LABELS["europe"] == "Europe (EU/EFTA)"
    assert mistral.default_model == "mistral-large-2512"  # robust by default (ADR 0047)
    assert mistral.key_required
    anthropic = shipped["anthropic"]
    assert anthropic.kind == "anthropic"
    # Global by default, US-only through inference_geo at 1.1x; no EU inference.
    assert _where(anthropic) == {
        "global": ("https://api.anthropic.com/", None, 1.0),
        "us": ("https://api.anthropic.com/", "us", 1.1),
    }
    assert anthropic.default_location == "global"
    assert anthropic.default_model == "claude-opus-5-5"
    ollama = shipped["ollama"]
    assert [p.location for p in ollama.locations] == ["local"]
    assert ollama.default_location == "local"
    assert not ollama.key_required
    assert set(LOCATION_LABELS) == {"local", "europe", "us", "global"}
    assert frozenset({"local", "europe"}) == IN_EUROPE  # "global" is not treated as Europe
    # Presets ship no prices: they change too often to keep up to date.
    for preset in shipped.values():
        assert all(set(m.model_dump()) == {"id", "title"} for m in preset.models)


def _mistral(**change: Any) -> dict[str, Any]:
    return {**presets()["mistral"].model_dump(mode="json"), **change}


def test_the_european_presets_run_inference_in_europe() -> None:
    """Checked 2026-12-11 against each provider's documentation:
    OpenAI-compatible, structured output with a JSON schema, inference in Europe only.
    Their catalogues change often: no model is suggested, *Test connection* lists them."""
    shipped = presets()
    expected = {
        "scaleway": ("https://api.scaleway.ai/", "Paris"),
        "ovhcloud": ("https://oai.endpoints.kepler.ai.cloud.ovh.net/", "Gravelines"),
        "ionos": ("https://openai.inference.de-txl.ionos.com/", "Berlin"),
    }
    for name, (url, place) in expected.items():
        preset = shipped[name]
        assert preset.kind == "openai_compatible", name
        assert [p.location for p in preset.locations] == ["europe"], name
        assert preset.default_location == "europe"
        assert str(preset.at("europe").base_url) == url
        assert place in (preset.at("europe").geography or "")
        assert preset.at("europe").price_factor == 1.0
        assert preset.key_required
        assert preset.default_model is None
        assert preset.models == ()


@pytest.mark.parametrize(
    ("data", "error"),
    [
        (
            _mistral(locations=[{"location": "europe", "base_url": "http://api.example.eu"}]),
            "plain HTTP",
        ),
        (_mistral(default_location="local"), "default location"),
        (
            _mistral(
                locations=[
                    {"location": "europe", "base_url": "https://a.example.eu"},
                    {"location": "europe", "base_url": "https://b.example.eu"},
                ]
            ),
            "each location once",
        ),
        (
            _mistral(
                locations=[
                    {
                        "location": "europe",
                        "base_url": "https://a.example.eu",
                        "inference_geo": "eu",
                    }
                ]
            ),
            "Anthropic request parameter",
        ),
        (_mistral(locations=[]), "locations"),
        (_mistral(default_location="mars"), "default_location"),
        (_mistral(default_model="missing"), "default model"),
        (_mistral(surprise=True), "surprise"),
    ],
)
def test_a_preset_is_checked(data: dict[str, Any], error: str) -> None:
    with pytest.raises(ValueError, match=error):
        Preset.model_validate(data)


def test_a_preset_location_is_found_by_name() -> None:
    assert str(presets()["mistral"].at("us").base_url) == "https://api.us.mistral.ai/"
    with pytest.raises(KeyError):
        presets()["anthropic"].at("europe")


@pytest.mark.parametrize(
    ("requested", "reported", "result"),
    [
        ("us", "us", "confirmed"),
        ("global", "us", "confirmed"),  # global asks for no particular place
        ("global", "global", "confirmed"),
        ("us", "global", "mismatch"),
        ("europe", "us", "mismatch"),
        ("us", None, "unverified"),
        ("europe", None, "unverified"),
    ],
)
def test_the_reported_location_is_checked(
    requested: str, reported: str | None, result: str
) -> None:
    assert check_location(requested, reported) == result


@pytest.mark.parametrize(
    ("raw", "token"),
    [("us", "us"), (" Global ", "global"), (None, None), (7, None), ("<b>eu</b>", "other")],
)
def test_a_reported_location_is_reduced_to_a_safe_token(raw: object, token: str | None) -> None:
    assert reported_location(raw) == token


async def test_mistral_reports_no_location() -> None:
    done = await _client(
        lambda r: httpx.Response(200, json=_fixture("mistral_chat_ok.json"))
    ).complete(MESSAGES, Verdict, model="m")
    assert done.reported_location is None
