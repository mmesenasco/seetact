"""AI connections, role assignments and budgets from the API (ADR 0047).

Keys are sealed and never returned; YAML connections stay read-only; connections made
from a preset take the provider's address and locations from it; the budget counts
tokens, and prices are the person's own, optional; changes are
audited with field names only. No test reaches a provider: the store's clients get a fake
transport.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx2 as httpx
import pytest
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg.ai.connections import AiStore, reencrypt
from teufelsberg.ai.providers import Completion
from teufelsberg.ai.spec import AiError, ConnectionSpec, check_ai_url, resolve
from teufelsberg.app import create_app
from teufelsberg.config import ConfigError, Settings, load_settings
from teufelsberg.db.models import AiCredential, AuditEntry
from teufelsberg.vault import Vault

from .conftest import csrf_header, login
from .ingest_support import call, runtime_of

URL = "/api/v1/ai/connections"
MISTRAL_KEY = "mistral-key-not-to-leak-0123456789"
ANTHROPIC_KEY = "sk-ant-key-not-to-leak-0123456789"
FIXTURES = Path(__file__).parent / "fixtures" / "ai"
NOW = datetime(2026, 12, 4, 12, 0, tzinfo=UTC)


def _fixture(name: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    return data


@pytest.fixture
def yaml_key(tmp_path: Path) -> Path:
    path = tmp_path / "mistral.key"
    path.write_text("yaml-key-not-to-leak\n", encoding="utf-8")
    return path


@pytest.fixture
def make_client(
    make_settings: Callable[..., Settings], yaml_key: Path
) -> Callable[..., TestClient]:
    def _make(**overrides: Any) -> TestClient:
        base: dict[str, Any] = {
            "ai": {
                "connections": [
                    {
                        "name": "from-yaml",
                        "preset": "mistral",
                        "monthly_tokens": 2_000_000,
                        "key_file": yaml_key,
                    }
                ]
            }
        }
        base.update(overrides)
        return TestClient(create_app(make_settings(**base)), client=("198.51.100.5", 1))

    return _make


@pytest.fixture
def client(make_client: Callable[..., TestClient]) -> Iterator[TestClient]:
    with make_client() as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def _mistral(name: str = "mistral-eu", **extra: Any) -> dict[str, Any]:
    return {
        "name": name,
        "preset": "mistral",
        "monthly_tokens": 10_000_000,
        "api_key": MISTRAL_KEY,
        **extra,
    }


def _audit(c: TestClient) -> list[AuditEntry]:
    async def go() -> list[AuditEntry]:
        async with runtime_of(c).sessionmaker() as s:
            rows = await s.scalars(
                select(AuditEntry).where(AuditEntry.action.like("ai.%")).order_by(AuditEntry.seq)
            )
            return list(rows)

    return call(c, go)


def _fake(c: TestClient, handler: Callable[[httpx.Request], httpx.Response]) -> list[httpx.Request]:
    seen: list[httpx.Request] = []

    def record(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return handler(request)

    runtime_of(c).ai_store.transport = httpx.MockTransport(record)
    return seen


def _mistral_provider(request: httpx.Request) -> httpx.Response:
    if request.url.path == "/v1/models":
        return httpx.Response(200, json=_fixture("mistral_models.json"))
    answer = _fixture("mistral_chat_ok.json")
    answer["choices"][0]["message"]["content"] = '{"ok": true}'
    answer["usage"] = {"prompt_tokens": 1_000_000, "completion_tokens": 1_000_000}
    return httpx.Response(200, json=answer)


# --- resolving a connection ------------------------------------------------------------------


def test_a_preset_fills_address_and_location_and_ships_no_prices() -> None:
    eu = resolve(ConnectionSpec(preset="mistral", monthly_tokens=1_000_000))
    assert (eu.base_url, eu.location, eu.declared) == (
        "https://api.eu.mistral.ai",
        "europe",
        False,
    )
    assert eu.geography == "Data centers in EU and EFTA countries."
    assert (eu.model, eu.prices, eu.price_factor, eu.in_europe) == (
        "mistral-large-2512",
        None,
        1.1,
        True,
    )
    assert eu.cost(1_000_000, 1_000_000) is None  # no prices, no estimate
    priced = resolve(
        ConnectionSpec(
            preset="mistral",
            monthly_tokens=1_000_000,
            input_price=0.5,
            output_price=1.5,
            currency="EUR",
        )
    )
    # the person's list prices, plus the region's surcharge: (0.5 + 1.5) x 1.1
    assert priced.cost(1_000_000, 1_000_000) == pytest.approx(2.2)
    us = resolve(ConnectionSpec(preset="anthropic", location="us", monthly_tokens=1))
    assert (us.base_url, us.inference_geo, us.price_factor) == (
        "https://api.anthropic.com",
        "us",
        1.1,
    )
    assert not us.in_europe
    glob = resolve(ConnectionSpec(preset="mistral", location="global", monthly_tokens=1))
    assert (glob.base_url, glob.price_factor, glob.in_europe) == (
        "https://api.mistral.ai",
        1.0,
        False,
    )


@pytest.mark.parametrize(
    ("data", "fragment"),
    [
        ({"preset": "nope"}, "no such preset"),
        ({"preset": "anthropic", "location": "europe"}, "offers global, us, not europe"),
        ({"preset": "mistral", "base_url": "https://evil.example"}, "set by the preset"),
        ({"preset": "mistral", "currency": "USD"}, "go together, or none"),
        ({"preset": "mistral", "input_price": 1, "output_price": 2}, "go together, or none"),
        ({"kind": "openai_compatible"}, "needed for a custom connection"),
    ],
)
def test_incomplete_or_contradictory_connections_are_refused(
    data: dict[str, Any], fragment: str
) -> None:
    # AiError from resolve(), or a pydantic ValidationError (both are ValueErrors)
    with pytest.raises(ValueError, match=fragment):
        resolve(ConnectionSpec.model_validate({"monthly_tokens": 2_000_000, **data}))


def test_a_custom_connection_declares_its_location() -> None:
    custom = resolve(
        ConnectionSpec(
            kind="openai_compatible",
            base_url="https://llm.example.eu/",
            location="europe",
            model="some-model",
            monthly_tokens=5,
        )
    )
    assert custom.declared
    assert custom.base_url == "https://llm.example.eu"
    assert custom.price_factor == 1.0
    assert custom.prices is None


@pytest.mark.parametrize(
    ("url", "location", "fragment"),
    [
        ("http://llm.example.eu", "europe", "plain HTTP only"),
        ("ftp://llm.example.eu", "europe", "https://"),
        ("https://user:pw@llm.example.eu", "europe", "no user"),
        ("https://llm.example.eu/?x=1", "europe", "no user, query"),
        ("https://169.254.169.254", "local", "link-local"),
        ("https://[fe80::1]", "local", "link-local"),
        ("https://0.0.0.0", "local", "unspecified"),
        ("https://10.0.0.5", "europe", "private address"),
        ("https://127.0.0.1", "global", "private address"),
        ("https://localhost:11434", "us", "localhost"),
    ],
)
def test_addresses_a_connection_may_not_use(url: str, location: str, fragment: str) -> None:
    with pytest.raises(AiError, match=fragment):
        check_ai_url(url, location)


@pytest.mark.parametrize(
    ("url", "location"),
    [
        ("http://192.168.1.20:11434", "local"),
        ("http://localhost:11434", "local"),
        ("https://gateway.example.eu/llm/", "europe"),
    ],
)
def test_addresses_a_connection_may_use(url: str, location: str) -> None:
    assert check_ai_url(url, location) == url.rstrip("/")


def test_a_yaml_connection_is_checked_at_load(tmp_path: Path) -> None:
    config = tmp_path / "config.yaml"
    config.write_text(
        "ai:\n  connections:\n    - name: bad\n      preset: anthropic\n"
        "      location: europe\n      monthly_tokens: 5\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="offers global, us, not europe"):
        load_settings(config, environ={})


# --- the API ---------------------------------------------------------------------------------


def test_a_connection_is_stored_sealed_and_listed_without_its_key(client: TestClient) -> None:
    created = client.post(URL, json=_mistral())
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["origin"] == "runtime"
    assert body["location"] == "europe"
    assert body["location_label"] == "Europe (EU/EFTA)"
    assert body["location_geography"] == "Data centers in EU and EFTA countries."
    assert body["base_url"] == "https://api.eu.mistral.ai"
    assert body["key"]["set"]
    assert body["usable"]
    assert body["budget"]["monthly_tokens"] == 10_000_000
    assert body["budget"]["estimated_cost"] is None  # no prices given
    assert body["prices"] is None
    listed = client.get(URL).text
    assert MISTRAL_KEY not in listed
    assert "yaml-key-not-to-leak" not in listed

    async def raw() -> list[bytes]:
        async with runtime_of(client).sessionmaker() as s:
            return [r.ciphertext for r in await s.scalars(select(AiCredential))]

    (sealed,) = call(client, raw)
    assert MISTRAL_KEY.encode() not in sealed


def test_yaml_connections_are_listed_read_only(client: TestClient) -> None:
    rows = client.get(URL).json()
    assert rows[0]["name"] == "from-yaml"
    assert rows[0]["origin"] == "config"
    assert rows[0]["usable"]
    patch = client.patch(f"{URL}/from-yaml", json={"revision": 0, "monthly_tokens": 1})
    assert patch.status_code == 409
    assert client.delete(f"{URL}/from-yaml?revision=0").status_code == 409


@pytest.mark.parametrize(
    ("body", "status"),
    [
        ({**_mistral(), "api_key": None}, 422),  # Mistral needs a key
        ({**_mistral(), "name": "Bad Name"}, 422),
        ({**_mistral(), "name": "from-yaml"}, 409),
        ({**_mistral(), "monthly_tokens": 0}, 422),
        ({**_mistral(), "input_price": 1}, 422),  # prices come with their currency
        ({**_mistral(), "api_key": "two words"}, 422),
        ({**_mistral(), "location": "local"}, 422),
    ],
)
def test_invalid_connections_are_refused(
    client: TestClient, body: dict[str, Any], status: int
) -> None:
    response = client.post(URL, json=body)
    assert response.status_code == status, response.text
    if body.get("api_key"):
        assert body["api_key"] not in response.text


def test_changes_need_the_last_revision_and_keep_the_key(client: TestClient) -> None:
    client.post(URL, json=_mistral())
    stale = client.patch(f"{URL}/mistral-eu", json={"revision": 0, "location": "global"})
    assert stale.status_code == 409
    moved = client.patch(f"{URL}/mistral-eu", json={"revision": 1, "location": "global"})
    assert moved.status_code == 200, moved.text
    assert moved.json()["base_url"] == "https://api.mistral.ai"
    assert moved.json()["key"]["set"]
    assert runtime_of(client).ai_store.entries["mistral-eu"].key == MISTRAL_KEY
    preset = client.patch(f"{URL}/mistral-eu", json={"revision": 2, "preset": "anthropic"})
    assert preset.status_code == 422
    key = client.put(f"{URL}/mistral-eu/key", json={"value": "new-key-0123", "revision": 2})
    assert key.status_code == 200
    assert runtime_of(client).ai_store.entries["mistral-eu"].key == "new-key-0123"


def test_a_local_connection_needs_no_key(client: TestClient) -> None:
    body = {
        "name": "ollama",
        "preset": "ollama",
        "model": "llama3",
        "monthly_tokens": 1_000_000,
    }
    created = client.post(URL, json=body)
    assert created.status_code == 201, created.text
    assert created.json()["usable"]
    assert created.json()["location_label"] == "On your network"
    assert not created.json()["key"]["required"]


def test_a_model_on_your_network_has_minutes_to_answer(client: TestClient) -> None:
    """A model on a CPU needs minutes: 300 s unless set."""
    local = {"name": "ollama", "preset": "ollama", "model": "llama3", "monthly_tokens": 10**6}
    assert client.post(URL, json=local).status_code == 201
    assert client.post(URL, json=_mistral()).status_code == 201
    chosen = {**local, "name": "ollama-90", "timeout_s": 90}
    assert client.post(URL, json=chosen).status_code == 201
    store = runtime_of(client).ai_store
    assert store.client("ollama")._timeout == 300
    assert store.client("mistral-eu")._timeout == 60
    assert store.client("ollama-90")._timeout == 90


@pytest.mark.parametrize("preset", ["scaleway", "ovhcloud", "ionos"])
def test_a_european_preset_needs_a_key_and_a_model(client: TestClient, preset: str) -> None:
    body = {"name": f"{preset}-eu", "preset": preset, "monthly_tokens": 1_000_000}
    assert client.post(URL, json={**body, "api_key": "k"}).status_code == 422  # no model
    created = client.post(URL, json={**body, "model": "gpt-oss-120b", "api_key": "k"})
    assert created.status_code == 201, created.text
    assert created.json()["location_label"] == "Europe (EU/EFTA)"
    assert created.json()["key"]["required"]
    assert runtime_of(client).ai_store.client(f"{preset}-eu")._timeout == 60


def test_roles_take_an_ordered_list_of_models(client: TestClient) -> None:
    client.post(URL, json=_mistral())
    client.post(URL, json=_mistral("mistral-global", location="global"))
    roles = client.get("/api/v1/ai/roles").json()
    assert roles == {
        "revision": 0,
        "max_models": 5,
        "roles": {
            "triage": [],
            "validator": [],
            "investigation": [],
            "response": [],
            "verify": [],
            "reporting": [],
        },
        # no role has a budget of its own until a person sets one (ADR 0071)
        "budgets": {
            "triage": None,
            "validator": None,
            "investigation": None,
            "response": None,
            "verify": None,
            "reporting": None,
        },
    }
    put = client.put(
        "/api/v1/ai/roles/triage",
        json={
            "revision": 0,
            "models": [
                {"connection": "mistral-eu"},
                {"connection": "mistral-global", "model": "mistral-small-2603"},
                {"connection": "from-yaml", "model": "mistral-small-2603"},
            ],
        },
    )
    assert put.status_code == 200, put.text
    assert [m["connection"] for m in put.json()["roles"]["triage"]] == [
        "mistral-eu",
        "mistral-global",
        "from-yaml",
    ]
    store = runtime_of(client).ai_store
    assert next((e.name, m) for e, m in store.models_for("triage")) == (
        "mistral-eu",
        "mistral-large-2512",
    )
    assert client.get(f"{URL}/mistral-eu").json()["roles"] == ["triage"]
    # a connection that serves a role cannot be deleted
    assert client.delete(f"{URL}/mistral-eu?revision=1").status_code == 409
    for bad, status in [
        ({"revision": 1, "models": [{"connection": "nope"}]}, 422),
        ({"revision": 1, "models": [{"connection": "mistral-eu"}] * 2}, 422),
        ({"revision": 0, "models": []}, 409),
        ({"revision": 1, "models": [{"connection": "mistral-eu"}] * 6}, 422),
    ]:
        assert client.put("/api/v1/ai/roles/triage", json=bad).status_code == status
    assert (
        client.put("/api/v1/ai/roles/postmortem", json={"revision": 1, "models": []}).status_code
        == 404
    )
    off = client.put("/api/v1/ai/roles/triage", json={"revision": 1, "models": []})
    assert off.json()["roles"]["triage"] == []
    assert client.delete(f"{URL}/mistral-eu?revision=1").status_code == 204


def test_the_audit_names_fields_never_values(client: TestClient) -> None:
    client.post(URL, json=_mistral())
    client.patch(f"{URL}/mistral-eu", json={"revision": 1, "monthly_tokens": 3_000_000})
    client.put(f"{URL}/mistral-eu/key", json={"value": "second-key-0123", "revision": 2})
    client.put(
        "/api/v1/ai/roles/triage", json={"revision": 0, "models": [{"connection": "mistral-eu"}]}
    )
    entries = _audit(client)
    assert [e.action for e in entries] == [
        "ai.connection_created",
        "ai.connection_changed",
        "ai.connection_changed",
        "ai.role_changed",
    ]
    text = json.dumps([e.details for e in entries])
    for secret in (MISTRAL_KEY, "second-key-0123"):
        assert secret not in text
    assert entries[1].details == {"name": "mistral-eu", "fields": ["monthly_tokens"], "key": False}
    assert entries[2].details["key"] is True
    assert entries[3].details == {"role": "triage", "models": ["mistral-eu/mistral-large-2512"]}


def test_only_admins(make_client: Callable[..., TestClient]) -> None:
    with make_client() as c:
        login(c)
        c.headers.update(csrf_header(c))
        token = c.post("/api/v1/tokens", json={"name": "ro", "scopes": ["read"]}).json()["token"]
        c.cookies.clear()
        auth = {"Authorization": f"Bearer {token}"}
        assert c.get(URL, headers=auth).status_code == 403
        assert c.post(URL, json=_mistral(), headers=auth).status_code == 403
        assert c.get("/api/v1/ai/roles", headers=auth).status_code == 403
        assert c.post(f"{URL}/from-yaml/test", headers=auth).status_code == 403
        presets = c.get("/api/v1/ai/presets", headers=auth)
        assert presets.status_code == 200
        mistral = next(p for p in presets.json() if p["id"] == "mistral")
        assert [loc["label"] for loc in mistral["locations"]] == [
            "Europe (EU/EFTA)",
            "United States",
            "Global",
        ]


# --- persistence, keys -----------------------------------------------------------------------


def test_connections_and_roles_survive_a_restart(make_client: Callable[..., TestClient]) -> None:
    with make_client() as c:
        login(c)
        c.headers.update(csrf_header(c))
        assert c.post(URL, json=_mistral()).status_code == 201
        c.put(
            "/api/v1/ai/roles/triage",
            json={"revision": 0, "models": [{"connection": "mistral-eu"}]},
        )
    with make_client() as c:
        store = runtime_of(c).ai_store
        assert store.entries["mistral-eu"].key == MISTRAL_KEY
        assert [m.connection for m in store.roles["triage"]] == ["mistral-eu"]


def test_a_yaml_connection_added_later_hides_the_runtime_one(
    make_client: Callable[..., TestClient], yaml_key: Path
) -> None:
    with make_client() as c:
        login(c)
        c.headers.update(csrf_header(c))
        c.post(URL, json=_mistral("shared"))
    yaml = [{"name": "shared", "preset": "mistral", "monthly_tokens": 5, "key_file": yaml_key}]
    with make_client(ai={"connections": yaml}) as c:
        store = runtime_of(c).ai_store
        assert store.shadowed == ["shared"]
        assert store.entries["shared"].origin == "config"


def test_vault_rotation_reencrypts_ai_keys(client: TestClient) -> None:
    client.post(URL, json=_mistral())
    runtime = runtime_of(client)
    new = Vault(bytes(range(32)))

    async def rotate() -> int:
        async with runtime.sessionmaker.begin() as s:
            return await reencrypt(s, runtime.vault, new)

    assert call(client, rotate) == 1

    async def reload(vault: Vault) -> AiStore:
        store = AiStore(runtime.sessionmaker, vault, runtime.settings)
        await store.load()
        return store

    assert call(client, lambda: reload(new)).entries["mistral-eu"].key == MISTRAL_KEY
    stale = call(client, lambda: reload(runtime.vault)).entries["mistral-eu"]
    assert stale.key is None
    assert not stale.usable  # cannot be opened: not usable, and said so


# --- test button, usage and budget -------------------------------------------------------------


def test_a_connection_test_lists_models_calls_and_counts(client: TestClient) -> None:
    client.post(URL, json=_mistral())
    seen = _fake(client, _mistral_provider)
    result = client.post(f"{URL}/mistral-eu/test").json()
    assert result["call_ok"]
    assert result["models_listed"] == 3
    assert result["model_available"]
    assert result["location_check"] == "unverified"  # Mistral reports no location
    assert [r.url.host for r in seen] == ["api.eu.mistral.ai", "api.eu.mistral.ai"]
    assert seen[1].headers["authorization"] == f"Bearer {MISTRAL_KEY}"
    budget = client.get(f"{URL}/mistral-eu").json()["budget"]
    assert budget["tokens"] == 2_000_000  # 1M in and 1M out
    assert budget["estimated_cost"] is None
    assert budget["calls"] == 1
    assert budget["average_tokens"] == 2_000_000
    assert budget["state"] == "ok"


def test_a_test_says_what_failed_without_the_key(client: TestClient) -> None:
    client.post(URL, json=_mistral())
    _fake(client, lambda r: httpx.Response(401, json={"message": f"bad key {MISTRAL_KEY}"}))
    result = client.post(f"{URL}/mistral-eu/test")
    assert result.json()["error"] == "auth"
    assert not result.json()["call_ok"]
    assert MISTRAL_KEY not in result.text


def test_a_missing_model_in_the_region_is_reported(client: TestClient) -> None:
    client.post(URL, json=_mistral(model="mistral-small-2603"))

    def regional(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/models":
            return httpx.Response(200, json={"object": "list", "data": [{"id": "other"}]})
        return _mistral_provider(request)

    _fake(client, regional)
    assert client.post(f"{URL}/mistral-eu/test").json()["model_available"] is False


def test_anthropic_reports_its_location_and_a_mismatch_is_shown(client: TestClient) -> None:
    body = {
        "name": "claude-us",
        "preset": "anthropic",
        "location": "us",
        "monthly_tokens": 2_000_000,
        "api_key": ANTHROPIC_KEY,
    }
    assert client.post(URL, json=body).status_code == 201

    def provider(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/models":
            return httpx.Response(200, json=_fixture("anthropic_models_page2.json"))
        sent = json.loads(request.content)
        assert sent["inference_geo"] == "us"
        answer = _fixture("anthropic_message_ok.json")
        answer["content"][1]["text"] = '{"ok": true}'
        answer["usage"]["inference_geo"] = "global"  # not what was asked
        return httpx.Response(200, json=answer)

    _fake(client, provider)
    result = client.post(f"{URL}/claude-us/test").json()
    assert result["call_ok"]
    assert result["reported_location"] == "global"
    assert result["location_check"] == "mismatch"


def test_the_budget_warns_then_stops_until_next_month(client: TestClient) -> None:
    priced = {"input_price": 0.5, "output_price": 1.5, "currency": "EUR"}
    client.post(URL, json=_mistral(monthly_tokens=2_500_000, **priced))
    store = runtime_of(client).ai_store
    done: Completion[Any] = Completion(
        answer=None,  # type: ignore[arg-type]
        model="mistral-large-2512",
        input_tokens=500_000,
        output_tokens=500_000,
        latency_ms=1,
        request_id=None,
    )

    async def spend(times: int, at: datetime) -> dict[str, Any]:
        for _ in range(times):
            await store.record("mistral-eu", done, at)
        return await store.budget("mistral-eu", at)

    # each call is 1M tokens; with the person's prices it costs (0.25 + 0.75) x 1.1
    first = call(client, lambda: spend(1, NOW))
    assert (first["state"], first["tokens"]) == ("ok", 1_000_000)
    assert first["estimated_cost"] == pytest.approx(1.1)
    assert first["currency"] == "EUR"
    assert call(client, lambda: spend(1, NOW))["state"] == "warning"  # 2M of 2.5M
    assert call(client, lambda: spend(1, NOW))["state"] == "exhausted"
    assert not call(client, lambda: store.can_spend("mistral-eu", NOW))
    january = datetime(2027, 1, 1, 0, 0, tzinfo=UTC)
    assert call(client, lambda: store.can_spend("mistral-eu", january))


def test_a_local_preset_takes_the_address_of_your_machine(client: TestClient) -> None:
    body = {
        "name": "ollama",
        "preset": "ollama",
        "base_url": "http://192.0.2.20:11434",
        "model": "llama3.1:8b",
        "monthly_tokens": 1_000_000,
    }
    created = client.post(URL, json=body)
    assert created.status_code == 201, created.text
    assert created.json()["base_url"] == "http://192.0.2.20:11434"
    assert runtime_of(client).ai_store.entries["ollama"].resolved.base_url == (
        "http://192.0.2.20:11434"
    )
    # without an address, the preset's default
    other = client.post(URL, json={**body, "name": "ollama-2", "base_url": None})
    assert other.status_code == 201, other.text
    assert other.json()["base_url"] == "http://ollama.local:11434"


def test_a_cloud_preset_keeps_its_address(client: TestClient) -> None:
    r = client.post(URL, json={**_mistral(), "base_url": "https://evil.example.com"})
    assert r.status_code == 422
    assert "base_url" in r.text
