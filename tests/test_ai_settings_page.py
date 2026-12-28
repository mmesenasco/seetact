"""Settings → AI (ADR 0047): the page over the AI connections API.

Admins only; YAML connections read-only; the key is never shown again nor echoed after an
error; an empty key field keeps the stored key; a test shows the location check and a
missing model; roles take an ordered list of connections. No test reaches a provider.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from typing import Any

import httpx2 as httpx
import pytest
from starlette.testclient import TestClient

from .conftest import csrf_header, login
from .ingest_support import runtime_of
from .test_ai_connections import (  # noqa: F401  (fixtures)
    MISTRAL_KEY,
    _fake,
    _mistral_provider,
    make_client,
    yaml_key,
)

PAGE = "/settings/ai"


@pytest.fixture
def client(make_client: Callable[..., TestClient]) -> Iterator[TestClient]:  # noqa: F811
    with make_client() as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def _csrf(c: TestClient) -> str:
    return c.headers["X-CSRF-Token"]


def _add(c: TestClient, **fields: Any) -> Any:
    data = {
        "csrf_token": _csrf(c),
        "preset": "mistral",
        "name": "mistral-eu",
        "location": "europe",
        "model": "",
        "api_key": MISTRAL_KEY,
        "monthly_tokens": "10000000",
        **fields,
    }
    return c.post(f"{PAGE}/new", data=data, follow_redirects=False)


def test_the_page_lists_connections_and_yaml_is_read_only(client: TestClient) -> None:
    page = client.get(PAGE)
    assert page.status_code == 200
    assert "from-yaml" in page.text
    assert "Set in the configuration file" in page.text
    assert "Europe (EU/EFTA)" in page.text
    assert "Data centers in EU and EFTA countries." in page.text
    assert "yaml-key-not-to-leak" not in page.text
    assert f"{PAGE}?edit=from-yaml" not in page.text
    assert f"{PAGE}?delete=from-yaml" not in page.text
    assert " style=" not in page.text
    assert "<script" not in page.text.split("<main", 1)[1]


def test_the_add_form_offers_the_presets_locations(client: TestClient) -> None:
    form = client.get(f"{PAGE}?new=mistral").text
    assert re.findall(r'name="location" value="([a-z]+)"', form) == ["europe", "us", "global"]
    assert re.search(r'value="europe" checked', form)
    assert 'value="mistral-large-2512"' in form
    assert "(+10% on the provider" in form
    anthropic = client.get(f"{PAGE}?new=anthropic").text
    assert re.findall(r'name="location" value="([a-z]+)"', anthropic) == ["global", "us"]
    custom = client.get(f"{PAGE}?new=custom").text
    assert 'name="base_url"' in custom
    assert "declared by you" in custom


def test_adding_from_a_preset_and_editing_keeps_the_key(client: TestClient) -> None:
    r = _add(client)
    assert r.status_code == 303, r.text
    assert r.headers["location"] == f"{PAGE}?saved=mistral-eu"
    page = client.get(r.headers["location"]).text
    assert "Connection mistral-eu saved." in page
    assert MISTRAL_KEY not in page
    store = runtime_of(client).ai_store
    entry = store.entries["mistral-eu"]
    assert entry.resolved.base_url == "https://api.eu.mistral.ai"
    assert entry.resolved.model == "mistral-large-2512"
    edit = client.get(f"{PAGE}?edit=mistral-eu").text
    assert MISTRAL_KEY not in edit
    assert 'name="revision" value="1"' in edit
    r = client.post(
        f"{PAGE}/mistral-eu/edit",
        data={
            "csrf_token": _csrf(client),
            "revision": "1",
            "location": "us",
            "model": "mistral-small-2603",
            "monthly_tokens": "20000000",
            "input_price": "2",
            "output_price": "6",
            "currency": "EUR",
            "api_key": "",
        },
        follow_redirects=False,
    )
    assert r.status_code == 303, r.text
    entry = store.entries["mistral-eu"]
    assert entry.resolved.location == "us"
    assert entry.resolved.base_url == "https://api.us.mistral.ai"
    assert entry.resolved.monthly_tokens == 20_000_000
    assert entry.resolved.prices is not None
    seen = _fake(client, _mistral_provider)
    client.post(f"{PAGE}/mistral-eu/test", data={"csrf_token": _csrf(client)})
    assert seen[0].headers["authorization"] == f"Bearer {MISTRAL_KEY}"
    # emptying the model and the prices goes back to the preset's model and no prices
    r = client.post(
        f"{PAGE}/mistral-eu/edit",
        data={
            "csrf_token": _csrf(client),
            "revision": "2",
            "location": "europe",
            "model": "",
            "monthly_tokens": "20000000",
            "input_price": "",
            "output_price": "",
        },
        follow_redirects=False,
    )
    assert r.status_code == 303, r.text
    entry = store.entries["mistral-eu"]
    assert entry.resolved.model == "mistral-large-2512"
    assert entry.resolved.prices is None


def test_errors_keep_what_was_typed_but_never_the_key(client: TestClient) -> None:
    r = _add(client, location="mars", name="typed-name")
    assert r.status_code == 422
    assert MISTRAL_KEY not in r.text
    assert 'value="typed-name"' in r.text
    r = _add(client, monthly_tokens="lots")
    assert r.status_code == 422
    assert "Not a number" in r.text
    assert MISTRAL_KEY not in r.text
    r = _add(client, api_key="")
    assert r.status_code == 422
    assert "mistral-eu" not in runtime_of(client).ai_store.entries


def test_a_custom_connection_is_declared(client: TestClient) -> None:
    r = client.post(
        f"{PAGE}/new",
        data={
            "csrf_token": _csrf(client),
            "preset": "custom",
            "name": "lab-llm",
            "kind": "openai_compatible",
            "base_url": "http://192.0.2.10:8000",
            "location": "local",
            "model": "qwen3",
            "monthly_tokens": "1000000",
        },
        follow_redirects=False,
    )
    assert r.status_code == 303, r.text
    page = client.get(PAGE).text
    assert "Custom: OpenAI-compatible API" in page
    assert "Inference: On your network (declared by you)" in page


def test_a_test_shows_the_location_check_and_a_missing_model(client: TestClient) -> None:
    _add(client, model="not-served-here")
    _fake(client, _mistral_provider)
    r = client.post(
        f"{PAGE}/mistral-eu/test", data={"csrf_token": _csrf(client)}, follow_redirects=False
    )
    assert r.status_code == 303
    page = client.get(r.headers["location"]).text
    assert "Test of mistral-eu: the model answered." in page
    assert "The chosen model is not in the list" in page
    assert (
        "follows from the address chosen; the provider does not report where inference ran" in page
    )
    assert "Calls this month: 1, about 2,000,000 tokens each." in page


def test_a_failed_test_names_the_cause(client: TestClient) -> None:
    _add(client)
    _fake(client, lambda request: httpx.Response(401, json={"message": "Unauthorized"}))
    r = client.post(f"{PAGE}/mistral-eu/test", data={"csrf_token": _csrf(client)})
    assert "Test of mistral-eu failed." in r.text
    assert "The provider refused the key." in r.text


def test_roles_take_an_ordered_list(client: TestClient) -> None:
    _add(client)
    page = client.get(PAGE).text
    revision = re.search(r'roles/triage".*?name="revision" value="(\d+)"', page, re.S)
    assert revision
    r = client.post(
        f"{PAGE}/roles/triage",
        data={
            "csrf_token": _csrf(client),
            "revision": revision.group(1),
            "connection_0": "mistral-eu",
            "model_0": "",
            "connection_1": "from-yaml",
            "model_1": "mistral-small-2603",
        },
        follow_redirects=False,
    )
    assert r.status_code == 303, r.text
    models = runtime_of(client).ai_store.roles_view()["roles"]["triage"]
    assert [(m["connection"], m["model"]) for m in models] == [
        ("mistral-eu", None),
        ("from-yaml", "mistral-small-2603"),
    ]
    page = client.get(r.headers["location"]).text
    assert "Role saved." in page
    # a stale revision is refused
    r = client.post(
        f"{PAGE}/roles/triage",
        data={"csrf_token": _csrf(client), "revision": revision.group(1)},
    )
    assert r.status_code == 409


def test_deleting_from_the_page(client: TestClient) -> None:
    _add(client)
    confirm = client.get(f"{PAGE}?delete=mistral-eu").text
    assert "Delete connection mistral-eu?" in confirm
    r = client.post(
        f"{PAGE}/mistral-eu/delete",
        data={"csrf_token": _csrf(client), "revision": "1"},
        follow_redirects=False,
    )
    assert r.status_code == 303, r.text
    assert "mistral-eu" not in runtime_of(client).ai_store.entries
    assert "Connection mistral-eu deleted." in client.get(r.headers["location"]).text


def test_forms_need_the_csrf_token(client: TestClient) -> None:
    client.headers.pop("X-CSRF-Token")
    r = client.post(
        f"{PAGE}/new",
        data={"preset": "mistral", "name": "mistral-eu", "monthly_tokens": "1000000"},
        follow_redirects=False,
    )
    assert r.status_code == 403
    assert "mistral-eu" not in runtime_of(client).ai_store.entries


def test_only_admins(make_client: Callable[..., TestClient]) -> None:  # noqa: F811
    with make_client() as c:
        login(c)
        c.headers.update(csrf_header(c))
        token = c.post("/api/v1/tokens", json={"name": "ro", "scopes": ["read"]}).json()["token"]
        c.cookies.clear()
        auth = {"Authorization": f"Bearer {token}"}
        assert c.get(PAGE, headers=auth).status_code == 403


def test_the_ollama_form_asks_for_the_address(client: TestClient) -> None:
    page = client.get(PAGE, params={"new": "ollama"}).text
    assert 'name="base_url"' in page
    assert 'value="http://ollama.local:11434"' in page
    assert "ollama list" in page
    r = _add(
        client,
        preset="ollama",
        name="ollama",
        location="local",
        model="llama3.1:8b",
        api_key="",
        base_url="http://192.0.2.20:11434",
    )
    assert r.status_code == 303, r.text
    assert "http://192.0.2.20:11434" in client.get(PAGE).text
    # a cloud preset's form has no address field
    assert 'name="base_url"' not in client.get(PAGE, params={"new": "mistral"}).text


def test_an_unreported_location_reads_by_the_endpoint() -> None:
    from teufelsberg.web.ai import location_check_label

    regional = location_check_label("unverified", "europe")
    assert regional.startswith("This follows from the address chosen")
    assert location_check_label("unverified", "global") == "The provider commits to no location."
    assert location_check_label("unverified") == regional
    assert location_check_label("confirmed", "global").startswith("The provider confirmed")


def test_the_european_presets_are_offered_with_their_place(client: TestClient) -> None:
    page = client.get("/settings/ai?new=scaleway").text
    assert "Scaleway Generative APIs" in page
    assert "OVHcloud AI Endpoints" in page
    assert "IONOS AI Model Hub" in page
    assert "Hosted by the provider in Europe" in page
    assert "The name the provider's catalogue gives the model" in page
    assert "Paris, France" in page
