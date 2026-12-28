"""Where an AI connection runs, said plainly: a regional endpoint the
provider offers but the connection does not use, a name that suggests another place, and
the reminder in *Needs attention* that a person closes with *Keep it global*."""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from starlette.testclient import TestClient

from teufelsberg.ai.presets import name_location, regional_offers
from teufelsberg.bootstrap import create_user
from teufelsberg.web.ai import name_text, regional_text

from .conftest import csrf_header, login
from .ingest_support import call, runtime_of

# with the fixtures of the connection tests: a YAML connection ``from-yaml`` on Mistral, Europe
from .test_ai_connections import URL, _audit, _mistral, make_client, yaml_key  # noqa: F401

PASSWORD = "a long enough password 1"


@pytest.fixture
def client(make_client) -> Iterator[TestClient]:  # type: ignore[no-untyped-def]  # noqa: F811
    with make_client() as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def _row(c: TestClient, name: str) -> dict:  # type: ignore[type-arg]
    r = c.get(f"{URL}/{name}")
    assert r.status_code == 200, r.text
    return r.json()  # type: ignore[no-any-return]


def _serve(c: TestClient, name: str) -> None:
    rev = c.get("/api/v1/ai/roles").json()["revision"]
    r = c.put("/api/v1/ai/roles/triage", json={"revision": rev, "models": [{"connection": name}]})
    assert r.status_code == 200, r.text


# --- what the presets offer ---------------------------------------------------------------


def test_regional_offers_only_on_the_global_endpoint() -> None:
    assert [p.location for p in regional_offers("mistral", "global")] == ["europe", "us"]
    assert regional_offers("mistral", "europe") == ()
    assert [p.location for p in regional_offers("anthropic", "global")] == ["us"]
    assert regional_offers("scaleway", "europe") == ()
    assert regional_offers(None, "global") == ()  # a custom connection: nothing to offer


@pytest.mark.parametrize(
    ("name", "hint"),
    [
        ("mistral-eu", "europe"),
        ("eu_mistral", "europe"),
        ("claude-europe", "europe"),
        ("claude-us", "us"),
        ("museum", None),  # whole words only
        ("mistral", None),
        ("mistral-eu-us", None),  # two places: says nothing
    ],
)
def test_the_place_a_name_suggests(name: str, hint: str | None) -> None:
    assert name_location(name) == hint


# --- on the connection ----------------------------------------------------------------------


def test_a_global_mistral_connection_is_told_the_european_endpoint(client: TestClient) -> None:
    assert client.post(URL, json=_mistral("mistral-eu", location="global")).status_code == 201
    row = _row(client, "mistral-eu")
    assert [o["location"] for o in row["regional_offers"]] == ["europe", "us"]
    assert row["name_location"] == "europe"
    assert row["location_kept"] is False
    text = regional_text(row)
    assert "Mistral AI also offers inference in: Europe (EU/EFTA) (list price +10%)" in text
    assert "commits to no location" in text
    assert name_text(row) == "The name suggests Europe (EU/EFTA), but this connection runs: Global."


def test_a_regional_connection_is_told_nothing(client: TestClient) -> None:
    row = _row(client, "from-yaml")  # the preset's default: Europe
    assert row["regional_offers"] == []
    assert row["name_location"] is None
    assert regional_text(row) == ""
    assert name_text(row) == ""


def test_the_settings_page_shows_the_warnings(client: TestClient) -> None:
    client.post(URL, json=_mistral("mistral-eu", location="global"))
    page = client.get("/settings/ai").text
    assert "also offers inference in" in page
    assert "The name suggests Europe (EU/EFTA)" in page
    assert 'action="/settings/ai/mistral-eu/keep-global"' in page


# --- the reminder in Needs attention -------------------------------------------------------------


def test_needs_attention_until_kept_global(client: TestClient) -> None:
    client.post(URL, json=_mistral("mistral-world", location="global"))
    assert "mistral-world uses the provider" not in client.get("/").text  # serves no role
    _serve(client, "mistral-world")
    page = client.get("/").text
    assert "The AI connection mistral-world uses the provider&#39;s global endpoint" in page
    assert "/settings/ai#conn-mistral-world" in page

    r = client.post("/settings/ai/mistral-world/keep-global", follow_redirects=False)
    assert r.status_code == 303
    assert "mistral-world uses the provider" not in client.get("/").text
    assert _row(client, "mistral-world")["location_kept"] is True
    assert "Kept on the global endpoint by choice." in client.get("/settings/ai").text
    assert [e.action for e in _audit(client)][-1] == "ai.location_kept"
    # once kept, a second time changes nothing and writes nothing
    assert client.post(f"{URL}/mistral-world/keep-global").status_code == 204
    assert [e.action for e in _audit(client)].count("ai.location_kept") == 1


def test_changing_the_location_forgets_the_choice(client: TestClient) -> None:
    client.post(URL, json=_mistral("mistral-world", location="global"))
    _serve(client, "mistral-world")
    assert client.post(f"{URL}/mistral-world/keep-global").status_code == 204
    rev = _row(client, "mistral-world")["revision"]
    r = client.patch(f"{URL}/mistral-world", json={"revision": rev, "location": "europe"})
    assert r.status_code == 200, r.text
    rev = _row(client, "mistral-world")["revision"]
    client.patch(f"{URL}/mistral-world", json={"revision": rev, "location": "global"})
    assert _row(client, "mistral-world")["location_kept"] is False
    assert "mistral-world uses the provider" in client.get("/").text


def test_anthropic_on_global_is_no_reminder(client: TestClient) -> None:
    """The Claude API offers no inference in Europe: its US region is no better for a
    European site, so only the connection's row mentions it."""
    r = client.post(
        URL,
        json={
            "name": "claude",
            "preset": "anthropic",
            "monthly_tokens": 1_000_000,
            "api_key": "sk-ant-0123456789",
        },
    )
    assert r.status_code == 201, r.text
    _serve(client, "claude")
    assert "The AI connection claude uses" not in client.get("/").text
    assert "United States" in regional_text(_row(client, "claude"))


def test_keep_global_is_refused_where_there_is_nothing_to_keep(client: TestClient) -> None:
    assert client.post(f"{URL}/from-yaml/keep-global").status_code == 409
    assert client.post(f"{URL}/nope/keep-global").status_code == 404


def test_only_admins_of_every_site_see_the_reminder(client: TestClient) -> None:
    client.post(URL, json=_mistral("mistral-world", location="global"))
    _serve(client, "mistral-world")
    rt = runtime_of(client)
    call(client, lambda: create_user(rt.writer, "viewer1", PASSWORD, "analyst", False, "test"))
    client.cookies.clear()
    assert login(client, "viewer1", PASSWORD) == 303
    page = client.get("/")
    assert page.status_code == 200
    assert "mistral-world uses the provider" not in page.text
