"""Where AI inference may run for a site (ADR 0047, amended 2026-12-13): each role takes
the first of its models that runs in an allowed place; with none, nothing is sent, the
episode page and the overview say so."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import ConfigError, Settings

from .test_ai_investigation import concludes
from .test_ai_triage import (
    KEY,
    Provider,
    _ready,
    answer,
    canary_hit,
    first_event,
    run,
    triages,
)

SETTING = "/api/v1/sites/default/settings/ai_allowed_locations"


def _doc(ingest_settings: Callable[..., Settings], key: Path, **site: Any) -> dict[str, Any]:
    doc = ingest_settings().model_dump()
    # a dump marks every field as set: the setting must come from the file only when given
    for s in doc["sites"]:
        s.pop("ai_allowed_locations", None)
    doc["sites"][0].update(site)
    doc["ai"] = {
        "connections": [
            {"name": "mistral", "preset": "mistral", "monthly_tokens": 10_000_000, "key_file": key}
        ]
    }
    return doc


@pytest.fixture
def key(tmp_path: Path) -> Path:
    path = tmp_path / "mistral.key"
    path.write_text(KEY + "\n", encoding="utf-8")
    return path


@pytest.fixture
def client(ingest_settings: Callable[..., Settings], key: Path) -> Iterator[TestClient]:
    settings = Settings.model_validate(_doc(ingest_settings, key))
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        yield c


def _world(c: TestClient) -> None:
    """A second connection on Mistral's global endpoint."""
    r = c.post(
        "/api/v1/ai/connections",
        json={
            "name": "mistral-world",
            "preset": "mistral",
            "location": "global",
            "monthly_tokens": 1_000_000,
            "api_key": "k-0123456789",
        },
    )
    assert r.status_code == 201, r.text


def _assign(c: TestClient, role: str, connections: list[str]) -> None:
    rev = c.get("/api/v1/ai/roles").json()["revision"]
    models = [{"connection": n} for n in connections]
    r = c.put(f"/api/v1/ai/roles/{role}", json={"models": models, "revision": rev})
    assert r.status_code == 200, r.text


def _allow(c: TestClient, locations: list[str]) -> dict[str, Any]:
    rev = c.get("/api/v1/sites/default/settings").json()["ai_allowed_locations"]["revision"]
    r = c.put(SETTING, json={"locations": locations, "revision": rev})
    assert r.status_code == 200, r.text
    return r.json()["ai_allowed_locations"]  # type: ignore[no-any-return]


# --- the setting ------------------------------------------------------------------------------


def test_the_setting_is_read_changed_and_audited(client: TestClient) -> None:
    _ready(client, role=False)
    view = client.get("/api/v1/sites/default/settings").json()["ai_allowed_locations"]
    assert view == {"value": [], "origin": "default", "revision": 0}
    # each once, in a fixed order
    assert _allow(client, ["europe", "local", "europe"])["value"] == ["local", "europe"]
    bad = client.put(SETTING, json={"locations": ["mars"], "revision": 1})
    assert bad.status_code == 422
    stale = client.put(SETTING, json={"locations": [], "revision": 0})
    assert stale.status_code == 409


def test_the_configuration_file_wins(ingest_settings: Callable[..., Settings], key: Path) -> None:
    doc = _doc(ingest_settings, key, ai_allowed_locations=["europe"])
    with TestClient(create_app(Settings.model_validate(doc)), client=("198.51.100.5", 1)) as c:
        _ready(c, role=False)
        view = c.get("/api/v1/sites/default/settings").json()["ai_allowed_locations"]
        assert (view["value"], view["origin"]) == (["europe"], "config")
        assert c.put(SETTING, json={"locations": [], "revision": 0}).status_code == 409
        page = c.get("/settings/site").text
        assert "Set in the configuration file; change it there." in page


def test_an_unknown_location_in_the_file_is_refused(
    ingest_settings: Callable[..., Settings],
) -> None:
    doc = ingest_settings().model_dump()
    doc["sites"][0]["ai_allowed_locations"] = ["moon"]
    with pytest.raises((ConfigError, ValueError)):
        Settings.model_validate(doc)


# --- triage and second opinion ------------------------------------------------------------------


def test_a_role_skips_to_its_first_allowed_model(client: TestClient) -> None:
    fake = _ready(client, role=False)
    _world(client)
    _assign(client, "triage", ["mistral-world", "mistral"])
    _allow(client, ["local", "europe"])
    canary_hit(client)
    row = run(client, first_event(client))
    assert row is not None
    assert (row.status, row.connection, row.location_requested) == ("ok", "mistral", "europe")
    assert len(fake.calls) == 1


def test_with_no_allowed_model_nothing_is_sent(client: TestClient) -> None:
    fake = _ready(client, role=False)
    _world(client)
    _assign(client, "triage", ["mistral-world"])
    _allow(client, ["local", "europe"])
    canary_hit(client)
    row = run(client, first_event(client))
    assert row is not None
    assert (row.status, row.reason) == ("skipped", "location_not_allowed")
    assert row.reason_detail == {"allowed": ["europe", "local"]}
    assert row.input is None
    assert fake.calls == []
    page = client.get(f"/episodes/{row.first_event_id}").text
    assert "this site allows AI inference only in: On your network, Europe (EU/EFTA)" in page
    overview = client.get("/").text
    assert "No model of the triage role runs there" in overview
    assert "#ai-locations" in overview
    # allowing it again lifts the line
    _allow(client, [])
    assert "No model of the triage role runs there" not in client.get("/").text


def test_the_second_opinion_follows_the_same_rule(client: TestClient) -> None:
    fake = _ready(client, Provider(answer()))
    _world(client)
    _assign(client, "validator", ["mistral-world"])
    _allow(client, ["europe"])
    canary_hit(client)
    row = run(client, first_event(client))
    assert row is not None
    assert row.status == "ok"
    second = [t for t in triages(client) if t.role == "validator"]
    assert [(t.status, t.reason) for t in second] == [("skipped", "location_not_allowed")]
    assert len(fake.calls) == 1  # the triage only
    assert "No model of the second opinion role runs there" in client.get("/").text


# --- investigation ------------------------------------------------------------------------------


def test_an_investigation_is_refused_where_no_model_may_run(client: TestClient) -> None:
    fake = _ready(client, Provider(answer(), concludes()))
    canary_hit(client)
    triage = run(client, first_event(client))
    assert triage is not None
    _allow(client, ["local"])
    calls = len(fake.calls)
    r = client.post(f"/api/v1/triages/{triage.id}/investigation")
    assert r.status_code == 409
    assert "where this site allows" in r.json()["detail"]
    page = client.get(f"/episodes/{triage.first_event_id}").text
    assert "Not offered: this site allows AI inference only in: On your network" in page
    assert len(fake.calls) == calls
    assert [t for t in triages(client) if t.role == "investigation"] == []


# --- the pages ------------------------------------------------------------------------------


def test_the_site_page_offers_three_choices(client: TestClient) -> None:
    _ready(client, role=False)
    page = client.get("/settings/site").text
    assert 'id="ai-locations"' in page
    assert 'value="anywhere" checked' in page
    r = client.post(
        "/settings/site/ai_locations",
        data={"choice": "europe", "revision": "0", "site": "default"},
        follow_redirects=False,
    )
    assert r.status_code == 303
    view = client.get("/api/v1/sites/default/settings").json()["ai_allowed_locations"]
    assert view["value"] == ["local", "europe"]
    assert 'value="europe" checked' in client.get("/settings/site").text
    bad = client.post(
        "/settings/site/ai_locations",
        data={"choice": "mars", "revision": "1", "site": "default"},
    )
    assert bad.status_code == 422


def test_settings_ai_says_which_sites_a_connection_does_not_serve(client: TestClient) -> None:
    _ready(client, role=False)
    _world(client)
    _allow(client, ["local", "europe"])
    page = client.get("/settings/ai").text
    assert "Not used for default: the site does not allow AI inference where" in page
    assert page.count("Not used for default") == 1  # mistral runs in Europe
