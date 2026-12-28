"""The site's profile (ADR 0031, 0041): display name, address, coordinates, set from the UI."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from typing import Any

import pytest
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg import display_data
from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import AuditEntry

from .conftest import csrf_header, login
from .ingest_support import call, runtime_of

ADDRESS = "Via Roma 1\n16121 Genova GE"


@pytest.fixture
def client(make_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    settings = make_settings(
        sites=[
            {"name": "default", "country": "DE"},
            {"name": "lab", "location": {"lat": 1, "lon": 2}},
        ]
    )
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def _put(c: TestClient, site: str = "default", **body: Any) -> Any:
    body.setdefault("revision", c.get(f"/api/v1/sites/{site}/profile").json()["revision"])
    return c.put(f"/api/v1/sites/{site}/profile", json=body)


def test_empty_profile_by_default(client: TestClient) -> None:
    p = client.get("/api/v1/sites/default/profile").json()
    assert p["display_name"] == ""
    assert p["address"] == ""
    assert (p["lat"], p["lon"]) == (None, None)
    assert p["location_origin"] == "default"
    assert p["revision"] == 0


def test_saved_from_the_api_and_used_by_the_map(client: TestClient) -> None:
    r = _put(client, display_name="Sede di Genova", address=ADDRESS, lat=44.4056, lon=8.9463)
    assert r.status_code == 200, r.text
    p = r.json()
    assert p["display_name"] == "Sede di Genova"
    assert p["address"] == ADDRESS
    assert (p["lat"], p["lon"]) == (44.4056, 8.9463)
    assert p["location_origin"] == "runtime"
    assert p["revision"] == 1
    site = client.get("/api/v1/display/summary").json()["map"]["site"]
    assert (site["lat"], site["lon"]) == (44.4056, 8.9463)  # the profile, not the country
    assert site["label"] == "Sede di Genova"


@pytest.mark.parametrize(
    "body",
    [
        {"lat": 91, "lon": 0},
        {"lat": 0, "lon": -181},
        {"lat": 45},  # one without the other
        {"display_name": "x" * 101},
        {"address": "a\n" * 8},
    ],
)
def test_bad_values_are_refused(client: TestClient, body: dict[str, Any]) -> None:
    assert _put(client, **body).status_code == 422


def test_a_stale_revision_is_refused(client: TestClient) -> None:
    _put(client, display_name="A").raise_for_status()
    assert _put(client, display_name="B", revision=0).status_code == 409


def test_coordinates_in_the_yaml_win(client: TestClient) -> None:
    p = client.get("/api/v1/sites/lab/profile").json()
    assert p["location_origin"] == "config"
    assert (p["lat"], p["lon"]) == (1, 2)
    assert _put(client, "lab", lat=3, lon=4).status_code == 409
    ok = _put(client, "lab", display_name="Lab", address="Rack 2")  # the rest stays editable
    assert ok.status_code == 200
    assert ok.json()["display_name"] == "Lab"


def test_clearing_the_coordinates_falls_back_to_the_country(client: TestClient) -> None:
    _put(client, lat=44.9, lon=8.9).raise_for_status()
    _put(client, lat=None, lon=None).raise_for_status()
    display_data.forget(runtime_of(client))
    site = client.get("/api/v1/display/summary").json()["map"]["site"]
    assert (site["lat"], site["lon"]) != (44.9, 8.9)
    assert site["lat"] is not None  # DE


def test_the_display_is_refreshed_at_once(client: TestClient) -> None:
    client.get("/api/v1/display/summary")  # cached
    _put(client, lat=44.9, lon=8.9).raise_for_status()
    site = client.get("/api/v1/display/summary").json()["map"]["site"]
    assert (site["lat"], site["lon"]) == (44.9, 8.9)


def test_audit_names_fields_never_values(client: TestClient) -> None:
    _put(client, display_name="Casa", address=ADDRESS, lat=44.4056, lon=8.9463).raise_for_status()
    rt = runtime_of(client)

    async def entries() -> list[AuditEntry]:
        async with rt.sessionmaker() as s:
            q = select(AuditEntry).where(AuditEntry.action == "setting.changed")
            return list(await s.scalars(q))

    found = call(client, entries)
    assert len(found) == 1
    blob = json.dumps(found[0].details)
    assert "Genova" not in blob
    assert "44.4056" not in blob
    assert "Casa" not in blob
    assert found[0].details["changes"][0]["fields"] == ["address", "display_name", "lat", "lon"]


def test_readers_see_but_cannot_change(client: TestClient) -> None:
    _put(client, display_name="Sede").raise_for_status()
    token = client.post("/api/v1/tokens", json={"name": "ro", "scopes": ["read"]}).json()["token"]
    client.cookies.clear()
    ro = {"Authorization": f"Bearer {token}"}
    assert client.get("/api/v1/sites/default/profile", headers=ro).json()["display_name"] == "Sede"
    r = client.put("/api/v1/sites/default/profile", json={"revision": 1}, headers=ro)
    assert r.status_code == 403
    page = client.get("/settings/site", headers=ro).text
    assert "Sede" in page
    assert 'action="/settings/site/profile"' not in page


def test_the_site_page_saves_the_profile(client: TestClient) -> None:
    csrf = client.headers["X-CSRF-Token"]
    page = client.get("/settings/site").text
    assert 'action="/settings/site/profile"' in page
    r = client.post(
        "/settings/site/profile",
        data={
            "csrf_token": csrf,
            "site": "default",
            "revision": "0",
            "display_name": "Sede di Genova",
            "address": ADDRESS,
            "lat": "44,4056",  # a comma, as Italian keyboards type it
            "lon": "8.9463",
        },
        follow_redirects=False,
    )
    assert r.status_code == 303
    p = client.get("/api/v1/sites/default/profile").json()
    assert (p["lat"], p["lon"]) == (44.4056, 8.9463)
    bad = client.post(
        "/settings/site/profile",
        data={"csrf_token": csrf, "site": "default", "revision": "1", "lat": "north", "lon": ""},
    )
    assert bad.status_code == 422
    assert "north" in bad.text  # what was typed comes back, with the error


def test_the_profile_survives_a_restart(make_settings: Callable[..., Settings]) -> None:
    settings = make_settings()
    with TestClient(create_app(settings)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        _put(c, display_name="Sede", lat=10, lon=20).raise_for_status()
    with TestClient(create_app(settings)) as c:
        login(c)
        assert c.get("/api/v1/sites/default/profile").json()["display_name"] == "Sede"


# --- time zone (local time on the live display) ------------------------------------------


def test_a_time_zone_is_saved_and_shown_on_the_display(client: TestClient) -> None:
    assert client.get("/api/v1/sites/default/profile").json()["timezone"] == ""
    _put(client, timezone="Europe/Rome").raise_for_status()
    assert client.get("/api/v1/sites/default/profile").json()["timezone"] == "Europe/Rome"
    summary = client.get("/api/v1/display/summary").json()
    assert summary["timezone"] == "Europe/Rome"
    page = client.get("/display").text
    assert 'data-timezone="Europe/Rome"' in page


@pytest.mark.parametrize("zone", ["Mars/Olympus", "../etc/passwd", "x" * 70])
def test_an_unknown_time_zone_is_refused(client: TestClient, zone: str) -> None:
    assert _put(client, timezone=zone).status_code == 422


def test_without_a_time_zone_the_display_stays_in_utc(client: TestClient) -> None:
    assert client.get("/api/v1/display/summary").json()["timezone"] == "UTC"
    assert 'data-timezone="UTC"' in client.get("/display").text


def test_the_site_page_offers_the_time_zones(client: TestClient) -> None:
    page = client.get("/settings/site").text
    assert '<select name="timezone"' in page
    assert '<option value="Europe/Rome"' in page
    csrf = client.headers["X-CSRF-Token"]
    r = client.post(
        "/settings/site/profile",
        data={"csrf_token": csrf, "site": "default", "revision": "0", "timezone": "Asia/Tokyo"},
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert 'value="Asia/Tokyo" selected' in client.get("/settings/site").text
