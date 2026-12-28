"""API tokens limited to some of their owner's sites (ADR 0062, point 6): a token of an
admin of all sites, limited to one site, is an admin of that site and nothing more; a
site the owner loses leaves the token too; tokens made before keep all their owner's
sites."""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from sqlalchemy import select, update
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.bootstrap import set_user
from teufelsberg.config import Settings
from teufelsberg.db.models import ApiToken, AuditEntry

from .ingest_support import call, runtime_of
from .test_site_access import as_, person, seed, walk


@pytest.fixture
def c(two_sites: Settings) -> Iterator[TestClient]:
    with TestClient(create_app(two_sites), client=("198.51.100.5", 1)) as client:
        yield client


def _token(c: TestClient, sites: list[str] | None, scopes: tuple[str, ...] = ("admin",)) -> str:
    body: dict[str, object] = {"name": "script", "scopes": list(scopes)}
    if sites is not None:
        body["sites"] = sites
    r = c.post("/api/v1/tokens", json=body)
    assert r.status_code == 201, r.text
    assert r.json()["sites"] == sites
    return str(r.json()["token"])


def _bearer(c: TestClient, raw: str) -> TestClient:
    c.cookies.clear()
    c.headers.pop("X-CSRF-Token", None)
    c.headers["Authorization"] = f"Bearer {raw}"
    return c


def test_a_token_limited_to_one_site_sees_nothing_of_another(c: TestClient) -> None:
    ids = seed(c)  # signed in as the admin of all sites
    raw = _token(c, ["north"])
    assert walk(_bearer(c, raw), ids) == []


def test_it_works_on_its_own_site(c: TestClient) -> None:
    ids = seed(c)
    raw = _token(c, ["north"], ("read", "operate"))
    t = _bearer(c, raw)
    assert t.get(f"/api/v1/events/{ids['north_event']}").status_code == 200
    assert t.get(f"/api/v1/events/{ids['event_id']}").status_code == 404
    assert [s["site"] for s in t.get("/api/v1/level").json()] == ["north"]
    assert {e["site"] for e in t.get("/api/v1/events").json()["items"]} == {"north"}
    r = t.post(
        f"/api/v1/events/{ids['north_event']}/dismiss",
        json={"category": "test", "reason": "a test"},
    )
    assert r.status_code == 200, r.text


def test_an_admin_token_limited_to_a_site_is_no_instance_admin(c: TestClient) -> None:
    seed(c)
    t = _bearer(c, _token(c, ["north"]))
    assert t.get("/api/v1/users").status_code == 403
    assert t.get("/api/v1/tokens", params={"all": "1"}).status_code == 403  # not everyone's
    assert t.get("/api/v1/tokens").status_code == 200  # the person's own


def test_without_sites_a_token_keeps_all_its_owners_sites(c: TestClient) -> None:
    ids = seed(c)
    t = _bearer(c, _token(c, None, ("read",)))
    assert t.get(f"/api/v1/events/{ids['event_id']}").status_code == 200
    assert t.get(f"/api/v1/events/{ids['north_event']}").status_code == 200


def test_only_the_persons_own_sites(c: TestClient) -> None:
    seed(c)
    person(c, "pat", "analyst")  # analyst of north only
    pat = as_(c, "pat")
    r = pat.post("/api/v1/tokens", json={"name": "x", "scopes": ["read"], "sites": ["south"]})
    assert r.status_code == 404
    r = pat.post("/api/v1/tokens", json={"name": "x", "scopes": ["read"], "sites": ["nowhere"]})
    assert r.status_code == 404
    r = pat.post("/api/v1/tokens", json={"name": "x", "scopes": ["read"], "sites": []})
    assert r.status_code == 422  # an empty list would reach nothing: say all, or some
    assert _token(pat, ["north"], ("read",))


def test_a_site_the_owner_loses_leaves_the_token(c: TestClient) -> None:
    ids = seed(c)
    person(c, "mo", "viewer")  # viewer of north
    rt = runtime_of(c)
    call(c, lambda: set_user(rt.writer, "mo", "test", role="viewer", site="south"))
    mo = as_(c, "mo")
    raw = _token(mo, ["south"], ("read",))
    assert _bearer(mo, raw).get(f"/api/v1/events/{ids['event_id']}").status_code == 200
    call(c, lambda: set_user(rt.writer, "mo", "test", role="none", site="south"))
    t = _bearer(mo, raw)
    # nothing left: no scope at all, refused before any record is looked up
    assert t.get(f"/api/v1/events/{ids['event_id']}").status_code == 403
    assert t.get(f"/api/v1/events/{ids['north_event']}").status_code == 403  # never widened
    assert t.get("/api/v1/level").status_code == 403


def test_a_token_from_before_has_no_sites(c: TestClient) -> None:
    seed(c)
    _token(c, None, ("read",))
    rt = runtime_of(c)

    async def clear() -> None:
        async with rt.sessionmaker.begin() as s:
            await s.execute(update(ApiToken).values(site_ids=None))

    call(c, clear)
    (item,) = c.get("/api/v1/tokens").json()
    assert item["sites"] is None


def test_the_sites_are_listed_and_audited(c: TestClient) -> None:
    seed(c)
    _token(c, ["north", "south"], ("read",))
    (item,) = c.get("/api/v1/tokens").json()
    assert item["sites"] == ["north", "south"]
    rt = runtime_of(c)

    async def audited() -> list[object]:
        async with rt.sessionmaker() as s:
            rows = await s.scalars(select(AuditEntry).where(AuditEntry.action == "token.created"))
            return [r.details.get("sites") for r in rows]

    assert call(c, audited) == [["north", "south"]]


def test_the_profile_limits_a_token(c: TestClient) -> None:
    seed(c)
    page = c.get("/profile").text
    assert 'name="sites" value="north"' in page
    assert 'name="sites" value="south"' in page
    r = c.post(
        "/profile/tokens",
        data={"name": "north only", "scope:read": "on", "sites": "north"},
        follow_redirects=False,
    )
    assert r.status_code == 201, r.text
    (item,) = [t for t in c.get("/api/v1/tokens").json() if t["name"] == "north only"]
    assert item["sites"] == ["north"]
    assert "north only" in c.get("/profile").text
