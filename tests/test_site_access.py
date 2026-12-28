"""Roles per site (ADR 0062, point 2): everything a person sees and does is limited to
their sites, and another site's pages, records and names answer 404, never 403.

The walk below calls every route of the app as a viewer, an analyst and an admin of one
site, pointed at the other site's records, and checks that nothing of that site comes
back. A route with a path parameter it does not know fails the test, so a new endpoint
cannot be forgotten.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.auth.scopes import (
    Principal,
    api_routes,
    route_any_site,
    route_scope,
    user_access,
)
from teufelsberg.bootstrap import UserError, create_user, set_user
from teufelsberg.config import DeviceIn, InventoryItemSettings, Settings
from teufelsberg.db.models import (
    ActionExecution,
    ActionProposal,
    Actuator,
    AiTriage,
    AuditEntry,
    Campaign,
    CampaignEpisode,
    Display,
    Event,
    User,
)
from teufelsberg.inventory import create_item
from teufelsberg.inventory_api import declare_device

from .conftest import ADMIN_LOGIN, csrf_header, login
from .ingest_support import _process, call, ev, runtime_of

PASSWORD = "a long enough password 1"
NORTH_ACTOR = "203.0.113.9"
SOUTH_ACTOR = "203.0.113.200"
SOUTH_DEVICE = "198.51.100.77"


@pytest.fixture
def c(two_sites: Settings) -> Iterator[TestClient]:
    with TestClient(create_app(two_sites), client=("198.51.100.5", 1)) as client:
        yield client


def _first(c: TestClient, model: Any, **where: Any) -> str:
    async def go() -> str:
        async with runtime_of(c).sessionmaker() as s:
            q = select(model.id).filter_by(**where)
            return str((await s.scalars(q)).first())

    return call(c, go)  # type: ignore[no-any-return]


def seed(c: TestClient) -> dict[str, str]:
    """One record of every kind on each site; the south ones are what must not leak."""
    rt = runtime_of(c)
    now = datetime.now(UTC)
    _process(c, [ev(actor=NORTH_ACTOR)], now, source="northecho")
    _process(c, [ev(actor=SOUTH_ACTOR, type_="southprobe")], now, source="southecho")
    south_id = rt.site_ids["south"]
    north_id = rt.site_ids["north"]
    admin = Principal(
        user_id="test",
        scopes=frozenset({"read", "operate", "admin"}),
        via="session",
        all_sites=frozenset({"read", "operate", "admin"}),
    )
    asset = call(
        c,
        lambda: declare_device(rt, admin, south_id, DeviceIn(name="southbox", ip=SOUTH_DEVICE)),
    )
    call(
        c,
        lambda: declare_device(rt, admin, north_id, DeviceIn(name="northbox", ip="192.0.2.77")),
    )
    item = call(
        c,
        lambda: create_item(
            rt.sessionmaker,
            rt.writer,
            south_id,
            InventoryItemSettings(vendor="southvendor", product="southproduct"),
            "test",
        ),
    ).id
    south_event = _first(c, Event, site_id=south_id)

    async def triage() -> str:
        async with rt.sessionmaker.begin() as s:
            row = AiTriage(
                site_id=south_id,
                first_event_id=south_event,
                event_ids=[south_event],
                trigger="manual",
                status="ok",
                created_at=datetime.now(UTC),
            )
            s.add(row)
            await s.flush()
            return str(row.id)

    triage_id = call(c, triage)
    login(c)
    c.headers.update(csrf_header(c))
    r = c.post(
        "/api/v1/sites/south/exceptions",
        json={
            "source": "southecho",
            "actor": SOUTH_ACTOR,
            "types": ["southprobe"],
            "reason": "a south test",
            "days": 7,
        },
    )
    assert r.status_code == 201, r.text
    for site in ("north", "south"):
        made = c.post(
            "/api/v1/notifications/channels",
            json={
                "name": f"{site}chan",
                "kind": "webhook",
                "url": "https://hooks.example.org/x",
                "sites": [site],
                "credentials": {"secret": "a webhook secret of some length"},
            },
        )
        assert made.status_code == 201, made.text

    async def screens() -> None:
        async with rt.sessionmaker.begin() as s:
            for site, site_id in (("north", north_id), ("south", south_id)):
                s.add(
                    Display(
                        site_id=site_id,
                        name=f"{site}screen",
                        token_hash=site * 8,
                        created_by="test",
                    )
                )

    call(c, screens)

    async def campaign() -> str:
        async with rt.sessionmaker.begin() as s:
            at = datetime.now(UTC)
            south = rt.site_ids["south"]
            row = Campaign(site_id=south, founder=south_event, first_seen_at=at, last_seen_at=at)
            s.add(row)
            await s.flush()
            s.add(CampaignEpisode(ref=south_event, campaign_id=row.id, site_id=south))
            return row.id

    south_campaign = call(c, campaign)
    south_case = c.post(
        "/api/v1/cases",
        json={"site": "south", "title": "southcase", "episode": south_event},
    )
    assert south_case.status_code == 201, south_case.text
    south_case_id = south_case.json()["id"]

    async def proposal() -> str:
        async with rt.sessionmaker.begin() as s:
            row = ActionProposal(
                case_id=south_case_id,
                site_id=rt.site_ids["south"],
                response_id="r",
                episode=south_event,
                action="block_address",
                reason="southproposal",
                state="proposed",
                expires_at=datetime.now(UTC) + timedelta(hours=1),
            )
            s.add(row)
            await s.flush()
            return row.id

    south_proposal = call(c, proposal)

    async def execution(proposal_id: str) -> str:
        async with rt.sessionmaker.begin() as s:
            row = ActionExecution(
                site_id=rt.site_ids["south"],
                case_id=south_case_id,
                proposal_id=proposal_id,
                action="block_address",
                scope="ip",
                actuator="southact",
                duration_s=3600,
                state="succeeded",
                undo_at=datetime.now(UTC) + timedelta(hours=1),
            )
            s.add(row)
            s.add(Actuator(site_id=rt.site_ids["south"], name="southact", plugin="absent"))
            await s.flush()
            return row.id

    async def reload() -> None:
        await rt.actuators.load()

    south_execution = call(c, lambda: execution(south_proposal))
    call(c, reload)

    return {
        "proposal_id": south_proposal,
        "case_id": south_case_id,
        "campaign_id": south_campaign,
        "execution_id": south_execution,
        "site": "south",
        "event_id": south_event,
        "north_event": _first(c, Event, site_id=north_id),
        "asset_id": asset,
        "item_id": item,
        "name": "southecho",
        "triage_id": triage_id,
        "exception_id": r.json()["id"],
        "token_id": "x",
        "key_id": "x",
        "option": "x",
        "field": "secret",
    }


def person(
    c: TestClient, login_: str, role: str, site: str | None = "north", identity: bool = False
) -> None:
    rt = runtime_of(c)
    call(c, lambda: create_user(rt.writer, login_, PASSWORD, role, identity, "test", site=site))


def as_(c: TestClient, login_: str) -> TestClient:
    c.cookies.clear()
    c.headers.pop("X-CSRF-Token", None)
    assert login(c, login_, PASSWORD) == 303
    c.headers.update(csrf_header(c))
    return c


# Path parameters the walk knows, and what it puts in them; a new one fails the test.
KNOWN_PARAMS = {
    "site",
    "event_id",
    "asset_id",
    "item_id",
    "name",
    "triage_id",
    "exception_id",
    "guide_id",
    "rest",
    "token_id",
    "key_id",
    "option",
    "provider",
    "role",
    "field",
    "user_id",
    "case_id",
    "campaign_id",
    "proposal_id",
    "execution_id",
    "action",
    "kind",
}
# Routes that answer by redirecting, wherever they are pointed, and the person's own
# account, which is no site's data.
REDIRECTS = {
    "/sources",
    "/sources/{rest:path}",
    "/logout",
    "/profile/sessions",
    "/profile/sso/link",
    "/profile/sso/unlink",
}
# Routes outside site data: they may answer 200 to anyone who reads.
NOT_SITE_DATA = {
    "/api/v1/plugins",
    "/api/v1/ai/presets",
    "/api/v1/guides",
    "/api/v1/settings/digest",
    "/api/v1/tls/certificate",
    "/settings",
}


def _url(path: str, ids: dict[str, str]) -> str:
    def fill(m: re.Match[str]) -> str:
        param = m.group(1).split(":")[0]
        assert param in KNOWN_PARAMS, f"the site walk does not know {{{param}}} in {path}"
        if param == "name" and "display" in path:
            return "southscreen"
        if param == "name" and "notifications" in path:
            return "southchan"
        if param == "name" and "actuators" in path:
            return "southact"
        return {
            "guide_id": "level-4",
            "rest": "x",
            "option": "x",
            "provider": "x",
            "action": "block_address",
            "kind": "early_warning",
        }.get(param, ids.get(param, "x"))

    return re.sub(r"\{([^}]+)\}", fill, path) + "?site=south"


def markers(ids: dict[str, str]) -> list[str]:
    return [
        "south",
        SOUTH_ACTOR,
        SOUTH_DEVICE,
        ids["event_id"],
        ids["asset_id"],
        ids["item_id"],
        ids["triage_id"],
        ids["exception_id"],
        "southchan",
        "southscreen",
        "southcase",
        ids["case_id"],
        ids["campaign_id"],
        "southproposal",
        "southact",
        ids["execution_id"],
    ]


def walk(c: TestClient, ids: dict[str, str]) -> list[str]:
    """Every route as the signed-in person, pointed at the south site: what leaked."""
    leaks: list[str] = []
    found = markers(ids)
    for path, route in api_routes(c.app):
        scope = route_scope(route)
        if scope is None or path in REDIRECTS or "/ingest/" in path:
            continue
        for method in sorted(route.methods - {"HEAD"}):
            url = _url(path, ids)
            body: dict[str, Any] = {"reason": "a reason", "category": "test"}
            r = c.request(method, url, json=body, follow_redirects=False)
            where = f"{method} {path} -> {r.status_code}"
            if r.status_code >= 500:
                leaks.append(f"{where}: server error")
            elif r.status_code == 422:
                continue  # the request was refused before anything was read
            elif scope == "admin" and not route_any_site(route) and r.status_code != 403:
                leaks.append(f"{where}: an admin of one site reached an instance setting")
            elif 300 <= r.status_code < 400:
                leaks.append(f"{where}: acted, then redirected")
            elif r.status_code == 200 and path not in NOT_SITE_DATA:
                text = r.text
                hit = [m for m in found if m in text]
                if hit:
                    leaks.append(f"{where}: shows {hit}")
    return leaks


@pytest.mark.parametrize(
    ("role", "identity"), [("viewer", False), ("analyst", True), ("admin", False)]
)
def test_a_person_of_one_site_sees_nothing_of_another(
    c: TestClient, role: str, identity: bool
) -> None:
    ids = seed(c)
    person(c, "pat", role, identity=identity)
    assert walk(as_(c, "pat"), ids) == []


def test_the_walk_would_see_a_leak(c: TestClient) -> None:
    """The control: an admin of all sites, walked the same way, does see the south site."""
    ids = seed(c)
    person(c, "allie", "viewer", site=None)
    leaks = walk(as_(c, "allie"), ids)
    assert any(ids["event_id"] in leak or "south" in leak for leak in leaks)
    assert any("/api/v1/events/{event_id}" in leak for leak in leaks)


def test_another_sites_records_are_not_found(c: TestClient) -> None:
    ids = seed(c)
    person(c, "pat", "analyst")
    pat = as_(c, "pat")
    assert pat.get(f"/api/v1/events/{ids['event_id']}").status_code == 404
    assert pat.get(f"/events/{ids['event_id']}").status_code == 404
    assert pat.get("/api/v1/events?site=south").status_code == 404
    assert pat.get("/?site=south").status_code == 404
    r = pat.post(
        f"/api/v1/events/{ids['event_id']}/dismiss",
        json={"category": "test", "reason": "a test"},
    )
    assert r.status_code == 404
    # their own site works as their role says
    assert pat.get(f"/api/v1/events/{ids['north_event']}").status_code == 200
    r = pat.post(
        f"/api/v1/events/{ids['north_event']}/dismiss",
        json={"category": "test", "reason": "a test"},
    )
    assert r.status_code == 200, r.text
    listed = pat.get("/api/v1/events").json()["items"]
    assert {e["site"] for e in listed} == {"north"}
    assert [s["site"] for s in pat.get("/api/v1/level").json()] == ["north"]


def test_a_viewer_of_one_site_and_analyst_of_another(c: TestClient) -> None:
    ids = seed(c)
    person(c, "mo", "viewer")
    rt = runtime_of(c)
    call(c, lambda: set_user(rt.writer, "mo", "test", role="analyst", site="south"))
    mo = as_(c, "mo")
    r = mo.post(
        f"/api/v1/events/{ids['north_event']}/dismiss",
        json={"category": "test", "reason": "a test"},
    )
    assert r.status_code == 403  # a site they read: refused, not hidden
    r = mo.post(
        f"/api/v1/events/{ids['event_id']}/dismiss",
        json={"category": "test", "reason": "a test"},
    )
    assert r.status_code == 200, r.text
    page = mo.get(f"/events/{ids['north_event']}").text
    assert f'action="/events/{ids["north_event"]}/dismiss"' not in page


def test_an_admin_of_one_site_does_not_reach_instance_settings(c: TestClient) -> None:
    seed(c)
    person(c, "ada", "admin")
    ada = as_(c, "ada")
    assert ada.get("/settings/retention").status_code == 403
    assert ada.get("/api/v1/tokens?all=1").status_code == 403
    assert ada.get("/metrics").status_code == 403
    status = ada.get("/api/v1/status").json()
    assert [s["name"] for s in status["sites"]] == ["north"]
    assert status["chains"] == {}


def test_a_token_is_held_to_its_owners_sites(c: TestClient) -> None:
    ids = seed(c)  # signed in as the admin of all sites
    made = c.post("/api/v1/tokens", json={"name": "t", "scopes": ["read"]}).json()["token"]
    rt = runtime_of(c)
    person(c, "tim", "admin", site=None)  # another admin, so the first can be demoted
    call(c, lambda: set_user(rt.writer, ADMIN_LOGIN, "test", role="none"))
    call(c, lambda: set_user(rt.writer, ADMIN_LOGIN, "test", role="viewer", site="north"))
    c.cookies.clear()
    c.headers.pop("X-CSRF-Token", None)
    bearer = {"Authorization": f"Bearer {made}"}
    assert c.get(f"/api/v1/events/{ids['event_id']}", headers=bearer).status_code == 404
    assert c.get(f"/api/v1/events/{ids['north_event']}", headers=bearer).status_code == 200


def test_site_roles_are_changed_and_audited(c: TestClient) -> None:
    rt = runtime_of(c)
    person(c, "sam", "viewer")
    call(c, lambda: set_user(rt.writer, "sam", "test", role="analyst", site="south"))
    call(c, lambda: set_user(rt.writer, "sam", "test", role="none", site="north"))
    with pytest.raises(UserError, match="no such site"):
        call(c, lambda: set_user(rt.writer, "sam", "test", role="viewer", site="west"))
    with pytest.raises(UserError, match="give the role"):
        call(c, lambda: set_user(rt.writer, "sam", "test", site="south"))

    async def check() -> None:
        async with rt.sessionmaker() as s:
            user = (await s.scalars(select(User).where(User.login == "sam"))).one()
            assert user.role is None
            rows = (
                await s.scalars(select(AuditEntry).where(AuditEntry.action == "user.changed"))
            ).all()
        assert [r.details["to"]["sites"] for r in rows] == [
            {"north": "viewer", "south": "analyst"},
            {"south": "analyst"},
        ]

    call(c, check)


def test_access_is_the_higher_role_and_a_site_admin_is_not_an_instance_admin() -> None:
    user = User(role="viewer", identity=True)
    access = user_access(user, {"s1": "analyst", "s2": "viewer", "s3": "admin"})
    assert access.all_sites == {"read", "display"}
    assert access.site_scopes["s1"] == {"operate"}
    assert "s2" not in access.site_scopes  # nothing beyond the role on all sites
    assert "admin" in access.site_scopes["s3"]  # that site's settings (ADR 0062, point 3)
    assert "admin" not in access.all_sites  # not the instance's
    assert "identity" in access.scopes
    nobody = user_access(User(role=None, identity=True), {})
    assert nobody.scopes == frozenset()


# --- an admin of one site (ADR 0062, point 3) ---------------------------------------------


def test_an_admin_of_one_site_manages_that_sites_settings(c: TestClient) -> None:
    ids = seed(c)
    person(c, "ada", "admin")
    ada = as_(c, "ada")
    # sources
    made = ada.post("/api/v1/sources", json={"name": "northtwo", "plugin": "echo", "site": "north"})
    assert made.status_code == 201, made.text
    south = ada.post(
        "/api/v1/sources", json={"name": "southtwo", "plugin": "echo", "site": "south"}
    )
    assert south.status_code == 404
    assert ada.delete("/api/v1/sources/southecho").status_code == 404
    assert ada.delete("/api/v1/sources/northtwo").status_code == 204
    # devices and products
    assert (
        ada.post("/api/v1/assets?site=north", json={"name": "nas", "ip": "192.0.2.9"}).status_code
        == 201
    )
    assert (
        ada.post(
            "/api/v1/assets?site=south", json={"name": "nas", "ip": "198.51.100.9"}
        ).status_code
        == 404
    )
    assert ada.delete(f"/api/v1/inventory/{ids['item_id']}").status_code == 404
    # notifications: only the channels of their sites
    assert [ch["name"] for ch in ada.get("/api/v1/notifications/channels").json()] == ["northchan"]
    assert ada.get("/api/v1/notifications/channels/southchan").status_code == 404
    for sites in ([], ["south"], ["north", "south"]):
        r = ada.post(
            "/api/v1/notifications/channels",
            json={"name": "x", "kind": "webhook", "url": "https://h.example.org/", "sites": sites},
        )
        assert r.status_code in (403, 404), sites
    # displays
    assert [d["name"] for d in ada.get("/api/v1/displays").json()] == ["northscreen"]
    assert ada.patch("/api/v1/displays/southscreen", json={"picture": "polar"}).status_code == 404
    assert ada.patch("/api/v1/displays/northscreen", json={"picture": "polar"}).status_code == 200
    # the site's own settings
    contacts = {"contacts": [], "revision": 0}
    assert ada.put("/api/v1/sites/north/contacts", json=contacts).status_code == 200
    assert ada.put("/api/v1/sites/south/contacts", json=contacts).status_code == 404


def test_an_admin_of_one_site_does_not_reach_instance_settings_but_sees_its_own(
    c: TestClient,
) -> None:
    seed(c)
    person(c, "ada", "admin")
    ada = as_(c, "ada")
    for path in ("/settings/ai", "/settings/retention", "/api/v1/tokens?all=1", "/api/v1/settings"):
        assert ada.get(path).status_code == 403, path
    assert (
        ada.put(
            "/api/v1/settings/digest", json={"weekday": "monday", "hour": 8, "revision": 0}
        ).status_code
        == 403
    )
    page = ada.get("/settings").text
    assert 'href="/settings/displays"' in page
    assert 'href="/settings/notifications"' in page
    assert 'href="/settings/ai"' not in page
    assert ada.get("/settings/displays").status_code == 200
    notifications = ada.get("/settings/notifications").text
    assert "northchan" in notifications
    assert "southchan" not in notifications
    assert 'action="/settings/notifications/digest"' not in notifications


def test_admin_of_one_site_and_viewer_of_another(c: TestClient) -> None:
    seed(c)
    person(c, "mo", "admin")
    rt = runtime_of(c)
    call(c, lambda: set_user(rt.writer, "mo", "test", role="viewer", site="south"))
    mo = as_(c, "mo")
    # a site they read: refused, not hidden
    assert mo.delete("/api/v1/sources/southecho").status_code == 403
    assert mo.post("/api/v1/sources/northecho/fetch").status_code in (202, 409)
    north = mo.get("/settings/sources/northecho").text
    south = mo.get("/settings/sources/southecho").text
    assert 'action="/settings/sources/northecho/' in north
    assert 'action="/settings/sources/southecho/' not in south
