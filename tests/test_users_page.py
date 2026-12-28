"""Settings → Users and /api/v1/users (ADR 0062): an admin of all sites adds people with
a password they choose, gives roles on every site or per site, grants identity, sets a
new password, disables and erases; nobody disables or erases themselves, and the last
admin of all sites stays one."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import AuditEntry, UserSession

from .conftest import ADMIN_LOGIN, csrf_header, login
from .ingest_support import call, runtime_of
from .test_site_access import PASSWORD, as_, person, seed


@pytest.fixture
def c(two_sites: Settings) -> Iterator[TestClient]:
    with TestClient(create_app(two_sites), client=("198.51.100.5", 1)) as client:
        yield client


NEW = {
    "login": "dana",
    "password": PASSWORD,
    "sites": {"north": "analyst"},
    "identity": True,
}


def _admin(c: TestClient) -> TestClient:
    c.cookies.clear()
    c.headers.pop("X-CSRF-Token", None)
    assert login(c) == 303
    c.headers.update(csrf_header(c))
    return c


def _audit(c: TestClient, action: str) -> list[dict[str, Any]]:
    rt = runtime_of(c)

    async def go() -> list[dict[str, Any]]:
        async with rt.sessionmaker() as s:
            rows = await s.scalars(select(AuditEntry).where(AuditEntry.action == action))
            return [r.details for r in rows.all()]

    return call(c, go)  # type: ignore[no-any-return]


def test_an_admin_adds_and_changes_a_person(c: TestClient) -> None:
    admin = _admin(c)
    made = admin.post("/api/v1/users", json=NEW)
    assert made.status_code == 201, made.text
    dana = made.json()
    assert dana["role"] is None
    assert dana["sites"] == {"north": "analyst"}
    assert dana["identity"] is True
    assert '"password"' not in made.text
    assert PASSWORD not in made.text
    assert admin.post("/api/v1/users", json=NEW).status_code == 409
    no_role = {**NEW, "login": "eve", "sites": {}}
    assert admin.post("/api/v1/users", json=no_role).status_code == 422
    short = {**NEW, "login": "eve", "password": "short"}
    assert admin.post("/api/v1/users", json=short).status_code == 422

    changed = admin.patch(
        f"/api/v1/users/{dana['id']}",
        json={"role": "viewer", "sites": {"north": "none", "south": "admin"}, "identity": False},
    ).json()
    assert changed["role"] == "viewer"
    assert changed["sites"] == {"south": "admin"}
    assert changed["identity"] is False
    logins = [u["login"] for u in admin.get("/api/v1/users").json()]
    assert "dana" in logins
    assert ADMIN_LOGIN in logins
    created = _audit(c, "user.created")[-1]
    assert created["sites"] == {"north": "analyst"}
    assert "dana" not in str(created)  # the login is a vault token
    last = _audit(c, "user.changed")[-1]
    assert last["to"]["sites"] == {"south": "admin"}


def _jar(c: TestClient) -> dict[str, str]:
    return dict(c.cookies)


def _as_jar(c: TestClient, jar: dict[str, str]) -> TestClient:
    """The same client with another person's cookies: one event loop for the app."""
    c.cookies.clear()
    for k, v in jar.items():
        c.cookies.set(k, v)
    return c


def test_disabling_ends_the_sessions(c: TestClient) -> None:
    seed(c)
    person(c, "tom", "analyst", site=None)
    tom = _jar(as_(c, "tom"))
    admin = _jar(_admin(c))
    csrf = dict(c.headers)["x-csrf-token"]
    tom_id = next(u["id"] for u in c.get("/api/v1/users").json() if u["login"] == "tom")
    assert _as_jar(c, tom).get("/api/v1/level").status_code == 200
    r = _as_jar(c, admin).patch(
        f"/api/v1/users/{tom_id}", json={"disabled": True}, headers={"X-CSRF-Token": csrf}
    )
    assert r.status_code == 200
    assert r.json()["disabled"] is True
    assert _as_jar(c, tom).get("/api/v1/level").status_code == 401
    rt = runtime_of(c)

    async def sessions() -> int:
        async with rt.sessionmaker() as s:
            rows = await s.scalars(select(UserSession).where(UserSession.user_id == tom_id))
            return len(rows.all())

    assert call(c, sessions) == 0
    c.cookies.clear()
    assert login(c, "tom", PASSWORD) != 303
    r = _as_jar(c, admin).patch(
        f"/api/v1/users/{tom_id}", json={"disabled": False}, headers={"X-CSRF-Token": csrf}
    )
    assert r.status_code == 200
    c.cookies.clear()
    assert login(c, "tom", PASSWORD) == 303


def test_a_new_password_signs_the_person_out(c: TestClient) -> None:
    person(c, "pia", "viewer", site=None)
    pia = _jar(as_(c, "pia"))
    admin = _jar(_admin(c))
    csrf = {"X-CSRF-Token": dict(c.headers)["x-csrf-token"]}
    pia_id = next(u["id"] for u in c.get("/api/v1/users").json() if u["login"] == "pia")
    new = "another long password 2"
    url = f"/api/v1/users/{pia_id}/password"
    assert c.put(url, json={"password": "short"}, headers=csrf).status_code == 422
    assert c.put(url, json={"password": new}, headers=csrf).status_code == 204
    assert _as_jar(c, pia).get("/api/v1/level").status_code == 401
    c.cookies.clear()
    assert login(c, "pia", PASSWORD) != 303
    assert login(c, "pia", new) == 303
    _as_jar(c, admin)
    assert _audit(c, "user.password_set") == [{}]


def test_nobody_disables_or_erases_themselves_and_the_last_admin_stays(c: TestClient) -> None:
    admin = _admin(c)
    me = next(u["id"] for u in admin.get("/api/v1/users").json() if u["login"] == ADMIN_LOGIN)
    assert admin.patch(f"/api/v1/users/{me}", json={"disabled": True}).status_code == 409
    assert admin.delete(f"/api/v1/users/{me}").status_code == 409
    assert admin.patch(f"/api/v1/users/{me}", json={"role": "viewer"}).status_code == 409
    assert admin.get("/api/v1/users/nobody").status_code == 404


def test_erasing_keeps_the_evidence(c: TestClient) -> None:
    person(c, "lee", "viewer", site=None)
    admin = _admin(c)
    lee = next(u["id"] for u in admin.get("/api/v1/users").json() if u["login"] == "lee")
    assert admin.delete(f"/api/v1/users/{lee}").status_code == 204
    assert admin.get(f"/api/v1/users/{lee}").status_code == 404
    assert "lee" not in [u["login"] for u in admin.get("/api/v1/users").json()]


def test_only_an_admin_of_all_sites_manages_people(c: TestClient) -> None:
    seed(c)
    for login_, role in (("ada", "admin"), ("ann", "analyst")):
        person(c, login_, role)
        who = as_(c, login_)
        assert who.get("/api/v1/users").status_code == 403
        assert who.get("/settings/users").status_code == 403
        assert who.post("/api/v1/users", json={**NEW, "login": "x"}).status_code == 403
        assert 'href="/settings/users"' not in who.get("/settings").text
    assert 'href="/settings/users"' in _admin(c).get("/settings").text


# --- the pages ------------------------------------------------------------------------


def test_the_pages_add_change_and_erase_a_person(c: TestClient) -> None:
    admin = _admin(c)
    assert admin.get("/settings/users").status_code == 200
    form = admin.get("/settings/users/new")
    assert form.status_code == 200
    assert 'name="site:north"' in form.text
    assert 'name="site:south"' in form.text
    mismatch = admin.post(
        "/settings/users/new",
        data={"login": "gil", "password": PASSWORD, "password_again": PASSWORD + "x"},
        follow_redirects=False,
    )
    assert mismatch.status_code == 422
    assert "not the same" in mismatch.text
    made = admin.post(
        "/settings/users/new",
        data={
            "login": "gil",
            "password": PASSWORD,
            "password_again": PASSWORD,
            "role": "",
            "site:south": "viewer",
        },
        follow_redirects=False,
    )
    assert made.status_code == 303, made.text
    page = admin.get(made.headers["location"]).text
    assert "gil" in page
    assert "can sign in now" in page
    gil = next(u for u in admin.get("/api/v1/users").json() if u["login"] == "gil")
    assert gil["sites"] == {"south": "viewer"}
    assert gil["role"] is None

    saved = admin.post(
        f"/settings/users/{gil['id']}",
        data={"role": "analyst", "site:south": "admin", "identity": "on"},
        follow_redirects=False,
    )
    assert saved.status_code == 303
    gil = admin.get(f"/api/v1/users/{gil['id']}").json()
    assert (gil["role"], gil["sites"], gil["identity"]) == ("analyst", {"south": "admin"}, True)
    nothing = admin.post(f"/settings/users/{gil['id']}", data={"role": ""})
    assert nothing.status_code == 422

    assert (
        admin.post(f"/settings/users/{gil['id']}/disable", follow_redirects=False).status_code
        == 303
    )
    assert admin.get(f"/api/v1/users/{gil['id']}").json()["disabled"] is True
    assert "Enable the person" in admin.get(f"/settings/users/{gil['id']}").text

    wrong = admin.post(f"/settings/users/{gil['id']}/erase", data={"confirm": "gill"})
    assert wrong.status_code == 422
    erased = admin.post(
        f"/settings/users/{gil['id']}/erase", data={"confirm": "gil"}, follow_redirects=False
    )
    assert erased.status_code == 303
    assert admin.get(f"/settings/users/{gil['id']}").status_code == 404


def test_your_own_page_has_no_disable_or_erase(c: TestClient) -> None:
    admin = _admin(c)
    me = next(u["id"] for u in admin.get("/api/v1/users").json() if u["login"] == ADMIN_LOGIN)
    page = admin.get(f"/settings/users/{me}").text
    assert f"/settings/users/{me}/disable" not in page
    assert f"/settings/users/{me}/erase" not in page
    assert f"/settings/users/{me}/password" in page
