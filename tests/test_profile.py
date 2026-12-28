"""Your profile (ADR 0062): roles to read, your password, your other sessions, your own
API tokens, for everyone signed in."""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import AuditEntry
from teufelsberg.me_api import MAX_WRONG

from .conftest import csrf_header, login
from .ingest_support import call, runtime_of
from .test_site_access import PASSWORD, as_, person, seed

NEW = "a brand new password 3"


@pytest.fixture
def c(two_sites: Settings) -> Iterator[TestClient]:
    with TestClient(create_app(two_sites), client=("198.51.100.5", 1)) as client:
        yield client


def _jar(c: TestClient) -> dict[str, str]:
    return dict(c.cookies)


def _use(c: TestClient, jar: dict[str, str]) -> TestClient:
    c.cookies.clear()
    for k, v in jar.items():
        c.cookies.set(k, v)
    c.headers.pop("X-CSRF-Token", None)
    c.headers.update(csrf_header(c))
    return c


def _actions(c: TestClient) -> list[str]:
    rt = runtime_of(c)

    async def go() -> list[str]:
        async with rt.sessionmaker() as s:
            return [r.action for r in (await s.scalars(select(AuditEntry))).all()]

    return call(c, go)  # type: ignore[no-any-return]


def test_the_profile_shows_who_you_are(c: TestClient) -> None:
    seed(c)
    person(c, "vic", "viewer")
    vic = as_(c, "vic")
    me = vic.get("/api/v1/me").json()
    assert me["login"] == "vic"
    assert me["sites"] == {"north": "viewer"}
    assert me["scopes"] == ["read"]
    page = vic.get("/profile")
    assert page.status_code == 200
    assert "Viewer on north" in page.text
    assert 'href="/profile"' in vic.get("/").text
    # a viewer may only make read tokens
    assert 'name="scope:read"' in page.text
    assert 'name="scope:operate"' not in page.text


def test_changing_your_password_keeps_this_session_and_ends_the_others(c: TestClient) -> None:
    person(c, "pat", "analyst", site=None)
    other = _jar(as_(c, "pat"))
    here = _jar(as_(c, "pat"))
    assert _use(c, here).get("/api/v1/me").json()["other_sessions"] == 1
    wrong = c.post(
        "/profile/password",
        data={"current": "not it at all 0", "password": NEW, "password_again": NEW},
    )
    assert wrong.status_code == 403
    assert "not right" in wrong.text
    mismatch = c.post(
        "/profile/password",
        data={"current": PASSWORD, "password": NEW, "password_again": NEW + "x"},
    )
    assert mismatch.status_code == 422
    done = c.post(
        "/profile/password",
        data={"current": PASSWORD, "password": NEW, "password_again": NEW},
        follow_redirects=False,
    )
    assert done.status_code == 303
    assert c.get("/api/v1/me").status_code == 200  # this session stays
    c.cookies.clear()
    for k, v in other.items():
        c.cookies.set(k, v)
    assert c.get("/api/v1/me").status_code == 401  # the other one ended
    assert login(c, "pat", NEW) == 303
    assert "user.password_changed" in _actions(c)


def test_too_many_wrong_current_passwords_sign_you_out(c: TestClient) -> None:
    person(c, "pat", "viewer", site=None)
    pat = as_(c, "pat")
    for _ in range(MAX_WRONG - 1):
        r = pat.put("/api/v1/me/password", json={"current": "wrong one here", "password": NEW})
        assert r.status_code == 403
    r = pat.put("/api/v1/me/password", json={"current": "wrong one here", "password": NEW})
    assert r.status_code == 401
    assert pat.get("/api/v1/me").status_code == 401


def test_sign_out_everywhere_else(c: TestClient) -> None:
    person(c, "pat", "viewer", site=None)
    other = _jar(as_(c, "pat"))
    here = _jar(as_(c, "pat"))
    _use(c, here)
    assert c.post("/api/v1/me/sessions/end-others").json() == {"ended": 1}
    assert c.get("/api/v1/me").status_code == 200
    c.cookies.clear()
    for k, v in other.items():
        c.cookies.set(k, v)
    assert c.get("/api/v1/me").status_code == 401


def _bearer(c: TestClient, raw: str) -> TestClient:
    c.cookies.clear()
    c.headers.pop("X-CSRF-Token", None)
    c.headers["Authorization"] = f"Bearer {raw}"
    return c


def _admin(c: TestClient) -> TestClient:
    c.headers.pop("Authorization", None)
    c.cookies.clear()
    c.headers.pop("X-CSRF-Token", None)
    assert login(c) == 303
    c.headers.update(csrf_header(c))
    return c


def test_everyone_makes_their_own_tokens_within_what_they_hold(c: TestClient) -> None:
    ids = seed(c)
    person(c, "ann", "analyst")
    ann = as_(c, "ann")
    assert ann.post("/api/v1/tokens", json={"name": "t", "scopes": ["admin"]}).status_code == 403
    made = ann.post("/api/v1/tokens", json={"name": "script", "scopes": ["read", "operate"]})
    assert made.status_code == 201, made.text
    raw = made.json()["token"]
    assert [t["name"] for t in ann.get("/api/v1/tokens").json()] == ["script"]
    assert ann.get("/api/v1/tokens?all=1").status_code == 403
    tok = _bearer(c, raw)
    # the token keeps to ann's sites
    assert tok.get(f"/api/v1/events/{ids['north_event']}").status_code == 200
    assert tok.get(f"/api/v1/events/{ids['event_id']}").status_code == 404
    # a token cannot change the account
    r = tok.put("/api/v1/me/password", json={"current": PASSWORD, "password": NEW})
    assert r.status_code == 403
    # the admin of all sites sees every token and may revoke it; others' are not found
    admin = _admin(c)
    everyone = admin.get("/api/v1/tokens?all=1").json()
    assert {t["owner"] for t in everyone} == {"ann"}
    mine = admin.post("/api/v1/tokens", json={"name": "a", "scopes": ["read"]}).json()
    assert admin.delete(f"/api/v1/tokens/{everyone[0]['id']}").status_code == 204
    assert _bearer(c, raw).get("/api/v1/level").status_code == 401
    c.headers.pop("Authorization", None)
    ann = as_(c, "ann")
    assert ann.delete(f"/api/v1/tokens/{mine['id']}").status_code == 404


def test_the_page_creates_shows_once_and_revokes_a_token(c: TestClient) -> None:
    person(c, "ann", "analyst", site=None)
    ann = as_(c, "ann")
    empty = ann.post("/profile/tokens", data={"name": ""})
    assert empty.status_code == 422
    made = ann.post("/profile/tokens", data={"name": "backup", "scope:read": "on"})
    assert made.status_code == 201
    token = next(t for t in ann.get("/api/v1/tokens").json() if t["name"] == "backup")
    assert "shows it only once" in made.text
    page = ann.get("/profile").text
    assert "shows it only once" not in page
    assert f"/profile/tokens/{token['id']}/revoke" in page
    revoked = ann.post(f"/profile/tokens/{token['id']}/revoke", follow_redirects=False)
    assert revoked.status_code == 303
    assert ann.get("/api/v1/tokens").json()[0]["revoked_at"] is not None
