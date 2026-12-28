"""Sign-in with a password off, and emergency (break-glass) accounts (ADR 0063, point 4).
On by default: nothing changes for anyone until an admin turns it off."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator

import pytest
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.auth import totp
from teufelsberg.config import Settings
from teufelsberg.db.models import AuditEntry, UserSession
from teufelsberg.settings_store import SettingsStore

from .conftest import ADMIN_LOGIN, ADMIN_PASSWORD, csrf_header, login
from .ingest_support import call, runtime_of
from .test_second_factor import _code, _enrol, _password
from .test_site_access import PASSWORD, as_, person
from .test_sso import FakeProvider, _settings


@pytest.fixture
def fake() -> FakeProvider:
    return FakeProvider()


@pytest.fixture
def c(make_settings: Callable[..., Settings], fake: FakeProvider) -> Iterator[TestClient]:
    with TestClient(
        create_app(_settings(make_settings, label="Acme ID")), client=("198.51.100.5", 1)
    ) as client:
        runtime_of(client).sso.transport = fake.transport()
        yield client


def _admin(c: TestClient) -> TestClient:
    c.cookies.clear()
    c.headers.pop("X-CSRF-Token", None)
    assert login(c) == 303
    c.headers.update(csrf_header(c))
    return c


def _me(c: TestClient) -> str:
    return str(c.get("/api/v1/me").json()["id"])


def _access(c: TestClient) -> dict[str, object]:
    return dict(c.get("/api/v1/settings/access").json()["local_sign_in"])


def _turn(c: TestClient, on: bool) -> int:
    revision = _access(c)["revision"]
    r = c.put("/api/v1/settings/access/local-sign-in", json={"on": on, "revision": revision})
    return int(r.status_code)


def _actions(c: TestClient) -> list[str]:
    rt = runtime_of(c)

    async def go() -> list[str]:
        async with rt.sessionmaker() as s:
            return [r.action for r in (await s.scalars(select(AuditEntry))).all()]

    return call(c, go)  # type: ignore[no-any-return]


def _emergency_admin(c: TestClient) -> tuple[str, str]:
    """The admin enrols a second factor and becomes an emergency account."""
    admin = _admin(c)
    secret, _codes = _enrol(admin)
    me = _me(admin)
    assert admin.patch(f"/api/v1/users/{me}", json={"break_glass": True}).status_code == 200
    return me, secret


def test_on_by_default_nothing_changes(c: TestClient) -> None:
    assert _access(_admin(c)) == {"on": True, "origin": "default", "revision": 0}
    page = c.get("/login").text
    assert 'name="password"' in page
    assert "Sign in with Acme ID" in page
    assert _password(c, ADMIN_LOGIN, ADMIN_PASSWORD) == "/"


def test_it_turns_off_only_with_sso_and_a_usable_emergency_account(c: TestClient) -> None:
    admin = _admin(c)
    problems = admin.get("/api/v1/settings/access/local-sign-in/problems").json()["problems"]
    assert len(problems) == 1
    assert "emergency account" in problems[0]
    assert _turn(admin, False) == 409
    person(c, "vic", "viewer", site=None)
    vic = _admin(c).get("/api/v1/users").json()
    vic_id = next(u["id"] for u in vic if u["login"] == "vic")
    # only an admin of every site can be one
    assert _admin(c).patch(f"/api/v1/users/{vic_id}", json={"break_glass": True}).status_code == 422
    # an admin without a second factor is not usable yet
    admin = _admin(c)
    me = _me(admin)
    assert admin.patch(f"/api/v1/users/{me}", json={"break_glass": True}).status_code == 200
    assert _turn(admin, False) == 409
    admin.patch(f"/api/v1/users/{me}", json={"break_glass": False})
    _emergency_admin(c)
    assert "Turn sign-in with a password off" in c.get("/settings/access").text


def test_turning_off_ends_other_password_sessions_and_keeps_emergency_ones(
    c: TestClient,
) -> None:
    person(c, "vic", "viewer", site=None)
    vic = dict(as_(c, "vic").cookies)
    _emergency_admin(c)
    admin = dict(c.cookies)
    csrf = {"X-CSRF-Token": c.headers["X-CSRF-Token"]}
    assert _turn(c, False) == 200
    assert "auth.local_sign_in_changed" in _actions(c)
    c.cookies.clear()
    for k, v in vic.items():
        c.cookies.set(k, v)
    assert c.get("/api/v1/me").status_code == 401  # ended
    c.cookies.clear()
    for k, v in admin.items():
        c.cookies.set(k, v)
    assert c.get("/api/v1/me", headers=csrf).status_code == 200  # the emergency one stays
    rt = runtime_of(c)

    async def methods() -> set[str]:
        async with rt.sessionmaker() as s:
            return {r.method for r in (await s.scalars(select(UserSession))).all()}

    assert call(c, methods) == {"password"}


def test_with_it_off_only_emergency_accounts_use_a_password(c: TestClient) -> None:
    person(c, "vic", "viewer", site=None)
    _me_id, secret = _emergency_admin(c)
    assert _turn(c, False) == 200
    c.cookies.clear()
    c.headers.pop("X-CSRF-Token", None)
    page = c.get("/login").text
    assert 'name="password"' not in page
    assert "Sign in with Acme ID" in page
    assert 'href="/login?emergency=1"' in page
    assert 'name="password"' in c.get("/login?emergency=1").text
    # a right password of someone else: the same answer as a wrong one
    right = c.post(
        "/login",
        data={"login": "vic", "password": PASSWORD, "csrf_token": c.cookies.get("tb_login_csrf")},
    )
    c.get("/login")
    wrong = c.post(
        "/login",
        data={
            "login": "vic",
            "password": "nope " * 3,
            "csrf_token": c.cookies.get("tb_login_csrf"),
        },
    )
    assert right.status_code == wrong.status_code == 401

    def bare(text: str) -> str:  # the pages differ only in their one-time tokens
        return re.sub(r"[A-Za-z0-9_-]{40,}", "", text)

    assert bare(right.text) == bare(wrong.text)
    # the emergency account: password, then its second factor
    assert _password(c, ADMIN_LOGIN, ADMIN_PASSWORD) == "/login/code"
    assert _code(c, totp.code_at(secret, totp.current_step() + 1)) == 303
    assert "auth.break_glass_used" in _actions(c)
    c.headers.update(csrf_header(c))
    overview = c.get("/").text
    assert "signed in with an emergency account" in overview
    me = _me(c)
    reviewed = c.post(f"/settings/users/{me}/break-glass/reviewed", follow_redirects=False)
    assert reviewed.status_code == 303
    assert "signed in with an emergency account" not in c.get("/").text


def test_nothing_takes_away_the_last_emergency_account_while_it_is_off(c: TestClient) -> None:
    person(c, "bree", "admin", site=None)
    me, _secret = _emergency_admin(c)
    assert _turn(c, False) == 200
    assert c.patch(f"/api/v1/users/{me}", json={"break_glass": False}).status_code == 409
    assert c.patch(f"/api/v1/users/{me}", json={"role": "viewer"}).status_code == 409
    revision = c.get("/api/v1/settings/access").json()["revision"]
    assert c.delete(f"/api/v1/settings/access?revision={revision}").status_code in (409,)
    assert c.post("/profile/second-factor/remove", data={"code": "x"}).status_code == 409
    # on again: the guards fall away
    assert _turn(c, True) == 200
    assert c.patch(f"/api/v1/users/{me}", json={"break_glass": False}).status_code == 200


def test_the_host_turns_it_back_on(c: TestClient) -> None:
    _emergency_admin(c)
    assert _turn(c, False) == 200
    rt = runtime_of(c)

    async def from_the_host() -> None:  # what `seetact access local-sign-in on` does
        store = SettingsStore(rt.sessionmaker, rt.settings)
        await store.load()
        assert await store.set_local_sign_in(True, store.local_sign_in_revision(), "cli")

    call(c, from_the_host)
    c.cookies.clear()
    assert 'name="password"' in c.get("/login").text  # read again at the sign-in page


def test_set_in_the_configuration_file_it_is_read_only(
    make_settings: Callable[..., Settings],
) -> None:
    from teufelsberg.config import AuthSettings

    settings = make_settings(auth=AuthSettings(cookie_secure=False, local_sign_in=True))
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        admin = _admin(c)
        assert _access(admin)["origin"] == "config"
        assert _turn(admin, False) == 409
        assert "Set in the configuration file" in admin.get("/settings/access").text
