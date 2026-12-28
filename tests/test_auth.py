"""Authentication, sessions, CSRF, rate limiting (ADR 0011)."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from sqlalchemy import bindparam, text
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import UTCDateTime

from .conftest import ADMIN_PASSWORD, csrf_header, login
from .helpers import run_sql


def test_login_page_is_public_and_sets_login_csrf(client: TestClient) -> None:
    resp = client.get("/login")
    assert resp.status_code == 200
    assert "csrf_token" in resp.text
    assert client.cookies.get("tb_login_csrf")


def test_home_requires_login(client: TestClient) -> None:
    resp = client.get("/", follow_redirects=False)
    assert resp.status_code == 303
    assert resp.headers["location"] == "/login"


def test_successful_login_sets_hardened_cookie(make_settings: Callable[..., Settings]) -> None:
    app = create_app(make_settings(auth={"cookie_secure": True}))
    with TestClient(app, base_url="https://testserver", client=("192.0.2.10", 1)) as c:
        c.get("/login")
        resp = c.post(
            "/login",
            data={
                "login": "admin",
                "password": ADMIN_PASSWORD,
                "csrf_token": c.cookies.get("tb_login_csrf") or "",
            },
            follow_redirects=False,
        )
        assert resp.status_code == 303
        set_cookie = ";".join(resp.headers.get_list("set-cookie")).lower()
        assert "tb_session=" in set_cookie
        assert "httponly" in set_cookie
        assert "secure" in set_cookie
        assert "samesite=strict" in set_cookie


def test_wrong_password_is_rejected(client: TestClient) -> None:
    assert login(client, password="wrong") == 401
    assert client.get("/", follow_redirects=False).status_code == 303


def test_login_without_csrf_is_rejected(client: TestClient) -> None:
    client.get("/login")
    resp = client.post(
        "/login",
        data={"login": "admin", "password": ADMIN_PASSWORD, "csrf_token": "forged"},
        follow_redirects=False,
    )
    assert resp.status_code == 403


def test_logout_requires_csrf(client: TestClient) -> None:
    assert login(client) == 303
    assert client.post("/logout", follow_redirects=False).status_code == 403
    resp = client.post("/logout", headers=csrf_header(client), follow_redirects=False)
    assert resp.status_code == 303
    assert client.get("/", follow_redirects=False).status_code == 303


def test_account_rate_limit_persists_across_restart(make_settings: Callable[..., Settings]) -> None:
    settings = make_settings()
    with TestClient(create_app(settings), client=("192.0.2.10", 1)) as c:
        for _ in range(settings.auth.login_max_failures_per_account):
            assert login(c, password="wrong") == 401
        assert login(c) == 429  # even the right password is refused while limited
    # New process, same database: the limit still holds.
    with TestClient(create_app(settings), client=("192.0.2.11", 1)) as c2:
        assert login(c2) == 429


def test_ip_rate_limit(make_settings: Callable[..., Settings]) -> None:
    settings = make_settings(auth={"cookie_secure": False, "login_max_failures_per_ip": 3})
    with TestClient(create_app(settings), client=("192.0.2.20", 1)) as c:
        for i in range(3):
            assert login(c, login=f"user{i}", password="x") == 401
        assert login(c, login="someone-else", password="x") == 429


def test_session_idle_expiry(client: TestClient, settings: Settings) -> None:
    assert login(client) == 303
    assert client.get("/", follow_redirects=False).status_code == 200
    past = datetime.now(UTC) - timedelta(minutes=settings.auth.session_idle_minutes + 1)
    run_sql(
        settings,
        text("UPDATE session SET last_seen_at = :t").bindparams(
            bindparam("t", type_=UTCDateTime())
        ),
        {"t": past},
    )
    assert client.get("/", follow_redirects=False).status_code == 303


def test_session_absolute_expiry(client: TestClient, settings: Settings) -> None:
    assert login(client) == 303
    past = datetime.now(UTC) - timedelta(hours=settings.auth.session_absolute_hours + 1)
    run_sql(
        settings,
        text("UPDATE session SET created_at = :t").bindparams(bindparam("t", type_=UTCDateTime())),
        {"t": past},
    )
    assert client.get("/", follow_redirects=False).status_code == 303
