"""HTTPS is a choice (ADR 0049): the shipped files start in HTTP, the cookie follows the
protocol, and plain HTTP is never silent."""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

import yaml
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings, load_settings

from .conftest import ADMIN_PASSWORD, login

DEPLOY = Path(__file__).resolve().parent.parent / "deploy"
WARNING = "Passwords and sessions travel in clear on your network"


def _env(path: Path) -> dict[str, Any]:
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    return dict(doc["services"]["teufelsberg"]["environment"])


def _default(value: str) -> str:
    """The value of "${VAR:-default}" when VAR is not set."""
    found = re.fullmatch(r"\$\{[A-Z_]+:-([^}]*)\}", value)
    return found.group(1) if found else value


def test_the_swarm_stack_starts_in_http() -> None:
    env = _env(DEPLOY / "swarm" / "stack.yml")
    assert _default(env["SEETACT_SERVER__TLS__MODE"]) == "off"
    assert env["SEETACT_SERVER__TLS__MODE"] == "${TB_TLS:-off}"
    assert _default(env["SEETACT_AUTH__COOKIE_SECURE"]) == "false"
    assert env["SEETACT_AUTH__COOKIE_SECURE"] == "${TB_COOKIE_SECURE:-false}"


def test_the_compose_files_start_in_http() -> None:
    for name in ("docker-compose.yml", "docker-compose.published.yml"):
        env = _env(DEPLOY / "compose" / name)
        assert env["SEETACT_SERVER__TLS__MODE"] == "off", name
        assert env["SEETACT_AUTH__COOKIE_SECURE"] == "false", name


def test_the_shipped_values_load() -> None:
    """The stack's defaults, as strings from the environment, are valid settings."""
    env = {
        "SEETACT_SERVER__TLS__MODE": "off",
        "SEETACT_AUTH__COOKIE_SECURE": "false",
        "SEETACT_SERVER__TLS__HOSTNAMES": "",
    }
    settings = load_settings(None, environ=env)
    assert settings.server.tls.mode == "off"
    assert settings.auth.cookie_secure is False
    assert settings.secure_cookies is False


def _login(c: TestClient) -> str:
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
    return ";".join(resp.headers.get_list("set-cookie")).lower()


def test_https_from_seetact_makes_the_cookie_secure(make_settings: Callable[..., Settings]) -> None:
    settings = make_settings(auth={"cookie_secure": False}, server={"tls": {"mode": "self-signed"}})
    assert settings.secure_cookies is True
    with TestClient(create_app(settings), base_url="https://testserver") as c:
        cookies = _login(c)
    session = next(part for part in cookies.split(",") if "tb_session=" in part)
    assert "secure" in session


def test_plain_http_without_secure_cookie_is_said(make_settings: Callable[..., Settings]) -> None:
    settings = make_settings(auth={"cookie_secure": False})
    with TestClient(create_app(settings)) as c:
        login(c)
        page = c.get("/").text
    assert WARNING in page
    assert "docs/deploy/https.md" in page or "HTTPS" in page


def test_no_warning_behind_a_proxy_or_with_https(make_settings: Callable[..., Settings]) -> None:
    proxied = make_settings(auth={"cookie_secure": True})
    with TestClient(create_app(proxied), base_url="https://testserver") as c:
        login(c)
        assert WARNING not in c.get("/").text
    https = make_settings(auth={"cookie_secure": False}, server={"tls": {"mode": "self-signed"}})
    with TestClient(create_app(https), base_url="https://testserver") as c:
        login(c)
        assert WARNING not in c.get("/").text
