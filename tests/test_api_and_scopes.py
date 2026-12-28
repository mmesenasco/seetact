"""API tokens and scopes (ADR 0015), route registry, health, PII scan, instance lock."""

from __future__ import annotations

from collections.abc import Callable

from sqlalchemy import text
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.auth.scopes import EXEMPT_PATHS, api_routes, route_scope
from teufelsberg.config import Settings

from .conftest import csrf_header, login
from .helpers import run_sql


def _create_token(client: TestClient, scopes: list[str]) -> str:
    assert login(client) == 303
    resp = client.post(
        "/api/v1/tokens",
        json={"name": "t", "scopes": scopes},
        headers=csrf_header(client),
    )
    assert resp.status_code == 201, resp.text
    token: str = resp.json()["token"]
    assert token.startswith("tb_")
    return token


def test_health_is_public(client: TestClient) -> None:
    assert client.get("/healthz").status_code == 200
    ready = client.get("/readyz")
    assert ready.status_code == 200, ready.text


def test_api_requires_auth(client: TestClient) -> None:
    assert client.get("/api/v1/status").status_code == 401


def test_read_token_can_read_but_not_administer(client: TestClient) -> None:
    token = _create_token(client, ["read"])
    client.cookies.clear()
    auth = {"Authorization": f"Bearer {token}"}
    assert client.get("/api/v1/status", headers=auth).status_code == 200
    assert client.get("/api/v1/tokens?all=1", headers=auth).status_code == 403
    assert (
        client.post(
            "/api/v1/tokens", json={"name": "x", "scopes": ["admin"]}, headers=auth
        ).status_code
        == 403
    )
    assert client.get("/api/v1/evidence/verify", headers=auth).status_code == 403


def test_admin_token_and_revocation(client: TestClient) -> None:
    token = _create_token(client, ["admin"])
    listing = client.get("/api/v1/tokens").json()
    assert all("token" not in t and "token_hash" not in t for t in listing)
    token_id = next(t["id"] for t in listing if t["name"] == "t")
    client.cookies.clear()
    auth = {"Authorization": f"Bearer {token}"}
    assert client.get("/api/v1/evidence/verify", headers=auth).json()["ok"] is True
    assert login(client) == 303
    assert (
        client.delete(f"/api/v1/tokens/{token_id}", headers=csrf_header(client)).status_code == 204
    )
    client.cookies.clear()
    assert client.get("/api/v1/status", headers=auth).status_code == 401


def test_unknown_scope_is_rejected(client: TestClient) -> None:
    assert login(client) == 303
    resp = client.post(
        "/api/v1/tokens", json={"name": "x", "scopes": ["root"]}, headers=csrf_header(client)
    )
    assert resp.status_code == 422


def test_every_route_declares_a_scope(settings: Settings) -> None:
    routes = api_routes(create_app(settings))
    # FastAPI 0.16x keeps included routers whole: walking app.routes found no route at all,
    # and this test passed on nothing. It must see the whole API.
    assert len(routes) > 150
    missing = [path for path, r in routes if path not in EXEMPT_PATHS and route_scope(r) is None]
    assert missing == []


def test_no_personal_data_in_clear_in_evidence(client: TestClient, settings: Settings) -> None:
    # Failed login with an unknown username, then a successful one, from a documentation IP.
    assert login(client, login="alice", password="nope") == 401
    assert login(client) == 303
    client.post("/logout", headers=csrf_header(client))
    tables = ["audit_entry", "level_change", "confidence_change", "login_attempt"]
    for table in tables:
        rows = run_sql(settings, text(f"SELECT * FROM {table}"))  # noqa: S608 - fixed table names
        dump = repr(rows)
        assert "192.0.2.10" not in dump, table
        assert "alice" not in dump, table
    audits = run_sql(settings, text("SELECT action FROM audit_entry"))
    actions = {r[0] for r in audits}
    assert {"auth.login_failed", "auth.login", "auth.logout"} <= actions


def test_second_instance_is_not_ready(make_settings: Callable[..., Settings]) -> None:
    settings = make_settings()
    with TestClient(create_app(settings)) as first:
        assert first.get("/readyz").status_code == 200
        with TestClient(create_app(settings)) as second:
            resp = second.get("/readyz")
            assert resp.status_code == 503
            assert "instance lock" in resp.json()["reason"]
        assert first.get("/readyz").status_code == 200
