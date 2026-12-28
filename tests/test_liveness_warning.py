"""Muting the "liveness unknown" warning of a source (ADR 0050): the person decides that an
events-only source needs no heartbeat. It changes the warning, never the stale state."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import AuditEntry

from .conftest import csrf_header, login
from .ingest_support import call, ev, push, runtime_of


@pytest.fixture
def client(ingest_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    with TestClient(create_app(ingest_settings()), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        r = c.post(
            "/settings/sources/new",
            data={"csrf_token": _token(c), "plugin": "opencanary", "name": "decoy"},
        )
        assert r.status_code == 200, r.text
        yield c


def _token(c: TestClient) -> str:
    return csrf_header(c)["X-CSRF-Token"]


def _warn(c: TestClient, on: bool, name: str = "decoy") -> object:
    return c.post(
        f"/settings/sources/{name}/liveness-warning",
        data={"csrf_token": _token(c), "warn": "1" if on else "0"},
        follow_redirects=False,
    )


def test_the_warning_can_be_muted_and_turned_on_again(client: TestClient) -> None:
    page = client.get("/settings/sources/decoy").text
    assert "Liveness unknown" in page
    assert "warn about this source" in page
    assert "decoy" in client.get("/").text.split("can only be judged")[1].split(")")[0]

    r = _warn(client, on=False)
    assert r.status_code == 303  # type: ignore[attr-defined]
    assert runtime_of(client).sources["decoy"].cfg.liveness_warning is False

    page = client.get("/settings/sources/decoy").text
    assert "Liveness unknown" in page  # the fact stays
    assert "You chose not to be warned about this source." in page
    assert "Warn again" in page
    overview = client.get("/").text
    assert "decoy" not in overview.split("can only be judged")[1].split(")")[0]
    listing = client.get("/settings/sources").text
    assert "liveness unknown, not warned" in listing

    assert _warn(client, on=True).status_code == 303  # type: ignore[attr-defined]
    assert runtime_of(client).sources["decoy"].cfg.liveness_warning is True
    assert "You chose not to be warned" not in client.get("/settings/sources/decoy").text


def test_muting_is_audited(client: TestClient) -> None:
    _warn(client, on=False)
    rt = runtime_of(client)

    async def go() -> list[AuditEntry]:
        async with rt.sessionmaker() as s:
            rows = await s.scalars(select(AuditEntry).where(AuditEntry.action == "source.updated"))
            return list(rows)

    entries = call(client, go)
    assert "liveness_warning" in str(entries[-1].details)


def test_muting_does_not_hide_a_stale_source(ingest_settings: Callable[..., Settings]) -> None:
    settings = ingest_settings(liveness_warning=False, expected_freshness_s="1h")
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        assert push(c, "echo", {"events": [ev()]}).status_code == 202
        rt = runtime_of(c)

        async def go() -> str:
            await rt.freshness.check(datetime.now(UTC) + timedelta(hours=3))
            return (await rt.freshness.statuses())["echo"]

        assert call(c, go) == "stale"


def test_the_flag_is_in_the_api(client: TestClient) -> None:
    r = client.patch("/api/v1/sources/decoy", json={"liveness_warning": False})
    assert r.status_code == 200, r.text
    assert r.json()["definition"]["liveness_warning"] is False


def test_a_configured_source_is_muted_in_the_file(
    ingest_settings: Callable[..., Settings],
) -> None:
    with TestClient(create_app(ingest_settings(liveness_warning=False))) as c:
        login(c)
        c.headers.update(csrf_header(c))
        page = c.get("/settings/sources/echo").text
        assert "You chose not to be warned about this source." in page
        assert "liveness_warning" in page  # the key to change in the file
        assert "Warn again" not in page
        assert "(echo" not in c.get("/").text
        assert _warn(c, on=True, name="echo").status_code == 409  # type: ignore[attr-defined]


def test_it_needs_admin_and_csrf(client: TestClient) -> None:
    r = client.post(
        "/settings/sources/decoy/liveness-warning",
        data={"warn": "0"},
        headers={"X-CSRF-Token": ""},
    )
    assert r.status_code == 403
    token = client.post("/api/v1/tokens", json={"name": "ro", "scopes": ["read"]}).json()["token"]
    client.cookies.clear()
    ro = {"Authorization": f"Bearer {token}"}
    page = client.get("/settings/sources/decoy", headers=ro).text
    assert "warn about this source" not in page
    r = client.post("/settings/sources/decoy/liveness-warning", data={"warn": "0"}, headers=ro)
    assert r.status_code == 403
