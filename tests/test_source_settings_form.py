"""The settings panel of a source page: change how seetact treats a source created here."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from typing import Any

import pytest
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import AuditEntry
from teufelsberg.web.sources import duration_text, parse_size

from .conftest import csrf_header, login
from .ingest_support import call, runtime_of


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


def _revision(c: TestClient, name: str = "decoy") -> str:
    return c.get(f"/api/v1/sources/{name}").headers["etag"].strip('"')


FORM = {
    "enabled": "1",
    "expected_freshness": "",
    "heartbeat_interval": "",
    "dedup_window": "5m",
    "store_raw": "default",
    "soft_limit_per_min": "600",
    "hard_limit_per_min": "120",
    "max_body": "1m",
    "allowed_ips": "",
}


def _save(c: TestClient, name: str = "decoy", **fields: str) -> Any:
    data = {**FORM, "csrf_token": _token(c), "revision": _revision(c, name), **fields}
    return c.post(f"/settings/sources/{name}/settings", data=data, follow_redirects=False)


def _cfg(c: TestClient, name: str = "decoy") -> Any:
    return runtime_of(c).sources[name].cfg


# --- pure --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("seconds", "text"),
    [(None, ""), (0, "0"), (45, "45s"), (300, "5m"), (3600, "1h"), (5400, "90m"), (172800, "2d")],
)
def test_duration_text(seconds: int | None, text: str) -> None:
    assert duration_text(seconds) == text


@pytest.mark.parametrize(
    ("value", "size"),
    [("2048", 2048), ("64k", 65536), ("64 KiB", 65536), ("1m", 1048576), ("2MiB", 2097152)],
)
def test_parse_size(value: str, size: int) -> None:
    assert parse_size(value) == size


@pytest.mark.parametrize("value", ["", "lots", "1g", "-5"])
def test_parse_size_refuses(value: str) -> None:
    with pytest.raises(ValueError, match="invalid size"):
        parse_size(value)


# --- the page ----------------------------------------------------------------------------


def test_the_panel_shows_the_current_values(client: TestClient) -> None:
    page = client.get("/settings/sources/decoy").text
    assert 'action="/settings/sources/decoy/settings"' in page
    assert 'name="dedup_window" value="5m"' in page
    assert 'name="max_body" value="1 MiB"' in page
    assert 'name="heartbeat_interval"' in page  # a push source can send heartbeats
    assert "Save the settings" in page


def test_saving_changes_the_running_source(client: TestClient) -> None:
    r = _save(
        client,
        expected_freshness="2h",
        heartbeat_interval="5m",
        dedup_window="10m",
        store_raw="on",
        soft_limit_per_min="300",
        hard_limit_per_min="60",
        max_body="256k",
        allowed_ips="192.0.2.0/24\n198.51.100.5",
    )
    assert r.status_code == 303, r.text
    assert r.headers["location"] == "/settings/sources/decoy#settings"
    cfg = _cfg(client)
    assert cfg.expected_freshness_s == 7200
    assert cfg.heartbeat_interval_s == 300
    assert cfg.dedup_window_s == 600
    assert cfg.store_raw is True
    assert (cfg.soft_limit_per_min, cfg.hard_limit_per_min) == (300, 60)
    assert cfg.max_body_bytes == 256 * 1024
    assert [n.compressed for n in cfg.allowed_ips] == ["192.0.2.0/24", "198.51.100.5/32"]
    page = client.get("/settings/sources/decoy").text
    assert 'name="heartbeat_interval" value="5m"' in page

    rt = runtime_of(client)

    async def audit() -> list[AuditEntry]:
        async with rt.sessionmaker() as s:
            rows = await s.scalars(select(AuditEntry).where(AuditEntry.action == "source.updated"))
            return list(rows)

    entries = call(client, audit)
    assert entries
    assert "heartbeat_interval_s" in str(entries[-1].details)


def test_blank_fields_go_back_to_the_defaults(client: TestClient) -> None:
    _save(client, expected_freshness="2h", heartbeat_interval="5m", store_raw="off")
    r = _save(client)
    assert r.status_code == 303, r.text
    cfg = _cfg(client)
    assert cfg.expected_freshness_s is None
    assert cfg.heartbeat_interval_s is None
    assert cfg.store_raw is None


def test_pausing_and_resuming(client: TestClient) -> None:
    fields = {k: v for k, v in FORM.items() if k != "enabled"}
    data = {**fields, "csrf_token": _token(client), "revision": _revision(client)}
    r = client.post("/settings/sources/decoy/settings", data=data, follow_redirects=False)
    assert r.status_code == 303
    assert client.get("/api/v1/sources/decoy").json()["status"] == "disabled"
    assert _save(client).status_code == 303
    assert client.get("/api/v1/sources/decoy").json()["status"] != "disabled"


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("dedup_window", "2d", "dedup_window_s"),
        ("dedup_window", "soon", "invalid duration"),
        ("heartbeat_interval", "30s", "between 1 minute and 1 day"),
        ("soft_limit_per_min", "0", "soft_limit_per_min"),
        ("hard_limit_per_min", "many", "a whole number"),
        ("max_body", "100", "max_body_bytes"),
        ("max_body", "lots", "invalid size"),
        ("allowed_ips", "not-an-address", "allowed_ips"),
    ],
)
def test_a_wrong_value_is_explained_and_nothing_changes(
    client: TestClient, field: str, value: str, message: str
) -> None:
    before = _revision(client)
    r = _save(client, **{field: value})
    assert r.status_code == 422
    assert message in r.text
    assert f'value="{value}"' in r.text or f">{value}<" in r.text  # the input is kept
    assert _revision(client) == before


def test_a_concurrent_change_is_not_overwritten(client: TestClient) -> None:
    stale = _revision(client)
    client.patch("/api/v1/sources/decoy", json={"dedup_window_s": 60}).raise_for_status()
    data = {**FORM, "csrf_token": _token(client), "revision": stale, "dedup_window": "20m"}
    r = client.post("/settings/sources/decoy/settings", data=data, follow_redirects=False)
    assert r.status_code == 422
    assert "changed since you opened this page" in r.text
    assert _cfg(client).dedup_window_s == 60


def test_a_configured_source_is_read_only(client: TestClient) -> None:
    page = client.get("/settings/sources/echo").text
    assert 'action="/settings/sources/echo/settings"' not in page
    # in words, with the configuration key below the name (UI review, December 2026)
    assert "Merge repeats within" in page
    assert '<span class="data key">dedup_window_s</span>' in page
    r = _save(client, name="echo", dedup_window="1m")
    assert r.status_code == 409


def test_it_needs_admin_and_csrf(client: TestClient) -> None:
    data = {**FORM, "revision": _revision(client)}
    r = client.post(
        "/settings/sources/decoy/settings",
        data=data,
        headers={"X-CSRF-Token": ""},
        follow_redirects=False,
    )
    assert r.status_code == 403
    token = client.post("/api/v1/tokens", json={"name": "ro", "scopes": ["read"]}).json()["token"]
    client.cookies.clear()
    ro = {"Authorization": f"Bearer {token}"}
    page = client.get("/settings/sources/decoy", headers=ro)
    assert page.status_code == 200
    assert 'action="/settings/sources/decoy/settings"' not in page.text
    r = client.post("/settings/sources/decoy/settings", data=data, headers=ro)
    assert r.status_code == 403
