"""The options panel of a source page: change the tool's own options after creating the
source, as the creation form sets them."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import AuditEntry
from teufelsberg.feeds.ioc import IocFeed

from .conftest import csrf_header, login
from .ingest_support import call, runtime_of

URL = "https://feeds.example/{key}/list.txt"


@pytest.fixture
def client(
    make_settings: Callable[..., Settings],
    secret_file: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> Iterator[TestClient]:
    async def idle(self: Any, ctx: Any, core: Any) -> None:
        while not await ctx.pause(3600):
            pass

    monkeypatch.setattr(IocFeed, "run_feed", idle)  # no network in tests
    settings = make_settings(
        sources=[
            {"name": "echo", "plugin": "echo", "secret_file": secret_file},
            {
                "name": "yaml-list",
                "plugin": "ioc-feed",
                "options": {"url": "https://feeds.example/list.txt"},
            },
        ],
    )
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        r = c.post(
            "/settings/sources/new",
            data={
                "csrf_token": _token(c),
                "plugin": "ioc-feed",
                "name": "threatfox",
                "opt_url": URL,
                "opt_kind": "c2",
                "opt_interval_min": "60",
                "opt_key_file": "k-123",
            },
        )
        assert r.status_code == 200, r.text
        yield c


def _token(c: TestClient) -> str:
    return csrf_header(c)["X-CSRF-Token"]


def _revision(c: TestClient, name: str = "threatfox") -> str:
    return c.get(f"/api/v1/sources/{name}").headers["etag"].strip('"')


def _options(c: TestClient, name: str = "threatfox") -> dict[str, Any]:
    return dict(runtime_of(c).sources[name].cfg.options)


def _save(c: TestClient, name: str = "threatfox", **fields: str) -> Any:
    data = {
        "csrf_token": _token(c),
        "revision": _revision(c, name),
        "opt_url": URL,
        "opt_kind": "c2",
        "opt_interval_min": "60",
        **fields,
    }
    return c.post(f"/settings/sources/{name}/options", data=data, follow_redirects=False)


def test_the_panel_shows_the_options_as_the_creation_form_did(client: TestClient) -> None:
    page = client.get("/settings/sources/threatfox").text
    assert 'action="/settings/sources/threatfox/options"' in page
    assert "What is on this list?" in page
    assert 'type="radio" name="opt_kind" value="c2" checked' in page
    assert 'name="opt_interval_min"' in page
    assert 'value="60"' in page
    # a credential is never shown or asked here: it has its own panel
    assert 'name="opt_key_file"' not in page
    assert "k-123" not in page


def test_saving_changes_the_running_source_and_keeps_the_key(client: TestClient) -> None:
    r = _save(client, opt_kind="malicious", opt_interval_min="360")
    assert r.status_code == 303
    assert r.headers["location"].endswith("/settings/sources/threatfox#options")
    options = _options(client)
    assert (options["kind"], options["interval_min"]) == ("malicious", 360)
    assert options["key_file"] == "@stored"  # the stored key is kept
    assert runtime_of(client).registry.credentials  # still there

    async def audit() -> list[Any]:
        async with runtime_of(client).sessionmaker() as s:
            rows = await s.scalars(select(AuditEntry).where(AuditEntry.action == "source.updated"))
            return [r.details for r in rows]

    (details,) = call(client, audit)
    assert details["options"] == ["interval_min", "kind"]  # names, never values
    assert "k-123" not in json.dumps(details)


def test_a_wrong_value_is_explained_and_nothing_changes(client: TestClient) -> None:
    r = _save(client, opt_interval_min="5")
    assert r.status_code == 422
    assert "Check every" in r.text or "interval" in r.text.lower()
    assert _options(client)["interval_min"] == 60


def test_a_concurrent_change_is_not_overwritten(client: TestClient) -> None:
    stale = _revision(client)
    client.patch(
        "/api/v1/sources/threatfox",
        json={"options": {**_options(client), "interval_min": 120}},
    ).raise_for_status()
    data = {
        "csrf_token": _token(client),
        "revision": stale,
        "opt_url": URL,
        "opt_kind": "malicious",
        "opt_interval_min": "60",
    }
    r = client.post("/settings/sources/threatfox/options", data=data, follow_redirects=False)
    assert r.status_code == 422
    assert "changed since you opened this page" in r.text
    assert _options(client)["kind"] == "c2"


def test_a_configured_source_shows_its_options_read_only(client: TestClient) -> None:
    page = client.get("/settings/sources/yaml-list").text
    assert 'action="/settings/sources/yaml-list/options"' not in page
    assert "sources[].options.url" in page
    assert "Defined in the configuration file" in page
    assert _save(client, name="yaml-list").status_code == 409


def test_it_needs_admin_and_csrf(client: TestClient) -> None:
    data = {"revision": _revision(client), "opt_url": URL, "opt_kind": "malicious"}
    r = client.post(
        "/settings/sources/threatfox/options",
        data=data,
        headers={"X-CSRF-Token": ""},
        follow_redirects=False,
    )
    assert r.status_code == 403
    token = client.post("/api/v1/tokens", json={"name": "ro", "scopes": ["read"]}).json()["token"]
    client.cookies.clear()
    ro = {"Authorization": f"Bearer {token}"}
    page = client.get("/settings/sources/threatfox", headers=ro)
    assert page.status_code == 200
    assert 'action="/settings/sources/threatfox/options"' not in page.text
    r = client.post("/settings/sources/threatfox/options", data=data, headers=ro)
    assert r.status_code in (401, 403)
