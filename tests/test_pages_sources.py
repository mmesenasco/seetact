"""Sources pages and the onboarding wizard."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from html import unescape

import pytest
from sqlalchemy import update
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import Source
from teufelsberg.web.sources import option_fields

from .conftest import csrf_header, login
from .ingest_support import call, runtime_of

CANARY_EVENT = {
    "local_time_adjusted": "2026-11-24 09:41:05.000000",
    "logtype": 2000,
    "src_host": "203.0.113.7",
    "dst_host": "192.0.2.10",
    "dst_port": 21,
    "node_id": "office-decoy",
    "logdata": {},
}


@pytest.fixture
def client(ingest_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    doc = ingest_settings().model_dump()
    doc["server"]["public_url"] = "https://seetact.example.com"
    with TestClient(create_app(Settings.model_validate(doc)), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def _token(c: TestClient) -> str:
    return csrf_header(c)["X-CSRF-Token"]


def _create(c: TestClient, **fields: str) -> TestClient:
    return c.post(
        "/settings/sources/new",
        data={"csrf_token": _token(c), "plugin": "opencanary", "name": "canary-office", **fields},
    )


def _bearer(page: str) -> str:
    match = re.search(r'<pre id="token">([^<]+)</pre>', page)
    assert match
    return unescape(match.group(1))


# --- pure ------------------------------------------------------------------------------------


def test_option_fields_from_schema() -> None:
    schema = {
        "properties": {
            "url": {"type": "string", "title": "Url", "default": "https://x.example"},
            "interval_h": {"type": "integer", "default": 24},
            "key_file": {
                "anyOf": [{"type": "string", "x-teufelsberg-file": True}, {"type": "null"}]
            },
            "mapping": {"$ref": "#/$defs/Mapping"},
        },
        "required": ["url"],
    }
    fields, complex_ = option_fields(schema)
    assert [f["key"] for f in fields] == ["url", "interval_h", "key_file"]
    assert fields[0]["required"]
    assert fields[1]["kind"] == "integer"
    assert complex_  # the mapping needs the JSON box


# --- pages -----------------------------------------------------------------------------------


def test_sources_list_shows_status_and_tool(client: TestClient) -> None:
    page = client.get("/settings/sources").text
    assert "Connect a tool" in page
    assert "crowdsec" in page
    assert "waiting for its first report" in page
    assert "OpenCanary" in page  # the tool's title; the group says what kind it is
    assert "Tools that report to seetact" in page
    assert "lamp-pending" in page


def test_wizard_lists_tools_by_class(client: TestClient) -> None:
    page = client.get("/settings/sources/new").text
    assert "Choose the tool" in page
    for label in ("Decoys", "Attack detection at the edge", "Vulnerability feeds"):
        assert label in page
    form = client.get("/settings/sources/new", params={"plugin": "opencanary"}).text
    assert "Name and options" in form
    assert 'name="allowed_ips"' in form
    assert client.get("/settings/sources/new", params={"plugin": "nope"}).status_code == 404


def test_one_step_connect_shows_setup_once_and_checks_live(client: TestClient) -> None:
    r = _create(client, allowed_ips="203.0.113.0/24")
    assert r.status_code == 200, r.text
    assert r.headers["cache-control"] == "no-store"
    page = r.text
    assert "canary-office is created" in page
    assert "https://seetact.example.com" in page  # the steps use the public URL
    token = _bearer(page)
    assert token in unescape(page.split('<pre id="token">')[0])  # embedded in the steps
    assert "Download as file" in page
    assert 'data-copy="step-0"' in page
    assert "Waiting for the first push" in page
    assert 'hx-trigger="every 5s"' in page

    # the token is never shown again
    detail = client.get("/settings/sources/canary-office").text
    assert token not in detail

    # a push from an address outside allowed_ips: the reason and the address seen
    r = client.post(
        "/ingest/canary-office",
        json=CANARY_EVENT,
        headers={"Authorization": f"Bearer {token}"},
    )
    assert r.status_code == 403
    check = client.get("/settings/sources/canary-office/check").text
    assert "Rejected" in check
    assert "198.51.100.5" in check
    assert "every 5s" not in check  # polling stops on a verdict

    # allowed: received
    client.patch(
        "/api/v1/sources/canary-office", json={"allowed_ips": ["198.51.100.0/24"]}
    ).raise_for_status()
    r = client.post(
        "/ingest/canary-office", json=CANARY_EVENT, headers={"Authorization": f"Bearer {token}"}
    )
    assert r.status_code == 202, r.text
    check = client.get("/settings/sources/canary-office/check").text
    assert "Received" in check


def test_wizard_errors_keep_the_values(client: TestClient) -> None:
    _create(client)
    r = _create(client)  # same name again
    assert r.status_code == 409
    assert "already used" in r.text
    assert 'value="canary-office"' in r.text
    r = _create(client, name="Bad Name!")
    assert r.status_code == 422


def test_rotation_shows_new_steps_and_keeps_the_old_token(client: TestClient) -> None:
    first = _bearer(_create(client).text)
    detail = client.get("/settings/sources/canary-office").text
    token_id = re.search(r'name="token_id" value="([^"]+)"', detail)
    assert token_id
    r = client.post(
        "/settings/sources/canary-office/rotate",
        data={"csrf_token": _token(client), "token_id": token_id.group(1)},
    )
    assert r.status_code == 200
    assert r.headers["cache-control"] == "no-store"
    assert "New token for canary-office" in r.text
    assert "keeps working for 24 hours" in r.text
    second = _bearer(r.text)
    assert second != first
    for token in (first, second):
        ok = client.post(
            "/ingest/canary-office", json=CANARY_EVENT, headers={"Authorization": f"Bearer {token}"}
        )
        assert ok.status_code == 202


def test_retire_and_restore(client: TestClient) -> None:
    _create(client)
    r = client.post(
        "/settings/sources/canary-office/retire",
        data={"csrf_token": _token(client)},
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert "canary-office" not in client.get("/settings/sources").text
    assert "canary-office" in client.get("/settings/sources", params={"retired": "true"}).text
    r = client.post(
        "/settings/sources/canary-office/restore",
        data={"csrf_token": _token(client)},
        follow_redirects=False,
    )
    assert r.status_code == 303


def test_admin_actions_need_admin_and_csrf(client: TestClient) -> None:
    r = client.post(
        "/settings/sources/new",
        data={"plugin": "opencanary", "name": "x-1"},
        headers={"X-CSRF-Token": ""},
    )
    assert r.status_code == 403
    token = client.post("/api/v1/tokens", json={"name": "ro", "scopes": ["read"]}).json()["token"]
    client.cookies.clear()
    ro = {"Authorization": f"Bearer {token}"}
    assert client.get("/settings/sources", headers=ro).status_code == 200
    assert client.get("/settings/sources/new", headers=ro).status_code == 403
    assert client.post("/settings/sources/crowdsec/rotate", headers=ro).status_code == 403


def test_hostile_values_are_escaped(client: TestClient) -> None:
    """Error texts come from third parties (plugins, the tools): shown as text only."""
    _create(client)
    hostile = '<img src=x onerror="alert(1)">'

    async def tamper() -> None:
        async with runtime_of(client).sessionmaker.begin() as s:
            await s.execute(
                update(Source)
                .where(Source.config_ref == "canary-office")
                .values(
                    last_error=hostile, last_rejection=hostile[:40], last_rejection_ip=hostile[:64]
                )
            )

    call(client, tamper)
    for path in ("/settings/sources", "/settings/sources/canary-office"):
        page = client.get(path).text
        assert "<img" not in page, path


def test_no_page_uses_inline_styles(client: TestClient) -> None:
    """The CSP (default-src 'self') blocks inline styles: none may be used."""
    _create(client)
    for path in (
        "/",
        "/history",
        "/events",
        "/settings/sources",
        "/settings/sources/new",
        "/settings/sources/canary-office",
    ):
        page = client.get(path).text
        assert ' style="' not in page, path
