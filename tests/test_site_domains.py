"""Site domains as a runtime setting (ADR 0031, amended): API, hot apply, page."""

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
from teufelsberg.db.models import AuditEntry, Event

from .conftest import csrf_header, login
from .ingest_support import call, push, runtime_of

FIXTURES = Path(__file__).parent / "fixtures" / "crowdsec"
API = "/api/v1/sites/default/settings"


def _alert(target: str, n: int) -> bytes:
    alert = json.loads((FIXTURES / "alerts_batch.json").read_text())[0]
    for e in alert["events"]:
        e["meta"] = [m for m in e["meta"] if m["key"] != "target_fqdn"]
        e["meta"].append({"key": "target_fqdn", "value": target})
    alert["uuid"] = f"3f1c0f8e-0000-4000-8000-{n:012d}"
    alert["scenario"] = f"crowdsecurity/http-probing-{n}"  # distinct: never merged by dedup
    return json.dumps([alert]).encode()


def _settings(make: Callable[..., Settings], secret: Path, **site: Any) -> Settings:
    return make(
        sites=[{"name": "default", "internal_networks": ["192.0.2.0/24"], **site}],
        sources=[{"name": "crowdsec", "plugin": "crowdsec", "secret_file": secret}],
    )


def _open(settings: Settings) -> Iterator[TestClient]:
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


@pytest.fixture
def client(make_settings: Callable[..., Settings], secret_file: Path) -> Iterator[TestClient]:
    yield from _open(_settings(make_settings, secret_file))


def _targets(c: TestClient) -> list[tuple[str | None, Any]]:
    async def go() -> list[tuple[str | None, Any]]:
        async with runtime_of(c).sessionmaker() as s:
            rows = await s.scalars(select(Event).order_by(Event.received_at))
            return [(r.target, (r.attributes or {}).get("requested_host")) for r in rows]

    return call(c, go)


def test_read_default_then_set_with_revision(client: TestClient) -> None:
    got = client.get(API).json()["domains"]
    assert got == {"value": [], "origin": "default", "revision": 0, "redundant": []}
    r = client.put(
        f"{API}/domains",
        json={"domains": ["Example.COM", "www.example.com", "bücher.example"], "revision": 0},
    )
    assert r.status_code == 200, r.text
    assert r.json()["domains"] == {
        "value": ["example.com", "www.example.com", "xn--bcher-kva.example"],
        "origin": "runtime",
        "revision": 1,
        "redundant": ["www.example.com"],  # covered by example.com: kept, but flagged
    }
    stale = client.put(f"{API}/domains", json={"domains": ["example.org"], "revision": 0})
    assert stale.status_code == 409


@pytest.mark.parametrize(
    "bad",
    [["192.0.2.1"], ["com"], ["*.example.com"], [f"d{i}.example" for i in range(51)]],
)
def test_invalid_lists_are_refused(client: TestClient, bad: list[str]) -> None:
    assert client.put(f"{API}/domains", json={"domains": bad, "revision": 0}).status_code == 422


def test_only_admins_write_and_changes_are_audited(client: TestClient) -> None:
    client.put(
        f"{API}/domains", json={"domains": ["example.com"], "revision": 0}
    ).raise_for_status()
    client.put(
        f"{API}/domains", json={"domains": ["example.org"], "revision": 1}
    ).raise_for_status()

    async def audit() -> list[dict[str, Any]]:
        async with runtime_of(client).sessionmaker() as s:
            rows = await s.scalars(
                select(AuditEntry)
                .where(AuditEntry.action == "setting.changed")
                .order_by(AuditEntry.at)
            )
            return [r.details for r in rows]

    *_, last = call(client, audit)
    assert last["changes"] == [
        {"key": "sites.default.domains", "old": ["example.com"], "new": ["example.org"]}
    ]
    token = client.post("/api/v1/tokens", json={"name": "ro", "scopes": ["read"]}).json()["token"]
    client.cookies.clear()
    auth = {"Authorization": f"Bearer {token}"}
    assert client.get(API, headers=auth).status_code == 200
    put = client.put(f"{API}/domains", json={"domains": [], "revision": 2}, headers=auth)
    assert put.status_code == 403


def test_domains_in_the_configuration_file_win(
    make_settings: Callable[..., Settings], secret_file: Path
) -> None:
    for c in _open(_settings(make_settings, secret_file, domains=["example.com"])):
        assert c.get(API).json()["domains"]["origin"] == "config"
        r = c.put(f"{API}/domains", json={"domains": ["example.org"], "revision": 0})
        assert r.status_code == 409
        assert "Set in the configuration file" in c.get("/settings/site").text


def test_saving_applies_at_once_and_only_forward(client: TestClient) -> None:
    assert push(client, "crowdsec", _alert("made-up.test", 1)).status_code == 202
    assert "Add your domains" in client.get("/").text
    client.put(
        f"{API}/domains", json={"domains": ["example.com"], "revision": 0}
    ).raise_for_status()
    assert push(client, "crowdsec", _alert("shop.example.com", 2)).status_code == 202
    assert push(client, "crowdsec", _alert("made-up-2.test", 3)).status_code == 202
    assert _targets(client) == [
        ("made-up.test", None),  # before the change: unchanged
        ("shop.example.com", None),
        (None, "made-up-2.test"),
    ]
    assert "Add your domains" not in client.get("/").text


def test_runtime_domains_survive_a_restart(
    make_settings: Callable[..., Settings], secret_file: Path
) -> None:
    settings = _settings(make_settings, secret_file)
    for c in _open(settings):
        c.put(f"{API}/domains", json={"domains": ["example.com"], "revision": 0}).raise_for_status()
    for c in _open(settings):
        assert c.get(API).json()["domains"]["value"] == ["example.com"]
        assert push(c, "crowdsec", _alert("made-up.test", 9)).status_code == 202
        assert _targets(c)[-1] == (None, "made-up.test")


def test_the_page_saves_and_suggests_names_to_confirm(client: TestClient) -> None:
    for n, name in enumerate(["shop.example.com", "shop.example.com", "<script>x</script>"]):
        assert push(client, "crowdsec", _alert(name, 10 + n)).status_code == 202
    page = client.get("/settings/site").text
    assert "Site settings" in page
    assert "shop.example.com" in page  # suggested, with its count
    assert "<script>x</script>" not in page  # not a domain: never suggested, never echoed
    token = client.headers["X-CSRF-Token"]
    r = client.post(
        "/settings/site/domains/add",
        data={"csrf_token": token, "domain": "shop.example.com", "revision": "0"},
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert client.get(API).json()["domains"]["value"] == ["shop.example.com"]
    r = client.post(
        "/settings/site/domains",
        data={"csrf_token": token, "domains": "example.com\nwww.example.com\n", "revision": "1"},
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert client.get(API).json()["domains"]["value"] == ["example.com", "www.example.com"]
    page = client.get("/settings/site").text
    assert "already covered by" in page
    assert "/settings/site" in client.get("/settings").text


def test_the_overview_notice_links_the_page(client: TestClient) -> None:
    assert push(client, "crowdsec", _alert("made-up.test", 1)).status_code == 202
    page = client.get("/").text
    assert 'href="/settings/site#domains"' in page
