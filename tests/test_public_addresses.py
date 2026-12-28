"""A site's own public addresses (problem 32, ADR 0057): configuration, API, page,
and what they change: an event from one of them is the site's own, not an attack.

Public addresses are needed here, so the tests use Quad9's well-known resolver
addresses (9.9.9.0/24, 2620:fe::/48), not a private network: documentation
ranges are exactly what the field refuses.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import AuditEntry, Event
from teufelsberg.explain import explain
from teufelsberg.hosts import normalize_public_addresses

from .conftest import csrf_header, login
from .ingest_support import call, ev, push, runtime_of

API = "/api/v1/sites/default/settings"
OWN = "9.9.9.9"


def _settings(make: Callable[..., Settings], secret: Path, **site: Any) -> Settings:
    return make(
        sites=[{"name": "default", "internal_networks": ["192.0.2.0/24"], **site}],
        sources=[{"name": "echo", "plugin": "echo", "secret_file": secret}],
    )


def _open(settings: Settings) -> Iterator[TestClient]:
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


@pytest.fixture
def client(make_settings: Callable[..., Settings], secret_file: Path) -> Iterator[TestClient]:
    yield from _open(_settings(make_settings, secret_file))


def test_only_public_addresses_and_small_blocks_are_accepted() -> None:
    assert normalize_public_addresses(["9.9.9.9", "9.9.9.0/24", "2620:fe::/48", " 9.9.9.9 "]) == [
        "9.9.9.0/24",
        "9.9.9.9/32",
        "2620:fe::/48",
    ]
    for bad in (
        ["10.0.0.1"],  # private
        ["192.0.2.1"],  # documentation
        ["127.0.0.1"],
        ["169.254.1.1"],
        ["224.0.0.1"],
        ["::1"],
        ["fd00::1"],
        ["9.9.0.0/16"],  # too wide: not one organisation's addresses
        ["2620::/32"],
        ["example.com"],
        [""],
        [f"9.9.9.{i}" for i in range(17)],  # at most 16
    ):
        with pytest.raises(ValueError, match=r"address|wider|at most"):
            normalize_public_addresses(bad)


def test_read_set_with_revision_and_audit(client: TestClient) -> None:
    got = client.get(API).json()["public_addresses"]
    assert got == {"value": [], "origin": "default", "revision": 0}
    r = client.put(f"{API}/public_addresses", json={"addresses": [OWN], "revision": 0})
    assert r.status_code == 200, r.text
    assert r.json()["public_addresses"] == {
        "value": ["9.9.9.9/32"],
        "origin": "runtime",
        "revision": 1,
    }
    stale = client.put(f"{API}/public_addresses", json={"addresses": [], "revision": 0})
    assert stale.status_code == 409
    bad = client.put(f"{API}/public_addresses", json={"addresses": ["10.0.0.1"], "revision": 1})
    assert bad.status_code == 422

    async def audit() -> list[dict[str, Any]]:
        async with runtime_of(client).sessionmaker() as s:
            rows = await s.scalars(select(AuditEntry).where(AuditEntry.action == "setting.changed"))
            return [r.details for r in rows]

    (entry,) = call(client, audit)
    assert entry["changes"] == [
        {"key": "sites.default.public_addresses", "old": [], "new": ["9.9.9.9/32"]}
    ]
    token = client.post("/api/v1/tokens", json={"name": "ro", "scopes": ["read"]}).json()["token"]
    client.cookies.clear()
    auth = {"Authorization": f"Bearer {token}"}
    put = client.put(f"{API}/public_addresses", json={"addresses": [], "revision": 1}, headers=auth)
    assert put.status_code == 403


def test_the_configuration_file_wins(
    make_settings: Callable[..., Settings], secret_file: Path
) -> None:
    for c in _open(_settings(make_settings, secret_file, public_addresses=[OWN])):
        assert c.get(API).json()["public_addresses"]["origin"] == "config"
        r = c.put(f"{API}/public_addresses", json={"addresses": [], "revision": 0})
        assert r.status_code == 409


def test_a_private_address_in_the_file_is_refused(
    make_settings: Callable[..., Settings], secret_file: Path
) -> None:
    with pytest.raises(ValueError, match="public address"):
        _settings(make_settings, secret_file, public_addresses=["192.168.1.1"])


def test_the_site_page_sets_them(client: TestClient) -> None:
    page = client.get("/settings/site").text
    assert 'id="public-addresses"' in page
    csrf = csrf_header(client)["X-CSRF-Token"]
    done = client.post(
        "/settings/site/public_addresses",
        data={
            "csrf_token": csrf,
            "addresses": f"{OWN}\n2620:fe::/48\n",
            "revision": "0",
            "site": "default",
        },
        follow_redirects=False,
    )
    assert done.status_code == 303, done.text
    assert client.get(API).json()["public_addresses"]["value"] == ["9.9.9.9/32", "2620:fe::/48"]
    wrong = client.post(
        "/settings/site/public_addresses",
        data={"csrf_token": csrf, "addresses": "10.0.0.1", "revision": "1", "site": "default"},
    )
    assert wrong.status_code == 422
    assert "10.0.0.1" in wrong.text  # what was typed comes back with the reason


def _events(c: TestClient) -> list[Event]:
    async def go() -> list[Event]:
        async with runtime_of(c).sessionmaker() as s:
            return list((await s.scalars(select(Event).order_by(Event.received_at))).all())

    return call(c, go)


def test_an_event_from_an_own_address_is_marked_not_matched(client: TestClient) -> None:
    client.put(
        f"{API}/public_addresses", json={"addresses": [OWN], "revision": 0}
    ).raise_for_status()
    # a plugin cannot set the core's mark itself
    body = {"events": [ev(actor=OWN), ev(actor="9.9.9.10", attributes={"own_address": True})]}
    assert push(client, "echo", body).status_code == 202
    by_actor = {e.actor: e for e in _events(client)}
    own, other = by_actor[OWN], by_actor["9.9.9.10"]
    assert own.actor == OWN
    assert own.attributes.get("own_address") is True
    assert "own_address" not in (other.attributes or {})


def test_the_live_display_does_not_count_them_as_attacks(client: TestClient) -> None:
    client.put(
        f"{API}/public_addresses", json={"addresses": [OWN], "revision": 0}
    ).raise_for_status()
    push(client, "echo", {"events": [ev(actor=OWN, observed=datetime.now(UTC))]}).raise_for_status()
    summary = client.get("/display/data/summary").json()
    assert summary["counters"]["events"] == 0


def test_the_explanation_says_so() -> None:
    x = explain({"category": "network", "type": "probe", "attributes": {"own_address": True}})
    assert "your own public address" in " ".join(p["text"] for p in x["what"])
