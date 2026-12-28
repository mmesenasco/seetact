"""Products added and changed through the API (inventory in the GUI, part 1): create,
change with a revision check, re-baseline when the identity changes, the names the
catalogues use, and an evaluation right after a change.

KEV snapshots in fixtures/kev are synthetic (CVE-2099-*). Addresses are RFC 5737."""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from typing import Any

import pytest
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import AuditEntry, CatalogueName, Event, InventoryItem, KevMatch
from teufelsberg.feeds import FeedCore
from teufelsberg.feeds.names import replace_names

from .conftest import csrf_header, login
from .ingest_support import call, runtime_of
from .test_kev import NOV_01, _source

FORTI = {"vendor": "Fortinet", "product": "FortiOS", "version": "7.4.3"}
T0 = datetime(2026, 11, 20, 16, tzinfo=UTC)


@pytest.fixture
def make_client(make_settings: Callable[..., Settings]) -> Iterator[Callable[..., TestClient]]:
    clients: list[Any] = []

    def make(*inventory: dict[str, Any], sources: list[dict[str, Any]] | None = None) -> TestClient:
        settings = make_settings(
            sites=[{"name": "default", "inventory": list(inventory)}], sources=sources or []
        )
        cm = TestClient(create_app(settings))
        client = cm.__enter__()
        clients.append(cm)
        login(client)
        client.headers.update(csrf_header(client))
        return client

    yield make
    while clients:
        clients.pop().__exit__(None, None, None)


@pytest.fixture
def client(make_client: Callable[..., TestClient]) -> TestClient:
    return make_client({"vendor": "Synology", "product": "DSM"})


def _create(c: TestClient, **fields: Any) -> Any:
    return c.post("/api/v1/inventory/items", json={"site": "default", **FORTI, **fields})


def _audit(c: TestClient, action: str) -> list[AuditEntry]:
    async def go() -> list[AuditEntry]:
        async with runtime_of(c).sessionmaker() as s:
            return list(await s.scalars(select(AuditEntry).where(AuditEntry.action == action)))

    return call(c, go)  # type: ignore[no-any-return]


def _add_match(c: TestClient, item_id: str) -> None:
    rt = runtime_of(c)

    async def go() -> None:
        async with rt.sessionmaker.begin() as s:
            s.add(
                KevMatch(
                    site_id=rt.site_ids["default"],
                    inventory_item_id=item_id,
                    cve_id="CVE-2099-0001",
                    first_seen_at=T0,
                )
            )
            item = await s.get(InventoryItem, item_id)
            assert item is not None
            item.kev_evaluated_at = T0

    call(c, go)


def _item(c: TestClient, item_id: str) -> InventoryItem:
    async def go() -> InventoryItem:
        async with runtime_of(c).sessionmaker() as s:
            row = await s.get(InventoryItem, item_id)
            assert row is not None
            return row

    return call(c, go)  # type: ignore[no-any-return]


# --- create ------------------------------------------------------------------------------


def test_a_product_is_created_as_manual(client: TestClient) -> None:
    r = _create(client, exposed=True, addresses=["192.0.2.1"], hostnames=["fw.example.com"])
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["vendor"] == "fortinet"  # names are normalised, as in the YAML
    assert body["origin"] == "manual"
    assert body["revision"] == 1
    assert r.headers["etag"] == '"1"'
    assert body["addresses"] == ["192.0.2.1"]
    entry = _audit(client, "inventory.added")[-1]
    assert entry.actor_type == "user"
    assert "192.0.2.1" not in str(entry.details)  # a vault token in the evidence
    listed = client.get("/api/v1/inventory").json()
    assert {(p["vendor"], p["origin"]) for p in listed} == {
        ("fortinet", "manual"),
        ("synology", "config"),
    }


def test_the_same_product_twice_is_refused(client: TestClient) -> None:
    assert _create(client).status_code == 201
    assert _create(client, vendor="FORTINET").status_code == 409
    r = client.post(
        "/api/v1/inventory/items",
        json={"site": "default", "vendor": "Synology", "product": "DSM"},
    )
    assert r.status_code == 409


@pytest.mark.parametrize(
    "fields",
    [
        {"vendor": "  "},
        {"addresses": ["not-an-address"]},
        {"hostnames": ["bad host"]},
        {"version": ""},
        {"aliases": [{"vendor": "x"}]},
        {"site": "elsewhere"},
        {"unknown": 1},
    ],
)
def test_wrong_values_are_refused(client: TestClient, fields: dict[str, Any]) -> None:
    r = _create(client, **fields)
    assert r.status_code in (404, 422), r.text


def test_reading_and_writing_need_their_scopes(client: TestClient) -> None:
    item_id = _create(client).json()["id"]
    token = client.post("/api/v1/tokens", json={"name": "ro", "scopes": ["read"]}).json()["token"]
    client.cookies.clear()
    ro = {"Authorization": f"Bearer {token}"}
    assert client.get(f"/api/v1/inventory/items/{item_id}", headers=ro).status_code == 200
    assert client.get("/api/v1/inventory/names", headers=ro).status_code == 200
    assert _create(client, product="FortiGate").status_code in (401, 403)
    r = client.post(
        "/api/v1/inventory/items",
        json={"site": "default", "vendor": "a", "product": "b"},
        headers=ro,
    )
    assert r.status_code == 403
    r = client.patch(f"/api/v1/inventory/items/{item_id}", json={"exposed": True}, headers=ro)
    assert r.status_code == 403


# --- change ------------------------------------------------------------------------------


def test_a_change_keeps_the_matches_unless_the_identity_changes(client: TestClient) -> None:
    item_id = _create(client).json()["id"]
    _add_match(client, item_id)

    r = client.patch(
        f"/api/v1/inventory/items/{item_id}",
        json={"exposed": True, "addresses": ["192.0.2.9"]},
        headers={"If-Match": '"1"'},
    )
    assert r.status_code == 200, r.text
    assert r.json()["revision"] == 2
    assert r.json()["exposed"] is True
    assert [m["cve"] for m in r.json()["matches"]["kev"]] == ["CVE-2099-0001"]

    r = client.patch(f"/api/v1/inventory/items/{item_id}", json={"version": "7.4.4"})
    assert r.status_code == 200, r.text
    assert r.json()["matches"]["kev"] == []
    row = _item(client, item_id)
    assert row.kev_evaluated_at is None  # the next evaluation is a new baseline
    entry = _audit(client, "inventory.updated")[-1]
    assert entry.details["rebaselined"] is True
    assert entry.details["from"]["version"] == "7.4.3"


def test_a_stale_revision_is_refused(client: TestClient) -> None:
    item_id = _create(client).json()["id"]
    client.patch(f"/api/v1/inventory/items/{item_id}", json={"exposed": True})
    r = client.patch(
        f"/api/v1/inventory/items/{item_id}",
        json={"exposed": False},
        headers={"If-Match": '"1"'},
    )
    assert r.status_code == 412
    assert r.headers["etag"] == '"2"'


def test_renaming_onto_another_product_is_refused(client: TestClient) -> None:
    item_id = _create(client).json()["id"]
    r = client.patch(
        f"/api/v1/inventory/items/{item_id}", json={"vendor": "Synology", "product": "DSM"}
    )
    assert r.status_code == 409


def test_configured_products_are_read_only(client: TestClient) -> None:
    yaml_id = next(p["id"] for p in client.get("/api/v1/inventory").json())
    assert (
        client.patch(f"/api/v1/inventory/items/{yaml_id}", json={"exposed": True}).status_code
        == 409
    )
    assert client.delete(f"/api/v1/inventory/{yaml_id}").status_code == 409
    manual_id = _create(client).json()["id"]
    assert client.delete(f"/api/v1/inventory/{manual_id}").status_code == 204


def test_an_unknown_item_is_404(client: TestClient) -> None:
    assert client.get("/api/v1/inventory/items/nope").status_code == 404
    assert client.patch("/api/v1/inventory/items/nope", json={}).status_code == 404


# --- the names the catalogues use -----------------------------------------------------------


def _names(c: TestClient, catalogue: str, counts: dict[tuple[str, str], int]) -> None:
    rt = runtime_of(c)

    async def go() -> None:
        async with rt.sessionmaker.begin() as s:
            source_id = next(src.id for src in rt.sources.values() if src.name == "kev")
            await replace_names(s, rt.site_ids["default"], source_id, catalogue, counts, T0)

    call(c, go)


def test_names_are_replaced_per_source(make_client: Callable[..., TestClient]) -> None:
    c = make_client(sources=_source(NOV_01))
    _names(c, "kev", {("fortinet", "fortios"): 2, ("acme", "vpn"): 1})
    _names(c, "kev", {("fortinet", "fortios"): 3})

    async def go() -> list[CatalogueName]:
        async with runtime_of(c).sessionmaker() as s:
            return list(await s.scalars(select(CatalogueName)))

    rows = call(c, go)
    assert [(r.vendor, r.product, r.entries) for r in rows] == [("fortinet", "fortios", 3)]


def test_names_are_searched_and_counted(make_client: Callable[..., TestClient]) -> None:
    c = make_client(sources=_source(NOV_01))
    _wait_for(c, lambda: bool(c.get("/api/v1/inventory/names").json()))
    _names(
        c, "kev", {("fortinet", "fortios"): 2, ("fortinet", "fortiproxy"): 1, ("acme", "vpn"): 7}
    )
    found = c.get("/api/v1/inventory/names", params={"q": "forti"}).json()
    assert [(n["vendor"], n["product"]) for n in found] == [
        ("fortinet", "fortios"),
        ("fortinet", "fortiproxy"),
    ]
    assert found[0]["entries"] == {"kev": 2}
    top = c.get("/api/v1/inventory/names", params={"limit": 1}).json()
    assert [(n["vendor"], n["product"]) for n in top] == [("acme", "vpn")]
    assert c.get("/api/v1/inventory/names", params={"limit": 500}).status_code == 422


def test_the_item_says_how_many_entries_its_names_have(
    make_client: Callable[..., TestClient],
) -> None:
    c = make_client(sources=_source(NOV_01))
    _wait_for(c, lambda: bool(c.get("/api/v1/inventory/names").json()))
    item_id = _create(c, aliases=[{"vendor": "Fortinet", "product": "FortiOS-6"}]).json()["id"]
    known = c.get(f"/api/v1/inventory/items/{item_id}").json()["names_known"]
    assert known == {"kev": 2}
    other = _create(c, vendor="Nobody", product="Nothing").json()["id"]
    assert c.get(f"/api/v1/inventory/items/{other}").json()["names_known"] == {}


# --- evaluated right after a change ---------------------------------------------------------


def _wait_for(client: TestClient, predicate: Callable[[], bool]) -> None:
    for _ in range(200):
        if predicate():
            return
        call(client, lambda: asyncio.sleep(0.05))
    raise AssertionError("condition not reached")


def _events(c: TestClient) -> list[Event]:
    async def go() -> list[Event]:
        async with runtime_of(c).sessionmaker() as s:
            return list(await s.scalars(select(Event)))

    return call(c, go)  # type: ignore[no-any-return]


def test_a_new_product_is_evaluated_without_waiting_for_the_next_poll(
    make_client: Callable[..., TestClient],
) -> None:
    c = make_client(sources=_source(NOV_01))
    _wait_for(c, lambda: bool(c.get("/api/v1/inventory/names").json()))
    assert _events(c) == []
    item_id = _create(c).json()["id"]
    _wait_for(c, lambda: any(e.type == "kev.baseline" for e in _events(c)))
    # the events go first, the matches are recorded right after: wait for both
    _wait_for(c, lambda: c.get(f"/api/v1/inventory/items/{item_id}").json()["evaluated"]["kev"])
    detail = c.get(f"/api/v1/inventory/items/{item_id}").json()
    assert [m["cve"] for m in detail["matches"]["kev"]] == ["CVE-2099-0001", "CVE-2099-0002"]
    assert detail["evaluated"]["kev"] is True


def test_the_wait_says_why_it_ended() -> None:
    class Ctx:
        def __init__(self, stop: bool) -> None:
            self.stop = stop

        async def pause(self, seconds: float) -> bool:
            await asyncio.sleep(seconds)
            return self.stop

    async def go() -> list[str]:
        core = FeedCore(None, "site", "source")  # type: ignore[arg-type]
        out = [await core.wait(Ctx(False), 0.01)]  # type: ignore[arg-type]
        out.append(await core.wait(Ctx(True), 0.01))  # type: ignore[arg-type]
        core.changed.set()
        out.append(await core.wait(Ctx(False), 5))  # type: ignore[arg-type]
        assert not core.changed.is_set()
        return out

    assert asyncio.run(go()) == ["timer", "stop", "inventory"]
