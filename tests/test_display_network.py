# ruff: noqa: F811  (the client fixture comes from test_display_api)
"""The network of an address on the live display (ADR 0070): the most active
organisations, research scanners marked from answers already known, and the network key
the page uses to make neighbours one row. Context only: nothing is hidden."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from starlette.testclient import TestClient

from teufelsberg import display_data
from teufelsberg import network_context as nc
from teufelsberg.geoip import Organisation
from teufelsberg.proxy_ranges import ProxyRanges, checked

from .ingest_support import call, runtime_of
from .test_display_api import _add, client  # noqa: F401
from .test_display_feed import EVENTS, _node

SCANNER = "203.0.113.20"


class Orgs:
    def __init__(self, available: bool = True) -> None:
        self.available = available

    def organisation(self, ip: str) -> Organisation | None:
        if ip.startswith("203.0.113."):
            return Organisation(64500, "Example Hosting")
        if ip.startswith("198.51.100."):
            return Organisation(64501, "Example Telecom")
        return None

    def status(self) -> dict[str, Any]:
        return {"available": self.available}


def _summary(c: TestClient) -> dict[str, Any]:
    display_data.forget(runtime_of(c))
    r = c.get("/api/v1/display/summary", params={"site": "default"})
    assert r.status_code == 200, r.text
    return dict(r.json())


def _feed(c: TestClient) -> list[dict[str, Any]]:
    r = c.get("/api/v1/display/feed", params={"site": "default"})
    assert r.status_code == 200, r.text
    return list(r.json()["items"])


def _scanner_known(c: TestClient) -> None:
    """A lookup made elsewhere (an event's page): the display only reads its answer."""
    rt = runtime_of(c)

    async def ptr(ip: str) -> str | None:
        return "20.113.0.203.censys-scanner.com" if ip == SCANNER else None

    async def forward(name: str) -> set[str]:
        return {SCANNER}

    rt.scanners = nc.ScannerLookup(True, ptr=ptr, forward=forward, only_global=False)
    lookup = rt.scanners

    async def go() -> None:
        await lookup.lookup(SCANNER)

    call(c, go)


def test_the_most_active_organisations(client: TestClient) -> None:
    runtime_of(client).organisations = Orgs()  # type: ignore[assignment]
    _scanner_known(client)
    _add(
        client,
        {"actor": "203.0.113.9", "count": 5},
        {"actor": SCANNER, "count": 2},
        {"actor": "198.51.100.1", "count": 3},
    )
    orgs = _summary(client)["organisations"]
    assert orgs["available"] is True
    assert orgs["items"] == [
        {"name": "Example Hosting (AS64500)", "count": 7, "addresses": 2, "scanners": 1},
        {"name": "Example Telecom (AS64501)", "count": 3, "addresses": 1, "scanners": 0},
    ]


def test_without_a_database_the_display_says_so(client: TestClient) -> None:
    runtime_of(client).organisations = None
    _add(client, {"actor": "203.0.113.9"})
    assert _summary(client)["organisations"] == {"available": False, "items": []}


def test_a_proxy_address_is_nobodys_organisation(client: TestClient, tmp_path: Path) -> None:
    rt = runtime_of(client)
    rt.organisations = Orgs()  # type: ignore[assignment]
    proxies = ProxyRanges(tmp_path, only_global=False)
    proxies.ranges["cloudflare"] = checked(["203.0.113.0/24"], False)
    rt.proxies = proxies
    _add(client, {"actor": "203.0.113.9", "count": 4}, {"actor": "198.51.100.1"})
    items = _summary(client)["organisations"]["items"]
    assert [o["name"] for o in items] == ["Example Telecom (AS64501)"]
    row = next(i for i in _feed(client) if i["actor"] == "203.0.113.9")
    assert row["proxy"] == "Cloudflare"
    assert row["organisation"] is None
    assert row["network"] is None


def test_a_feed_row_carries_its_network(client: TestClient) -> None:
    runtime_of(client).organisations = Orgs()  # type: ignore[assignment]
    _scanner_known(client)
    _add(client, {"actor": SCANNER}, {"actor": "203.0.113.9"})
    rows = {i["actor"]: i for i in _feed(client)}
    assert rows[SCANNER]["organisation"] == "Example Hosting (AS64500)"
    assert rows[SCANNER]["network"] == "as64500"
    assert rows[SCANNER]["scanner"] == "Censys"
    assert rows["203.0.113.9"]["network"] == "as64500"
    assert rows["203.0.113.9"]["scanner"] is None


def test_without_an_organisation_the_network_is_the_24(client: TestClient) -> None:
    runtime_of(client).organisations = None
    _add(client, {"actor": "203.0.113.9"})
    (row,) = _feed(client)
    assert row["network"] == "net203.0.113.0/24"
    assert row["network_label"] == "203.0.113.0/24"


def test_the_display_never_starts_a_lookup(client: TestClient) -> None:
    rt = runtime_of(client)
    asked: list[str] = []

    async def ptr(ip: str) -> str | None:
        asked.append(ip)
        return None

    async def forward(name: str) -> set[str]:
        return set()

    rt.scanners = nc.ScannerLookup(True, ptr=ptr, forward=forward, only_global=False)
    _add(client, {"actor": SCANNER})
    (row,) = _feed(client)
    _summary(client)
    assert row["scanner"] is None
    assert asked == []


def test_an_inside_actor_has_no_network(client: TestClient) -> None:
    runtime_of(client).organisations = Orgs()  # type: ignore[assignment]
    _add(client, {"actor": "192.0.2.7", "peer": "203.0.113.9"})
    (row,) = _feed(client)
    assert row["network"] is None
    assert row["scanner"] is None


# --- grouping in the page ----------------------------------------------------------------


def test_neighbours_of_one_network_are_one_row() -> None:
    g = _node(
        EVENTS
        + """
const n = {network: "as64500", network_label: "Example Hosting (AS64500)"};
const g = F.start(ev(1, 0, "ssh-bf", Object.assign({actor: "203.0.113.51"}, n)));
const fits = [];
for (const [i, a] of [[2, "203.0.113.52"], [3, "203.0.113.53"], [4, "203.0.113.52"]]) {
  const e = ev(i, i, "ssh-bf", Object.assign({actor: a}, n));
  fits.push(F.fits(g, e));
  F.add(g, e);
}
fits.push(F.fits(g, ev(9, 5, "ssh-bf", {actor: "198.51.100.9", network: "as64501"})));
fits.push(F.fits(g, ev(10, 5, "ssh-bf", {actor: "203.0.113.54"})));
console.log(JSON.stringify({fits: fits, actors: g.actors, count: g.count}));
"""
    )
    # another network, or an address whose network is not known: a row of its own
    assert g["fits"] == [True, True, True, False, False]
    assert g["actors"] == ["203.0.113.51", "203.0.113.52", "203.0.113.53"]
    assert g["count"] == 4


def test_a_neighbour_group_never_looks_calmer() -> None:
    g = _node(
        EVENTS
        + """
const n = {network: "as64500"};
const g = F.start(ev(1, 0, "ssh-bf", Object.assign({actor: "203.0.113.51", scanner: "Censys"}, n)));
F.add(g, ev(2, 1, "ssh-bf",
  Object.assign({actor: "203.0.113.52", scanner: "Censys", ioc: true}, n)));
const marked = g.scanner;
F.add(g, ev(3, 2, "ssh-bf", Object.assign({actor: "203.0.113.53"}, n)));
const other = F.fits(g, ev(4, 3, "ssh-bf", Object.assign({actor: "203.0.113.54",
  outcome: "not_blocked"}, n)));
console.log(JSON.stringify({marked: marked, scanner: g.scanner, ioc: g.ioc, other: other}));
"""
    )
    assert g["marked"] == "Censys"
    assert g["scanner"] is None  # one address that is not a scanner: no mark
    assert g["ioc"] is True
    assert g["other"] is False  # what got through keeps its own row


def test_inside_actors_never_group_by_network() -> None:
    out = _node(
        EVENTS
        + """
const g = F.start(ev(1, 0, "x", {actor: "192.0.2.7", actor_internal: true, network: "as1"}));
console.log(JSON.stringify(F.fits(g, ev(2, 1, "x", {actor: "192.0.2.8",
  actor_internal: true, network: "as1"}))));
"""
    )
    assert out is False
