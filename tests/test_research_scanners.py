"""Research scanners recognised by forward-confirmed reverse DNS (ADR 0070, point 2): a PTR
name ending with a listed suffix AND resolving back to the same address. Bounded, cached,
can be turned off, and "unknown" is never "not a scanner"."""

from __future__ import annotations

import asyncio
import ipaddress
from collections.abc import Callable, Iterator
from importlib import resources

import pytest
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg import network_context as nc
from teufelsberg.db.models import SiteState
from teufelsberg.yamlload import safe_load

from .ingest_support import call, runtime_of
from .test_ai_triage import SCANNER, _ready, canary_hit, first_event, make_triage_client  # noqa: F401

CENSYS = "166.113.0.203.censys-scanner.com"


class Dns:
    """A resolver that answers from tables and counts the questions."""

    def __init__(self, ptr: dict[str, str], forward: dict[str, set[str]], delay: float = 0) -> None:
        self.ptrs, self.forwards, self.delay = ptr, forward, delay
        self.asked: list[str] = []

    async def ptr(self, ip: str) -> str | None:
        self.asked.append(f"ptr {ip}")
        await asyncio.sleep(self.delay)
        return self.ptrs.get(ip)

    async def forward(self, name: str) -> set[str]:
        self.asked.append(f"a {name}")
        return self.forwards.get(name, set())


def _lookup(dns: Dns, enabled: bool = True) -> nc.ScannerLookup:
    return nc.ScannerLookup(enabled, ptr=dns.ptr, forward=dns.forward, only_global=False)


# --- the list ---------------------------------------------------------------------------------


def test_every_listed_scanner_is_documented() -> None:
    text = resources.files("teufelsberg.data").joinpath("research_scanners.yaml").read_text()
    items = safe_load(text)["scanners"]
    assert items
    for item in items:
        assert item["url"].startswith("https://"), item
        # each suffix entered after a real PTR was forward-confirmed (ADR 0070)
        assert "forward-confirmed" in item["checked"], item
    assert {s.operator for s in nc.scanners()} >= {"Censys", "Shodan"}


@pytest.mark.parametrize(
    ("name", "operator"),
    [
        (CENSYS, "Censys"),
        ("census9.shodan.io.", "Shodan"),
        ("shodan.io", None),  # the domain itself is no scanner host
        ("evilshodan.io", None),  # a whole label, not a string end
        ("x.censys-scanner.com.attacker.example", None),
        ("181.202.246.35.bc.googleusercontent.com", None),  # hosting, not a scanner
    ],
)
def test_a_suffix_matches_whole_labels(name: str, operator: str | None) -> None:
    found = nc.match(name)
    assert (found.operator if found else None) == operator


# --- the lookup ---------------------------------------------------------------------------------


def test_confirmed_both_ways_is_a_scanner() -> None:
    dns = Dns({SCANNER: CENSYS}, {CENSYS: {SCANNER}})
    found = asyncio.run(_lookup(dns).lookup(SCANNER))
    assert found.state == "scanner"
    assert found.scanner is not None
    assert found.scanner.operator == "Censys"
    assert found.name == CENSYS


def test_a_ptr_anyone_could_write_is_not_enough() -> None:
    """The owner of an address controls its PTR: one that does not resolve back is no
    proof."""
    dns = Dns({SCANNER: CENSYS}, {CENSYS: {"198.51.100.9"}})
    assert asyncio.run(_lookup(dns).lookup(SCANNER)) == nc.NONE


def test_an_unlisted_name_costs_no_forward_query() -> None:
    dns = Dns({SCANNER: "host.example.net"}, {})
    assert asyncio.run(_lookup(dns).lookup(SCANNER)) == nc.NONE
    assert dns.asked == [f"ptr {SCANNER}"]


def test_off_means_unknown_and_no_query() -> None:
    dns = Dns({SCANNER: CENSYS}, {CENSYS: {SCANNER}})
    assert asyncio.run(_lookup(dns, enabled=False).lookup(SCANNER)) == nc.UNKNOWN
    assert dns.asked == []


def test_a_slow_resolver_gives_unknown(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(nc, "TIMEOUT_S", 0.05)
    dns = Dns({SCANNER: CENSYS}, {CENSYS: {SCANNER}}, delay=1)
    assert asyncio.run(_lookup(dns).lookup(SCANNER)) == nc.UNKNOWN


def test_answers_are_cached_and_lookups_capped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(nc, "PER_MINUTE", 3)
    dns = Dns({}, {})
    lookup = _lookup(dns)

    async def many() -> list[str]:
        out = []
        for i in range(5):
            out.append((await lookup.lookup(f"203.0.113.{i}")).state)
        out.append((await lookup.lookup("203.0.113.0")).state)  # cached
        return out

    states = asyncio.run(many())
    assert states == ["none", "none", "none", "unknown", "unknown", "none"]
    assert len(dns.asked) == 3
    assert lookup.cached("203.0.113.0") == nc.NONE
    assert lookup.cached("203.0.113.4") == nc.UNKNOWN


def test_private_addresses_are_never_looked_up() -> None:
    dns = Dns({}, {})
    lookup = nc.ScannerLookup(True, ptr=dns.ptr, forward=dns.forward)
    assert asyncio.run(lookup.lookup("10.0.0.1")) == nc.NONE
    assert asyncio.run(lookup.lookup(SCANNER)) == nc.NONE  # documentation range
    assert dns.asked == []


# --- on the pages -------------------------------------------------------------------------------


@pytest.fixture
def client(make_triage_client: Callable[..., TestClient]) -> Iterator[TestClient]:  # noqa: F811
    with make_triage_client() as c:
        _ready(c, role=False)
        dns = Dns({SCANNER: CENSYS}, {CENSYS: {SCANNER}})
        runtime_of(c).scanners = _lookup(dns)
        yield c


def test_the_pages_say_it_is_a_research_scanner(client: TestClient) -> None:
    canary_hit(client)
    event = first_event(client)
    page = client.get(f"/events/{event}").text
    assert "Research scanner" in page
    assert "Censys, reverse DNS confirmed" in page
    assert "the scan is not aimed at you. It still counts as a hostile event." in page
    assert 'href="https://docs.censys.com/docs/opt-out-of-data-collection"' in page
    episode = client.get(f"/episodes/{event}").text
    assert "Research scanner: Censys, reverse DNS confirmed" in episode


def test_nothing_is_stored_and_the_level_does_not_move(client: TestClient) -> None:
    canary_hit(client)
    event = first_event(client)
    rt = runtime_of(client)

    async def state() -> list[tuple[int, str]]:
        async with rt.sessionmaker() as s:
            return [(x.level, x.confidence) for x in await s.scalars(select(SiteState))]

    before = call(client, state)
    assert "Research scanner" in client.get(f"/events/{event}").text
    assert "censys" not in str(client.get(f"/api/v1/events/{event}").json()).lower()
    assert call(client, state) == before


def test_the_sites_own_address_is_not_looked_up(client: TestClient) -> None:
    rt = runtime_of(client)
    canary_hit(client)
    event = first_event(client)
    rt.ingest.indicators.set_own(rt.site_ids["default"], (ipaddress.ip_network(f"{SCANNER}/32"),))
    assert "Research scanner" not in client.get(f"/events/{event}").text
