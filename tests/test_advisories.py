"""CERT advisories over RSS/Atom. Feeds are synthetic, in the RSS 2.0 and Atom layouts;
titles, vendors and CVEs are invented or come from the synthetic KEV fixtures."""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx2 as httpx
import pytest
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import AdvisorySeen, Event, KevMatch, Source
from teufelsberg.feeds import FeedCore, core_feeds
from teufelsberg.feeds.advisories import (
    AdvisoriesFeed,
    AdvisoriesOptions,
    Entry,
    evaluate,
    parse_feed,
    record,
)
from teufelsberg.feeds.http import FeedError, get
from teufelsberg.plugins.api import EventIn

from .ingest_support import call, runtime_of

KEV = Path(__file__).parent / "fixtures" / "kev" / "kev-2026-11-01.json"
FORTI = {"vendor": "Fortinet", "product": "FortiOS", "version": "7.4.3"}
HP = {"vendor": "HP", "product": "LaserJet"}
NOW = datetime(2026, 11, 25, 15, tzinfo=UTC)


def rss(*items: tuple[str, str, str]) -> bytes:
    """items: (guid, title, description)."""
    body = "".join(
        f"<item><title>{t}</title><link>https://cert.example/{g}</link><guid>{g}</guid>"
        f"<pubDate>Tue, 25 Nov 2026 10:00:00 +0100</pubDate>"
        f"<description><![CDATA[<p>{d}</p>]]></description></item>"
        for g, t, d in items
    )
    head = '<?xml version="1.0"?><rss version="2.0"><channel><title>CERT</title>'
    return f"{head}{body}</channel></rss>".encode()


ATOM_FEED = b"""<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom"><title>Vendor PSIRT</title>
<entry><id>urn:psirt:1</id><title>Fortinet FortiOS: heap overflow in sslvpnd</title>
<link rel="alternate" href="https://psirt.example/1"/><updated>2026-11-24T08:00:00Z</updated>
<summary type="html">&lt;b&gt;Upgrade now&lt;/b&gt; CVE-2099-0777</summary></entry></feed>"""


# --- parsing --------------------------------------------------------------------------


def test_rss_and_atom_entries() -> None:
    [entry] = parse_feed(
        "cert",
        rss(("a1", "Vulnerabilità in prodotti Fortinet", "Rif. CVE-2099-0001 e cve-2099-0002")),
    )
    assert entry.title == "Vulnerabilità in prodotti Fortinet"
    assert entry.link == "https://cert.example/a1"
    assert entry.published == datetime(2026, 11, 25, 9, tzinfo=UTC)
    assert entry.cves == ["CVE-2099-0001", "CVE-2099-0002"]
    assert "<p>" not in entry.text
    [atom] = parse_feed("psirt", ATOM_FEED)
    assert atom.key == "urn:psirt:1"
    assert atom.link == "https://psirt.example/1"
    assert atom.cves == ["CVE-2099-0777"]
    assert "<b>" not in atom.text


@pytest.mark.parametrize(
    ("raw", "code"),
    [
        (b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><rss>&a;</rss>', "unsafe_xml"),
        (b'<!doctype rss SYSTEM "file:///etc/passwd"><rss/>', "unsafe_xml"),
        (b"<rss><channel>", "invalid_feed"),
        (b"<html><body>not a feed</body></html>", "invalid_feed"),
    ],
)
def test_unsafe_and_bad_feeds_are_refused(raw: bytes, code: str) -> None:
    with pytest.raises(FeedError) as err:
        parse_feed("x", raw)
    assert err.value.code == code


def test_only_web_links_are_kept() -> None:
    raw = rss(("g", "t", "d")).replace(b"https://cert.example/g", b"javascript:alert(1)")
    [entry] = parse_feed("x", raw)
    assert entry.link is None


def test_plain_http_feeds_are_refused() -> None:
    async def go() -> None:
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(lambda r: httpx.Response(200))
        ) as http:
            with pytest.raises(FeedError) as err:
                await get(http, "http://cert.example/feed", 1000)
            assert err.value.code == "insecure_url"

    asyncio.run(go())


def test_defaults_name_csirt_italia_and_cert_agid() -> None:
    names = [f.name for f in AdvisoriesOptions().feeds]
    assert names == ["csirt-italia", "cert-agid"]


# --- matching -------------------------------------------------------------------------


@pytest.fixture
def client(make_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    settings = make_settings(
        sites=[{"name": "default", "inventory": [FORTI, HP]}],
        sources=[
            {"name": "kev", "plugin": "kev", "options": {"file": str(KEV), "interval_h": 168}},
            # a feed list that cannot be fetched in tests: the source exists, its runs fail
            {
                "name": "advisories",
                "plugin": "advisories",
                "options": {"feeds": [], "interval_h": 48},
            },
        ],
    )
    with TestClient(create_app(settings)) as c:
        _wait(c, lambda: _kev_matches(c) == 2)
        yield c


def _wait(client: TestClient, predicate: Callable[[], bool]) -> None:
    for _ in range(100):
        if predicate():
            return
        call(client, lambda: asyncio.sleep(0.05))
    raise AssertionError("condition not reached")


def _kev_matches(client: TestClient) -> int:
    async def go() -> int:
        async with runtime_of(client).sessionmaker() as s:
            return len((await s.execute(select(KevMatch))).scalars().all())

    return int(call(client, go))


def _core(client: TestClient) -> FeedCore:
    rt = runtime_of(client)

    async def go() -> str:
        async with rt.sessionmaker() as s:
            row = (
                await s.execute(select(Source).where(Source.config_ref == "advisories"))
            ).scalar_one()
            return row.id

    return FeedCore(rt.sessionmaker, rt.site_ids["default"], call(client, go))


def _run(client: TestClient, entries: list[Entry], when: datetime = NOW) -> list[EventIn]:
    core = _core(client)

    async def go() -> list[EventIn]:
        async with core.sessionmaker() as s:
            evaluation = await evaluate(s, core, entries, when - timedelta(days=14), when)
        async with core.sessionmaker.begin() as s:
            await record(s, core, evaluation, 44, when)
        return evaluation.events

    return list(call(client, go))


def _entries(*items: tuple[str, str, str]) -> list[Entry]:
    return parse_feed("csirt-italia", rss(*items))


def test_first_run_is_a_baseline(client: TestClient) -> None:
    [baseline] = _run(client, _entries(("old", "Fortinet FortiOS: aggiornamenti", "Patch")))
    assert baseline.type == "advisory.baseline"
    assert baseline.attributes["count"] == 1
    assert _run(client, _entries(("old", "Fortinet FortiOS: aggiornamenti", "Patch"))) == []


def test_cve_product_and_vendor_matches(client: TestClient) -> None:
    _run(client, _entries(("seed", "Nothing relevant", "Nothing")))  # first run, nothing matched
    events = _run(
        client,
        _entries(
            ("c", "Aggiornamenti di sicurezza", "Corrette CVE-2099-0002 e altre"),
            ("p", "Bollettino settimanale", "Vulnerabilità in Fortinet FortiOS 7.4"),
            ("v", "Vulnerabilità in prodotti Fortinet", "Dettagli nel bollettino"),
            ("n", "Campagna phishing a tema INPS", "Nessun prodotto"),
        ),
    )
    kinds = {e.attributes["title"]: (e.attributes["match"], e.severity) for e in events}
    assert kinds == {
        "Aggiornamenti di sicurezza": ("cve", 30),
        "Bollettino settimanale": ("product", 25),
        "Vulnerabilità in prodotti Fortinet": ("vendor", 15),
    }
    cve = next(e for e in events if e.attributes["match"] == "cve")
    assert cve.type == "advisory.mention"
    assert cve.target is not None
    assert cve.target.startswith("fortinet fortios / csirt-italia ")
    assert cve.attributes["cves"] == ["CVE-2099-0002"]
    assert cve.attributes["link"] == "https://cert.example/c"


def test_short_vendor_names_and_partial_words_do_not_match(client: TestClient) -> None:
    _run(client, _entries(("seed", "x", "x")))
    events = _run(
        client,
        _entries(
            ("hp", "HP: avviso generico", "Nessun prodotto citato"),  # vendor alone, 2 letters
            ("w", "Fortinetwork news", "FortiOSX"),  # not whole words
        ),
    )
    assert events == []
    [laser] = _run(client, _entries(("hp2", "Stampanti", "Aggiornare HP LaserJet Pro")))
    assert laser.attributes["match"] == "product"


def test_old_entries_and_repeats_are_skipped(client: TestClient) -> None:
    _run(client, _entries(("seed", "x", "x")))
    old = _entries(("o", "Fortinet FortiOS", "x"))
    stale = [Entry(e.feed, e.key, e.title, e.link, NOW - timedelta(days=30), e.text) for e in old]
    assert _run(client, stale) == []
    [fresh] = _run(client, _entries(("f", "Fortinet FortiOS", "x")))
    assert fresh.attributes["match"] == "product"
    assert _run(client, _entries(("f", "Fortinet FortiOS", "x"))) == []


def test_seen_entries_are_pruned(client: TestClient) -> None:
    _run(client, _entries(("a", "x", "x")))
    _run(client, _entries(("b", "x", "x")), when=NOW + timedelta(days=60))

    async def go() -> int:
        async with runtime_of(client).sessionmaker() as s:
            return len((await s.execute(select(AdvisorySeen))).scalars().all())

    assert call(client, go) == 1


def test_registered_as_a_core_feed(client: TestClient) -> None:
    assert core_feeds()["advisories"] is AdvisoriesFeed
    assert AdvisoriesFeed.source_class == "vulnerability-feed"

    async def events() -> list[Event]:
        async with runtime_of(client).sessionmaker() as s:
            return list((await s.execute(select(Event))).scalars())

    assert all(e.type != "advisory.mention" for e in call(client, events))
