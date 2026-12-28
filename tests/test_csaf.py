"""CSAF vendor advisories matched against the inventory (ADR 0021, 0027).

Documents are synthetic, in the CSAF 2.0 structure (product tree, product status,
scores): vendors, products and identifiers are invented.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx2 as httpx
import pytest
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import CsafMatch, Event, Source
from teufelsberg.feeds import FeedCore
from teufelsberg.feeds.csaf import (
    Change,
    CsafFeed,
    FeedError,
    _batch,
    changes,
    document,
    evaluate,
    parse_advisory,
    record,
    store,
)
from teufelsberg.feeds.versions import in_range, same_version
from teufelsberg.plugins.api import EventIn

from .ingest_support import call, runtime_of

T0 = datetime(2026, 11, 25, 12, tzinfo=UTC)
PLC = {"vendor": "Acme Automation", "product": "ProLogic PLC", "version": "2.4"}
HMI = {"vendor": "Acme Automation", "product": "ViewPanel", "version": "3.1"}
NOVERSION = {"vendor": "Acme Automation", "product": "Gateway"}
FAMILY = {"vendor": "Acme Automation", "product": "ProLogic", "version": "2.4"}


def advisory(
    tracking: str = "TEST-2099-001",
    version: str = "1",
    products: list[tuple[str, str, str | None, str | None, str]] | None = None,
    cvss: float = 9.8,
) -> dict[str, Any]:
    """products: (vendor, product, version, range, status)."""
    rows = products or [
        ("Acme Automation", "ProLogic PLC", None, "vers:intdot/<2.5", "known_affected")
    ]
    branches: list[dict[str, Any]] = []
    status: dict[str, list[str]] = {}
    for n, (vendor, product, ver, rng, st) in enumerate(rows, start=1):
        pid = f"CSAFPID-{n:04d}"
        leaf = {
            "category": "product_version_range" if rng else "product_version",
            "name": rng or ver,
            "product": {"product_id": pid, "name": f"{product} {rng or ver}"},
        }
        branches.append(
            {
                "category": "vendor",
                "name": vendor,
                "branches": [{"category": "product_name", "name": product, "branches": [leaf]}],
            }
        )
        status.setdefault(st, []).append(pid)
    return {
        "document": {
            "category": "csaf_security_advisory",
            "csaf_version": "2.0",
            "title": f"Acme advisory {tracking}",
            "publisher": {
                "category": "vendor",
                "name": "Acme",
                "namespace": "https://acme.example",
            },
            "tracking": {
                "id": tracking,
                "version": version,
                "current_release_date": "2026-11-20T10:00:00Z",
                "initial_release_date": "2026-11-20T10:00:00Z",
                "status": "final",
                "revision_history": [],
            },
        },
        "product_tree": {"branches": branches},
        "vulnerabilities": [
            {
                "cve": "CVE-2099-1001",
                "product_status": status,
                "scores": [{"products": [], "cvss_v3": {"baseScore": cvss, "version": "3.1"}}],
            }
        ],
    }


def body(doc: dict[str, Any]) -> bytes:
    return json.dumps(doc).encode()


# --- versions -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("version", "expression", "answer"),
    [
        ("2.4", "vers:intdot/<2.5", True),
        ("2.5", "vers:intdot/<2.5", False),
        ("8.5", "vers:intdot/>=7.80|<9.80", True),
        ("7.0", "vers:intdot/>=7.80|<9.80", False),
        ("V2.9", "<V3.0", True),
        ("3.1", "<=v3.0", False),
        ("R15B", "<R16B", True),
        ("1.0", "vers:all/*", True),
        ("2.0", "vers:intdot/=1.0|=2.0", True),
        ("3.1", "<R16B", None),  # a number against a letter run: cannot tell
        ("4.0", "<V4.0_SP3", None),  # a service-pack suffix: cannot tell
        ("unknown", "<6.9", None),
    ],
)
def test_version_ranges(version: str, expression: str, answer: bool | None) -> None:
    assert in_range(version, expression) is answer


@pytest.mark.parametrize(
    ("version", "listed", "answer"),
    [
        ("5.4", "All_5.x", True),
        ("6.4", "All_5.x", False),
        ("8.0.0", "8.0", True),
        ("8.1", "8.0", False),
    ],
)
def test_listed_versions(version: str, listed: str, answer: bool | None) -> None:
    assert same_version(version, listed) is answer


# --- documents ------------------------------------------------------------------------


def test_only_affected_products_count() -> None:
    doc = advisory(
        products=[
            ("Acme Automation", "ProLogic PLC", None, "vers:intdot/<2.5", "known_affected"),
            ("Acme Automation", "ViewPanel", "3.1", None, "fixed"),
        ]
    )
    parsed = parse_advisory(body(doc))
    assert parsed.tracking_id == "TEST-2099-001"
    assert parsed.cvss == 9.8
    assert parsed.cves == ["CVE-2099-1001"]
    assert [(p.vendor, p.product, p.range) for p in parsed.products] == [
        ("acme automation", "prologic plc", "vers:intdot/<2.5")
    ]


@pytest.mark.parametrize(
    ("raw", "code"),
    [(b"nope", "not_json"), (b"{}", "invalid_document"), (b'{"document": {}}', "invalid_document")],
)
def test_bad_documents_have_codes(raw: bytes, code: str) -> None:
    with pytest.raises(FeedError) as err:
        parse_advisory(raw)
    assert err.value.code == code


# --- fetching -------------------------------------------------------------------------

BASE = "https://csaf.acme.example/.well-known/csaf/"
DOC_URL = BASE + "white/2026/test-2099-001.json"


def _provider(doc: bytes, *, digest: str | None = None, rolie: bool = False) -> httpx.MockTransport:
    digest = digest if digest is not None else hashlib.sha512(doc).hexdigest()

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.endswith("provider-metadata.json"):
            dist = (
                {"rolie": {"feeds": [{"tlp_label": "WHITE", "url": BASE + "feed.json"}]}}
                if rolie
                else {"directory_url": BASE + "white/"}
            )
            return httpx.Response(200, json={"distributions": [dist]})
        if url.endswith("changes.csv"):
            return httpx.Response(
                200, text='"2026/test-2099-001.json","2026-11-20T10:00:00+00:00"\n'
            )
        if url.endswith("feed.json"):
            entry = {
                "id": "TEST-2099-001",
                "updated": "2026-11-20T10:00:00Z",
                "content": {"type": "application/json", "src": DOC_URL},
                "link": [{"rel": "hash", "href": DOC_URL + ".sha512"}],
            }
            return httpx.Response(200, json={"feed": {"entry": [entry]}})
        if url == DOC_URL:
            return httpx.Response(200, content=doc)
        if url == DOC_URL + ".sha512" and digest:
            return httpx.Response(200, text=f"{digest}  test-2099-001.json\n")
        return httpx.Response(404)

    return httpx.MockTransport(handler)


@pytest.mark.parametrize("rolie", [False, True])
def test_discovery_and_hash(rolie: bool) -> None:
    doc = body(advisory())

    async def go() -> None:
        async with httpx.AsyncClient(transport=_provider(doc, rolie=rolie)) as http:
            found = await changes(http, BASE + "provider-metadata.json", T0 - timedelta(days=30))
            assert [c.url for c in found] == [DOC_URL]
            assert await document(http, found[0], require_hash=True) == doc
            assert await changes(http, BASE + "provider-metadata.json", T0) == []  # cursor

    asyncio.run(go())


@pytest.mark.parametrize(("digest", "code"), [("0" * 128, "hash_mismatch"), ("", "hash_missing")])
def test_hash_problems_refuse_the_document(digest: str, code: str) -> None:
    doc = body(advisory())

    async def go() -> None:
        async with httpx.AsyncClient(transport=_provider(doc, digest=digest)) as http:
            with pytest.raises(FeedError) as err:
                await document(http, Change(DOC_URL, T0), require_hash=True)
            assert err.value.code == code

    asyncio.run(go())


def test_plain_http_is_refused() -> None:
    async def go() -> None:
        async with httpx.AsyncClient(transport=_provider(b"{}")) as http:
            with pytest.raises(FeedError) as err:
                await changes(http, "http://csaf.acme.example/provider-metadata.json", T0)
            assert err.value.code == "insecure_url"

    asyncio.run(go())


def test_a_batch_never_splits_a_timestamp() -> None:
    a, b = T0, T0 + timedelta(hours=1)
    found = [Change("1", a), Change("2", b), Change("3", b), Change("4", b)]
    assert [c.url for c in _batch(found, 2)] == ["1"]
    assert [c.url for c in _batch(found, 10)] == ["1", "2", "3", "4"]


# --- matching, through a running feed ----------------------------------------------------


@pytest.fixture
def make_client(make_settings: Callable[..., Settings]) -> Iterator[Callable[..., TestClient]]:
    clients: list[Any] = []

    def make(folder: Path, *inventory: dict[str, Any]) -> TestClient:
        while clients:
            clients.pop().__exit__(None, None, None)
        settings = make_settings(
            sites=[{"name": "default", "inventory": list(inventory)}],
            sources=[
                {
                    "name": "advisories",
                    "plugin": "csaf",
                    "options": {"directory": str(folder), "interval_h": 168},
                }
            ],
        )
        cm = TestClient(create_app(settings))
        clients.append(cm)
        return cm.__enter__()

    yield make
    while clients:
        clients.pop().__exit__(None, None, None)


def _core(client: TestClient) -> FeedCore:
    rt = runtime_of(client)

    async def go() -> str:
        async with rt.sessionmaker() as s:
            row = (
                await s.execute(select(Source).where(Source.config_ref == "advisories"))
            ).scalar_one()
            return row.id

    return FeedCore(rt.sessionmaker, rt.site_ids["default"], call(client, go))


def _ready(client: TestClient) -> bool:
    """The feed's first poll has finished: its heartbeat set the source ``ok``."""

    async def go() -> str:
        async with runtime_of(client).sessionmaker() as s:
            row = (
                await s.execute(select(Source).where(Source.config_ref == "advisories"))
            ).scalar_one()
            return row.status

    return bool(call(client, go) == "ok")


def _events(client: TestClient) -> list[Event]:
    async def go() -> list[Event]:
        async with runtime_of(client).sessionmaker() as s:
            return list((await s.execute(select(Event).order_by(Event.received_at))).scalars())

    return list(call(client, go))


def _wait(client: TestClient, predicate: Callable[[], bool]) -> None:
    for _ in range(100):
        if predicate():
            return
        call(client, lambda: asyncio.sleep(0.05))
    raise AssertionError("condition not reached")


def _feed(client: TestClient, *docs: dict[str, Any], ot: bool = True) -> list[EventIn]:
    """Store the documents and evaluate, as a poll does. It waits for the feed's own first
    poll to finish: one running alongside could evaluate the stored documents first and
    record their matches, and this evaluation would then return nothing (nightly CI,
    8 December: ``[event] = _feed(...)`` got no event)."""
    _wait(client, lambda: _ready(client))
    core = _core(client)

    async def go() -> list[EventIn]:
        for doc in docs:
            async with core.sessionmaker.begin() as s:
                await store(
                    s,
                    core,
                    "acme",
                    "https://acme.example/x.json",
                    ot,
                    parse_advisory(body(doc)),
                    T0,
                )
        async with core.sessionmaker() as s:
            evaluation = await evaluate(s, core, T0)
        async with core.sessionmaker.begin() as s:
            await record(s, evaluation, T0)
        return evaluation.events

    return list(call(client, go))


def test_the_feed_reads_a_folder_and_gives_one_baseline_per_item(
    make_client: Callable[..., TestClient], tmp_path: Path
) -> None:
    (tmp_path / "a.json").write_bytes(body(advisory()))
    client = make_client(tmp_path, PLC, HMI)
    _wait(client, lambda: len(_events(client)) == 1 and _ready(client))
    [event] = _events(client)
    assert event.type == "csaf.baseline"
    assert event.target == "acme automation prologic plc"
    assert event.attributes["count"] == 1
    assert event.attributes["certain"] == 1
    assert event.attributes["ot"] is True


def test_two_evaluations_that_overlap_record_one_match(
    make_client: Callable[..., TestClient], tmp_path: Path
) -> None:
    """A poll and an inventory change (or a test) that evaluate at the same time both
    find the new match: the second to record it skips it instead of failing."""
    client = make_client(tmp_path, PLC)
    _wait(client, lambda: _ready(client))
    core = _core(client)

    async def go() -> int:
        async with core.sessionmaker.begin() as s:
            await store(
                s,
                core,
                "acme",
                "https://acme.example/x.json",
                True,
                parse_advisory(body(advisory())),
                T0,
            )
        async with core.sessionmaker() as s:
            first = await evaluate(s, core, T0)
        async with core.sessionmaker() as s:
            second = await evaluate(s, core, T0)
        assert len(first.matches) == len(second.matches) == 1
        async with core.sessionmaker.begin() as s:
            await record(s, first, T0)
        async with core.sessionmaker.begin() as s:
            await record(s, second, T0)  # no UNIQUE constraint failure
        async with core.sessionmaker() as s:
            return len((await s.scalars(select(CsafMatch))).all())

    assert call(client, go) == 1


def test_kev_and_euvd_matches_are_recorded_once_too(
    make_client: Callable[..., TestClient], tmp_path: Path
) -> None:
    from teufelsberg.db.engine import add_new
    from teufelsberg.db.models import EuvdMatch, InventoryItem, KevMatch

    client = make_client(tmp_path, PLC)
    core = _core(client)

    async def go() -> tuple[int, int, int]:
        async with core.sessionmaker() as s:
            item = (await s.scalars(select(InventoryItem))).one()

        def rows() -> list[Any]:
            common = {"site_id": core.site_id, "inventory_item_id": item.id, "first_seen_at": T0}
            return [
                KevMatch(cve_id="CVE-2099-0001", **common),
                EuvdMatch(euvd_id="EUVD-2099-0001", cve_id="CVE-2099-0001", **common),
            ]

        async with core.sessionmaker.begin() as s:
            first = await add_new(s, rows())
        async with core.sessionmaker.begin() as s:
            again = await add_new(s, rows())
        async with core.sessionmaker() as s:
            kept = len((await s.scalars(select(KevMatch))).all()) + len(
                (await s.scalars(select(EuvdMatch))).all()
            )
        return first, again, kept

    assert call(client, go) == (2, 0, 2)


def test_new_advisories_and_revisions_raise_events(
    make_client: Callable[..., TestClient], tmp_path: Path
) -> None:
    client = make_client(tmp_path, PLC, HMI)
    _wait(client, lambda: _ready(client))
    assert _feed(client) == []  # first evaluation of both items, nothing listed yet
    [match] = _feed(client, advisory())
    assert match.type == "csaf.match"
    assert match.severity == 60  # CVSS 9.8, version certain
    assert match.target == "acme automation prologic plc / TEST-2099-001"
    assert match.attributes["version_certain"] is True
    assert match.attributes["cves"] == ["CVE-2099-1001"]
    assert _feed(client, advisory()) == []  # nothing new
    [updated] = _feed(client, advisory(version="2"))
    assert updated.type == "csaf.updated"
    assert updated.attributes["revision"] == "2"


def test_versions_outside_the_range_and_fixed_products_are_not_matched(
    make_client: Callable[..., TestClient], tmp_path: Path
) -> None:
    client = make_client(tmp_path, PLC, HMI)
    _wait(client, lambda: _ready(client))
    _feed(client)
    doc = advisory(
        tracking="TEST-2099-002",
        products=[
            ("Acme Automation", "ProLogic PLC", None, "vers:intdot/<2.0", "known_affected"),
            ("Acme Automation", "ViewPanel", "3.1", None, "fixed"),
        ],
    )
    assert _feed(client, doc) == []


def test_uncertain_matches_weigh_less(
    make_client: Callable[..., TestClient], tmp_path: Path
) -> None:
    client = make_client(tmp_path, NOVERSION, FAMILY)
    _wait(client, lambda: _ready(client))
    _feed(client)
    doc = advisory(
        tracking="TEST-2099-003",
        products=[
            ("Acme Automation", "Gateway", None, "vers:intdot/<1.0", "known_affected"),
            ("Acme Automation", "ProLogic PLC", None, "vers:intdot/<2.5", "known_affected"),
        ],
        cvss=7.5,
    )
    events = {e.target: e for e in _feed(client, doc)}
    gateway = events["acme automation gateway / TEST-2099-003"]
    family = events["acme automation prologic / TEST-2099-003"]
    for event in (gateway, family):
        assert event.attributes["version_certain"] is False
        assert event.severity == 35  # CVSS 7.5 (50) minus the uncertainty


def test_a_removed_item_takes_its_matches_with_it(
    make_client: Callable[..., TestClient], tmp_path: Path
) -> None:
    (tmp_path / "a.json").write_bytes(body(advisory()))
    client = make_client(tmp_path, PLC)
    _wait(client, lambda: len(_events(client)) == 1 and _ready(client))
    client = make_client(tmp_path)  # restart without the item

    async def go() -> list[CsafMatch]:
        async with runtime_of(client).sessionmaker() as s:
            return list((await s.execute(select(CsafMatch))).scalars())

    assert call(client, go) == []


def test_registered_as_a_core_feed() -> None:
    from teufelsberg.feeds import core_feeds

    assert core_feeds()["csaf"] is CsafFeed
    assert CsafFeed.source_class == "vulnerability-feed"
