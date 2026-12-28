"""ENISA EUVD exploited vulnerabilities. Entries are synthetic, in the layout of the
EUVD search API; IDs and CVEs are invented (2099), as in the KEV fixtures."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx2 as httpx
import pytest
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import EuvdMatch, Event, KevMatch
from teufelsberg.feeds import core_feeds
from teufelsberg.feeds.euvd import (
    EuvdFeed,
    build,
    evaluate,
    fetch_all,
    parse_page,
    record,
    version_answer,
)
from teufelsberg.feeds.http import FeedError
from teufelsberg.plugins.api import EventIn

from .ingest_support import call, runtime_of

KEV = Path(__file__).parent / "fixtures" / "kev" / "kev-2026-11-01.json"
FORTI = {"vendor": "Fortinet", "product": "FortiOS", "version": "7.4.3"}
NAS = {"vendor": "Synology", "product": "DSM"}
T0 = datetime(2026, 11, 25, 14, tzinfo=UTC)


def entry(
    n: int, cve: str, vendor: str, product: str, version: str | None, **extra: Any
) -> dict[str, Any]:
    return {
        "id": f"EUVD-2099-{n}",
        "description": extra.pop("description", "A test vulnerability."),
        "datePublished": "Nov 19, 2026, 4:27:10 PM",
        "baseScore": extra.pop("baseScore", 9.8),
        "aliases": f"{cve}\nGHSA-test-test-test\n",
        "exploitedSince": "Nov 25, 2026, 12:00:00 AM",
        "enisaIdProduct": [
            {
                "id": "00000000-0000-0000-0000-000000000000",
                "product": {"name": product, "vendor": {"name": vendor}},
                "product_version": version,
            }
        ],
        **extra,
    }


ENTRIES = [
    entry(1, "CVE-2099-0001", "Fortinet", "FortiOS", "7.0.0 <7.4.4"),  # also in KEV
    entry(101, "CVE-2099-0101", "fortinet", "fortios", "7.0.0 ≤7.4.3"),  # EUVD only
    entry(102, "CVE-2099-0102", "Fortinet", "FortiOS", "7.6.0 <7.6.2"),  # not our version
    entry(103, "CVE-2099-0103", "Synology", "DSM", "7.2"),  # no version declared
    entry(104, "CVE-2099-0104", "Microsoft", "Windows", "0 <10.0"),  # not in the inventory
]


def page(items: list[dict[str, Any]], total: int | None = None) -> bytes:
    return json.dumps({"items": items, "total": len(items) if total is None else total}).encode()


# --- the catalogue ----------------------------------------------------------------------


def test_entries_are_reduced_to_what_matching_needs() -> None:
    odd = [
        {
            "id": "EUVD-2099-200",
            "aliases": "GHSA-only\n",
            "enisaIdProduct": ENTRIES[0]["enisaIdProduct"],
        },
        {"id": "EUVD-2099-201", "aliases": "CVE-2099-0201\n"},  # no product
        {"id": "not-an-id", "aliases": "CVE-2099-0202\n"},
        "garbage",
    ]
    hostile = entry(
        5, "CVE-2099-0005", "Acme", "Box", None, description="from 192.0.2.7 " + "x" * 400
    )
    entries = build([*ENTRIES, *odd, hostile], len(ENTRIES) + len(odd) + 1)
    assert [e.id for e in entries] == [f"EUVD-2099-{n}" for n in (1, 101, 102, 103, 104, 5)]
    first = entries[0]
    assert (first.cve, first.base_score, first.exploited_since) == (
        "CVE-2099-0001",
        9.8,
        "2026-11-25",
    )
    assert first.products[0].vendor == "fortinet"
    assert "192.0.2.7" not in entries[-1].description
    assert len(entries[-1].description) == 200


@pytest.mark.parametrize(
    ("body", "code"),
    [
        (b"not json", "not_json"),
        (b'{"error": "No API endpoint"}', "invalid_catalogue"),
        (b'{"items": []}', "invalid_catalogue"),
    ],
)
def test_bad_pages_have_codes(body: bytes, code: str) -> None:
    with pytest.raises(FeedError) as err:
        parse_page(body)
    assert err.value.code == code


def test_a_partial_or_empty_catalogue_is_refused() -> None:
    with pytest.raises(FeedError) as err:
        build(ENTRIES[:2], 10)
    assert err.value.code == "incomplete_catalogue"
    with pytest.raises(FeedError) as err:
        build([{"id": "x"}], 1)
    assert err.value.code == "empty_catalogue"


@pytest.mark.parametrize(
    ("version", "listed", "answer"),
    [
        ("7.4.3", "7.0.0 <7.4.4", True),
        ("7.4.4", "7.0.0 <7.4.4", False),
        ("7.4.3", "7.0.0 ≤7.4.3", True),
        ("7.4.3", "0 <7.4.4", True),
        ("7.4.3", "n/a <7.0", False),
        ("7.4.3", "7.4.3", True),
        ("7.4.3", "7.2.1", False),
        ("7.4.3", "unspecified", None),
        (None, "7.0.0 <7.4.4", None),
        ("7.4.3", None, None),
        # formats seen in EUVD's exploited list (December 2026)
        ("3.2", "< 3.3", True),  # an end without a start: every version before it
        ("3.3", "< 3.3", False),
        ("2.1", "<= 2.1", True),
        ("7.0.3", "<7.1", True),
        ("X14.0.7", "n/a", None),  # no version given: cannot tell, never "not affected"
        ("X14.0.7", "N/A", None),
        ("X14.0.7", "-", None),
        ("X14.0.7", "all versions", None),
        ("X14.0.7", "Kernel", None),
        ("X14.0.7", "Android kernel", None),
        ("X14.0.7", "0 <publication", None),
        ("X14.0.7", "X14.0.7", True),
        ("X14.0.8", "X14.0.7", False),
    ],
)
def test_versions(version: str | None, listed: str | None, answer: bool | None) -> None:
    assert version_answer(version, listed) is answer


def test_paging_reads_every_page() -> None:
    seen: list[dict[str, str]] = []
    many = [entry(n, f"CVE-2099-{n:04d}", "Acme", "Box", None) for n in range(150)]

    def handler(request: httpx.Request) -> httpx.Response:
        params = dict(request.url.params)
        seen.append(params)
        start = int(params["page"]) * 100
        return httpx.Response(200, content=page(many[start : start + 100], total=150))

    async def go() -> int:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            return len(await fetch_all(http, "https://euvd.example/api/search", pause_s=0))

    assert asyncio.run(go()) == 150
    assert [(p["exploited"], p["size"], p["page"]) for p in seen] == [
        ("true", "100", "0"),
        ("true", "100", "1"),
    ]


def test_a_page_missing_midway_fails_the_run() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.params["page"] == "1":
            return httpx.Response(200, content=page([], total=150))
        return httpx.Response(200, content=page(ENTRIES, total=150))

    async def go() -> None:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            await fetch_all(http, "https://euvd.example/api/search", pause_s=0)

    with pytest.raises(FeedError) as err:
        asyncio.run(go())
    assert err.value.code == "incomplete_catalogue"


# --- running as a source ----------------------------------------------------------------


def _rows(client: TestClient, model: Any) -> list[Any]:
    async def go() -> list[Any]:
        async with runtime_of(client).sessionmaker() as s:
            return list((await s.execute(select(model))).scalars().all())

    return list(call(client, go))


def _wait(client: TestClient, predicate: Callable[[], bool]) -> None:
    for _ in range(200):
        if predicate():
            return
        call(client, lambda: asyncio.sleep(0.05))
    raise AssertionError("condition not reached")


@pytest.fixture
def euvd_file(tmp_path: Path) -> Path:
    path = tmp_path / "euvd.json"
    path.write_bytes(page(ENTRIES))
    return path


def _settings(make_settings: Callable[..., Settings], euvd_file: Path, *, kev: bool) -> Settings:
    sources: list[dict[str, Any]] = [
        {"name": "euvd", "plugin": "euvd", "options": {"file": str(euvd_file), "interval_h": 168}}
    ]
    if kev:
        sources.append(
            {"name": "kev", "plugin": "kev", "options": {"file": str(KEV), "interval_h": 168}}
        )
    return make_settings(sites=[{"name": "default", "inventory": [FORTI, NAS]}], sources=sources)


@pytest.fixture
def client(
    make_settings: Callable[..., Settings], euvd_file: Path, monkeypatch: pytest.MonkeyPatch
) -> Iterator[TestClient]:
    monkeypatch.setattr("teufelsberg.feeds.euvd.KEV_WAIT_S", 0.2)
    with TestClient(create_app(_settings(make_settings, euvd_file, kev=True))) as c:
        _wait(c, lambda: len(_rows(c, EuvdMatch)) == 3)
        yield c


def _events(client: TestClient, prefix: str) -> list[Event]:
    return [e for e in _rows(client, Event) if e.type.startswith(prefix)]


def test_only_what_kev_does_not_list_raises_an_event(client: TestClient) -> None:
    assert len(_rows(client, KevMatch)) == 3  # KEV went first (FortiOS twice, DSM once)
    matches = {m.cve_id: m for m in _rows(client, EuvdMatch)}
    assert sorted(matches) == ["CVE-2099-0001", "CVE-2099-0101", "CVE-2099-0103"]
    assert matches["CVE-2099-0001"].in_kev
    assert matches["CVE-2099-0101"].version_certain
    assert not matches["CVE-2099-0103"].version_certain  # DSM has no declared version
    _wait(client, lambda: len(_events(client, "euvd.")) == 2)
    by_target = {e.target: e for e in _events(client, "euvd.")}
    forti = by_target["fortinet fortios"]
    assert (forti.type, forti.severity) == ("euvd.baseline", 0)
    assert forti.attributes["cves"] == ["CVE-2099-0101"]
    assert forti.attributes["source"] == "ENISA EUVD"
    assert by_target["synology dsm"].attributes["version_certain"] is False


def test_later_entries_are_one_event_each(client: TestClient) -> None:
    rt = runtime_of(client)
    site_id = rt.site_ids["default"]
    later = build([*ENTRIES, entry(105, "CVE-2099-0105", "Fortinet", "FortiOS", "7.4.3")], 6)

    async def go() -> list[EventIn]:
        async with rt.sessionmaker() as s:
            evaluation = await evaluate(s, site_id, later, T0)
        async with rt.sessionmaker.begin() as s:
            await record(s, evaluation, T0)
        return evaluation.events

    [event] = call(client, go)
    assert (event.type, event.severity) == ("euvd.exploited", 0)
    assert event.target == "fortinet fortios / CVE-2099-0105"
    assert event.attributes["euvd_id"] == "EUVD-2099-105"
    assert event.attributes["base_score"] == 9.8
    assert event.attributes["exploited_since"] == "2026-11-25"
    assert event.attributes["link"] == "https://euvd.enisa.europa.eu/vulnerability/EUVD-2099-105"
    assert call(client, go) == []  # recorded: not again


def test_without_kev_euvd_reports_everything(
    make_settings: Callable[..., Settings], euvd_file: Path
) -> None:
    with TestClient(create_app(_settings(make_settings, euvd_file, kev=False))) as c:
        _wait(c, lambda: len(_events(c, "euvd.")) == 2)
        forti = next(e for e in _events(c, "euvd.") if e.target == "fortinet fortios")
        assert forti.attributes["cves"] == ["CVE-2099-0001", "CVE-2099-0101"]
        assert not any(m.in_kev for m in _rows(c, EuvdMatch))


def test_a_bad_file_marks_the_source_failing(
    make_settings: Callable[..., Settings], tmp_path: Path
) -> None:
    bad = tmp_path / "euvd.json"
    bad.write_bytes(page(ENTRIES[:1], total=5))
    with TestClient(create_app(_settings(make_settings, bad, kev=False))) as c:
        from teufelsberg.db.models import Source

        def status() -> str:
            return next(s.status for s in _rows(c, Source) if s.config_ref == "euvd")

        _wait(c, lambda: status() == "error")
        assert _rows(c, EuvdMatch) == []


def test_registered_as_a_core_feed() -> None:
    assert core_feeds()["euvd"] is EuvdFeed
    assert EuvdFeed.source_class == "vulnerability-feed"
