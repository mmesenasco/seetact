"""CISA KEV feed matched against the inventory (ADR 0021).

Snapshots in fixtures/kev are synthetic (CVE-2099-*) in the real catalogue format.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable, Iterator
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx2 as httpx
import pytest
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import Event, KevMatch, Source
from teufelsberg.feeds import CoreFeed, is_core_feed
from teufelsberg.feeds.kev import (
    MAX_BYTES,
    Catalogue,
    FeedError,
    KevFeed,
    evaluate,
    fetch,
    parse_catalogue,
    record,
)
from teufelsberg.plugins.api import EventIn
from teufelsberg.plugins.registry import available_plugins, register

from .conftest import login
from .ingest_support import call, runtime_of

FIXTURES = Path(__file__).parent / "fixtures" / "kev"
NOV_01 = FIXTURES / "kev-2026-11-01.json"
NOV_20 = FIXTURES / "kev-2026-11-20.json"
FORTI = {"vendor": "Fortinet", "product": "FortiOS", "version": "7.4.3"}
NAS = {
    "vendor": "Synology",
    "product": "DiskStation Manager",
    "aliases": [{"vendor": "Synology", "product": "DSM"}],
}
T0 = datetime(2026, 11, 20, 16, tzinfo=UTC)


def _catalogue(path: Path) -> Catalogue:
    return parse_catalogue(path.read_bytes())


@pytest.fixture
def make_client(make_settings: Callable[..., Settings]) -> Iterator[Callable[..., TestClient]]:
    clients: list[Any] = []

    def make(*inventory: dict[str, Any], sources: list[dict[str, Any]] | None = None) -> TestClient:
        while clients:  # one instance at a time: a "restart"
            clients.pop().__exit__(None, None, None)
        settings = make_settings(
            sites=[{"name": "default", "inventory": list(inventory)}], sources=sources or []
        )
        cm = TestClient(create_app(settings))
        client = cm.__enter__()
        clients.append(cm)
        return client

    yield make
    while clients:
        clients.pop().__exit__(None, None, None)


def _run(client: TestClient, catalogue: Catalogue) -> list[EventIn]:
    """Evaluate and commit, as the feed does after handing the events over."""
    rt = runtime_of(client)

    async def go() -> list[EventIn]:
        async with rt.sessionmaker() as s:
            evaluation = await evaluate(s, rt.site_ids["default"], catalogue, T0)
            await record(s, evaluation, T0)
            await s.commit()
            return evaluation.events

    result: list[EventIn] = call(client, go)
    return result


def _matches(client: TestClient) -> list[KevMatch]:
    async def go() -> list[KevMatch]:
        async with runtime_of(client).sessionmaker() as s:
            return list((await s.execute(select(KevMatch).order_by(KevMatch.cve_id))).scalars())

    result: list[KevMatch] = call(client, go)
    return result


# --- catalogue -------------------------------------------------------------------


def test_parse_the_real_format() -> None:
    catalogue = _catalogue(NOV_20)
    assert catalogue.version == "2026.11.20"
    assert len(catalogue.entries) == 7
    entry = catalogue.entries[0]
    assert (entry.cve, entry.vendor, entry.product) == ("CVE-2099-0001", "fortinet", "fortios")
    assert entry.ransomware is True
    # names are normalised like the inventory: case and repeated spaces
    assert ("synology", "diskstation manager") in {(e.vendor, e.product) for e in catalogue.entries}


@pytest.mark.parametrize(
    ("body", "code"),
    [
        (b"<html>", "not_json"),
        (b"{}", "invalid_catalogue"),
        (
            json.dumps({"catalogVersion": "x", "vulnerabilities": [{"cveID": "nope"}]}).encode(),
            "invalid_catalogue",
        ),
        (json.dumps({"catalogVersion": "x", "vulnerabilities": []}).encode(), "empty_catalogue"),
    ],
)
def test_a_bad_catalogue_is_refused_whole(body: bytes, code: str) -> None:
    """Never "no vulnerabilities": a catalogue we cannot trust is an error."""
    with pytest.raises(FeedError) as exc:
        parse_catalogue(body)
    assert exc.value.code == code


# --- matching and baseline ---------------------------------------------------------


def test_first_sync_is_one_baseline_event_per_item(make_client: Callable[..., TestClient]) -> None:
    client = make_client(FORTI, NAS)
    events = _run(client, _catalogue(NOV_01))
    assert sorted((e.type, e.target) for e in events) == [
        ("kev.baseline", "fortinet fortios"),
        ("kev.baseline", "synology diskstation manager"),  # through the DSM alias
    ]
    forti = next(e for e in events if e.target == "fortinet fortios")
    assert forti.category == "vulnerability"
    assert forti.attributes["count"] == 2
    assert forti.attributes["cves"] == ["CVE-2099-0001", "CVE-2099-0002"]
    assert forti.attributes["known_ransomware"] == 1
    matches = _matches(client)
    assert [m.cve_id for m in matches] == ["CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003"]
    assert all(m.baseline for m in matches)
    # a declared version cannot be checked against KEV (no ranges): uncertain
    assert {m.cve_id: m.version_certain for m in matches} == {
        "CVE-2099-0001": False,
        "CVE-2099-0002": False,
        "CVE-2099-0003": True,
    }


def test_only_the_difference_raises_events(make_client: Callable[..., TestClient]) -> None:
    client = make_client(FORTI, NAS)
    _run(client, _catalogue(NOV_01))
    events = _run(client, _catalogue(NOV_20))
    assert sorted((e.type, e.attributes["cve"]) for e in events) == [
        ("kev.match", "CVE-2099-0101"),
        ("kev.match", "CVE-2099-0102"),
    ]
    forti = next(e for e in events if e.attributes["cve"] == "CVE-2099-0101")
    assert forti.target == "fortinet fortios / CVE-2099-0101"  # one event per CVE, never merged
    assert forti.attributes["version_certain"] is False
    assert forti.attributes["exposed"] is False  # not declared exposed: the level-2 trigger
    nas = next(e for e in events if e.attributes["cve"] == "CVE-2099-0102")
    assert nas.severity > forti.severity  # a certain match weighs more
    assert _run(client, _catalogue(NOV_20)) == []  # same catalogue again: nothing


def test_known_ransomware_use_weighs_more(make_client: Callable[..., TestClient]) -> None:
    client = make_client(FORTI)
    _run(client, _catalogue(NOV_01))
    later = _catalogue(NOV_20)
    flagged = Catalogue(
        later.version,
        [replace(e, ransomware=e.cve == "CVE-2099-0101") for e in later.entries],
    )
    (event,) = _run(client, flagged)
    assert event.attributes["known_ransomware"] is True
    assert event.severity > 45  # above an uncertain match without ransomware


def test_an_item_added_later_gets_its_own_baseline(
    make_client: Callable[..., TestClient],
) -> None:
    client = make_client(FORTI)
    _run(client, _catalogue(NOV_20))
    client = make_client(FORTI, NAS)  # restart with a new item
    events = _run(client, _catalogue(NOV_20))
    assert [(e.type, e.target, e.attributes["count"]) for e in events] == [
        ("kev.baseline", "synology diskstation manager", 2)
    ]


def test_an_item_without_matches_at_first_gets_real_events_later(
    make_client: Callable[..., TestClient],
) -> None:
    client = make_client({"vendor": "Ivanti", "product": "Connect Secure"})
    assert _run(client, _catalogue(NOV_01)) == []  # evaluated, nothing listed
    events = _run(client, _catalogue(NOV_20))
    assert [(e.type, e.attributes["cve"]) for e in events] == [("kev.match", "CVE-2099-0103")]


# --- fetching ------------------------------------------------------------------------


def _client(handler: Callable[[httpx.Request], httpx.Response]) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def test_fetch_uses_the_etag_and_handles_not_modified() -> None:
    seen: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.headers.get("if-none-match"))
        if request.headers.get("if-none-match") == '"v1"':
            return httpx.Response(304)
        return httpx.Response(200, content=NOV_01.read_bytes(), headers={"etag": '"v1"'})

    async def go() -> None:
        async with _client(handler) as http:
            first = await fetch(http, "https://kev.example/feed.json", None)
            assert first.body is not None
            assert first.etag == '"v1"'
            second = await fetch(http, "https://kev.example/feed.json", first.etag)
            assert second.body is None  # not modified
            assert second.etag == '"v1"'

    asyncio.run(go())
    assert seen == [None, '"v1"']


@pytest.mark.parametrize(
    ("response", "code"),
    [
        (httpx.Response(500), "http_error"),
        (httpx.Response(200, content=b"x" * (MAX_BYTES + 1)), "too_large"),
    ],
)
def test_fetch_failures_have_codes(response: httpx.Response, code: str) -> None:
    async def go() -> None:
        async with _client(lambda _r: response) as http:
            with pytest.raises(FeedError) as exc:
                await fetch(http, "https://kev.example/feed.json", None)
            assert exc.value.code == code

    asyncio.run(go())


def test_network_failure_has_a_code() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("unreachable", request=request)

    async def go() -> None:
        async with _client(handler) as http:
            with pytest.raises(FeedError) as exc:
                await fetch(http, "https://kev.example/feed.json", None)
            assert exc.value.code == "fetch_failed"

    asyncio.run(go())


# --- running as a source ---------------------------------------------------------------


def _source(file: Path) -> list[dict[str, Any]]:
    return [{"name": "kev", "plugin": "kev", "options": {"file": str(file), "interval_h": 24}}]


def _wait_for(client: TestClient, predicate: Callable[[], bool]) -> None:
    for _ in range(100):
        if predicate():
            return
        call(client, lambda: asyncio.sleep(0.05))
    raise AssertionError("condition not reached")


def _source_row(client: TestClient) -> Source:
    async def go() -> Source:
        async with runtime_of(client).sessionmaker() as s:
            row = (await s.execute(select(Source).where(Source.config_ref == "kev"))).scalar_one()
            return row

    result: Source = call(client, go)
    return result


def _events(client: TestClient) -> list[Event]:
    async def go() -> list[Event]:
        async with runtime_of(client).sessionmaker() as s:
            return list((await s.execute(select(Event))).scalars())

    result: list[Event] = call(client, go)
    return result


def test_feed_runs_as_a_source_from_a_file(make_client: Callable[..., TestClient]) -> None:
    client = make_client(FORTI, NAS, sources=_source(NOV_01))
    # The events and the source's health are written in separate steps: wait for both,
    # or a slow runner sees the events while the status is still "pending".
    _wait_for(client, lambda: len(_events(client)) == 2 and _source_row(client).status == "ok")
    assert {e.type for e in _events(client)} == {"kev.baseline"}
    login(client)
    assert client.get("/api/v1/sources/kev").json()["plugin"] == "kev"


def test_an_unreadable_catalogue_marks_the_source_failing(
    make_client: Callable[..., TestClient], tmp_path: Path
) -> None:
    bad = tmp_path / "kev.json"
    bad.write_text("{}", encoding="utf-8")
    client = make_client(FORTI, sources=_source(bad))
    _wait_for(client, lambda: _source_row(client).status == "error")
    assert _source_row(client).last_error is not None
    assert _events(client) == []


# --- the privilege stays in the core ------------------------------------------------------


def test_core_feed_names_and_classes_cannot_be_registered() -> None:
    assert available_plugins()["kev"] is KevFeed
    with pytest.raises(ValueError, match="reserved"):
        register("kev", KevFeed)

    class Impostor(KevFeed):
        name = "impostor"

    with pytest.raises(ValueError, match="core feed"):
        register("impostor", Impostor)
    assert issubclass(KevFeed, CoreFeed)
    # even built by hand, a subclass never receives the core services
    assert is_core_feed(KevFeed())
    assert not is_core_feed(Impostor())
