"""Indicator feeds with the user's key (ADR 0040): parsing, the in-memory lists,
matching at ingest, sightings before the listing, and a bad fetch keeping the list."""

from __future__ import annotations

import gzip
import io
import ipaddress
import zipfile
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx2 as httpx
import pytest
from pydantic import ValidationError
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.feeds import FeedCore
from teufelsberg.feeds.http import FeedError
from teufelsberg.feeds.ioc import IocFeed, IocOptions, parse_list
from teufelsberg.ingest.indicators import FeedList, IndicatorIndex

from .conftest import csrf_header, login
from .ingest_support import _process, call, ev, runtime_of

URL = "https://feeds.example/list.txt"
INSIDE, C2, LISTED_NET, OTHER = "192.0.2.33", "198.51.100.66", "203.0.113.0/24", "198.51.100.7"


def _opts(**kw: Any) -> IocOptions:
    return IocOptions.model_validate({"url": URL, **kw})


def _values(raw: bytes, **kw: Any) -> set[str]:
    return {str(n) for n in parse_list(raw, _opts(**kw)).networks}


# --- parsing ------------------------------------------------------------------------------


def test_a_plain_list() -> None:
    raw = (
        b"# a comment\n198.51.100.66\n203.0.113.0/24  # inline\n198.51.100.7:443\n"
        b"[2001:db8::1]:8080\nevil.example\nhttps://evil.example/x\n"
        b"10.0.0.0/8\n192.168.1.1\n127.0.0.1\n0.0.0.0/0\n1.0.0.0/4\n\n"
        b"d41d8cd98f00b204e9800998ecf8427e\n???\n"
    )
    parsed = parse_list(raw, _opts())
    assert {str(n) for n in parsed.networks} == {
        "198.51.100.66/32",
        "203.0.113.0/24",
        "198.51.100.7/32",
        "2001:db8::1/128",
    }
    assert parsed.skipped == {
        "domain": 1,
        "url": 1,
        "hash": 1,
        "private": 3,  # private ranges and loopback would match the site itself
        "too_wide": 2,
        "unreadable": 1,
    }


def test_csv_by_number_and_by_a_commented_header() -> None:
    raw = b'"2026-11-27","1","198.51.100.66:443"\n"2026-11-27","2","203.0.113.5"\n'
    assert _values(raw, format="csv", column=3) == {"198.51.100.66/32", "203.0.113.5/32"}
    threatfox = (
        b'# "first_seen_utc","ioc_id","ioc_value","ioc_type"\n'
        b'"2026-11-27 10:00:00","1","198.51.100.66:443","ip:port"\n'
        b'"2026-11-27 10:00:00","2","evil.example","domain"\n'
    )
    assert _values(threatfox, format="csv", column="ioc_value") == {"198.51.100.66/32"}
    plain = b"ip,note\n198.51.100.9,x\n"
    assert _values(plain, format="csv", column="ip") == {"198.51.100.9/32"}
    with pytest.raises(FeedError) as err:
        parse_list(plain, _opts(format="csv", column="nope"))
    assert err.value.code == "invalid_file"


def test_compressed_lists() -> None:
    body = b"198.51.100.66\n"
    assert _values(gzip.compress(body)) == {"198.51.100.66/32"}
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("full.csv", body)
    assert _values(buf.getvalue()) == {"198.51.100.66/32"}
    two = io.BytesIO()
    with zipfile.ZipFile(two, "w") as z:
        z.writestr("a", body)
        z.writestr("b", body)
    with pytest.raises(FeedError):
        parse_list(two.getvalue(), _opts())


def test_the_cap_refuses_the_whole_list() -> None:
    raw = b"".join(f"198.51.100.{i}\n".encode() for i in range(1, 20))
    with pytest.raises(FeedError) as err:
        parse_list(raw, _opts(max_indicators=5))
    assert err.value.code == "too_many_indicators"


def test_a_key_needs_a_place_and_a_file(tmp_path: Path) -> None:
    key = tmp_path / "key"
    key.write_text("k", encoding="utf-8")
    with pytest.raises(ValidationError, match="key_header or put"):
        IocOptions.model_validate({"url": URL, "key_file": str(key)})
    with pytest.raises(ValidationError, match="need key_file"):
        IocOptions.model_validate({"url": URL, "key_header": "Auth-Key"})
    IocOptions.model_validate({"url": URL, "key_file": str(key), "key_header": "Auth-Key"})
    IocOptions.model_validate({"url": "https://x.example/{key}/a.csv", "key_file": str(key)})


# --- the in-memory lists -----------------------------------------------------------------


def test_lists_match_addresses_and_merged_networks() -> None:
    nets = [
        ipaddress.ip_network(n)
        for n in ("198.51.100.66/32", "203.0.113.0/25", "203.0.113.128/25", "2001:db8::/48")
    ]
    listed = FeedList.of("c2", nets)
    assert ipaddress.ip_address("198.51.100.66") in listed
    assert ipaddress.ip_address("203.0.113.200") in listed
    assert ipaddress.ip_address("2001:db8::5") in listed
    assert ipaddress.ip_address("198.51.100.67") not in listed
    active = {"ti"}
    index = IndicatorIndex(lambda name: name in active)
    index.replace("s", "ti", listed)
    found = index.match("s", "203.0.113.9")
    assert found is not None
    assert (found.feeds, found.c2) == (("ti",), True)
    assert index.match("other-site", "203.0.113.9") is None
    active.clear()  # retired or paused: no longer matches
    assert index.match("s", "203.0.113.9") is None


# --- end to end ---------------------------------------------------------------------------


@pytest.fixture
def client(
    make_settings: Callable[..., Settings], secret_file: Path, monkeypatch: pytest.MonkeyPatch
) -> Iterator[TestClient]:
    async def idle(self: IocFeed, ctx: Any, core: Any) -> None:
        """The feed's own loop would reach the network (and write its error while a test
        writes, which locks SQLite); tests poll it by hand instead."""
        while not await ctx.pause(3600):
            pass

    monkeypatch.setattr(IocFeed, "run_feed", idle)
    settings = make_settings(
        sites=[{"name": "default", "internal_networks": ["192.0.2.0/24"]}],
        sources=[
            {"name": "echo", "plugin": "echo", "secret_file": secret_file},
            {
                "name": "ti",
                "plugin": "ioc-feed",
                "options": {"url": URL, "kind": "c2", "interval_min": 1440},
            },
        ],
    )
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def _poll(c: TestClient, body: bytes, status: int = 200) -> None:
    rt = runtime_of(c)
    src = rt.sources["ti"]
    ctx = rt.plugin_host.context("ti")
    core = FeedCore(rt.sessionmaker, src.site_id, src.id, rt.freshness.writer, rt.ingest.indicators)
    transport = httpx.MockTransport(lambda request: httpx.Response(status, content=body))

    async def go() -> None:
        async with httpx.AsyncClient(transport=transport) as http:
            await IocFeed().poll(ctx, core, http, IocOptions.model_validate(dict(src.options)))

    call(c, go)


def _events(c: TestClient, **params: str) -> list[dict[str, Any]]:
    return list(c.get("/api/v1/events", params=params).json()["items"])


def test_listing_sightings_and_matching_at_ingest(client: TestClient) -> None:
    yesterday = datetime.now(UTC) - timedelta(days=1)
    _process(client, [ev(actor=INSIDE, type_="egress", destination=C2)], yesterday)
    (before,) = _events(client, source="echo")
    assert "ioc_match" not in before["attributes"]

    _poll(client, f"{C2}\n{LISTED_NET}\n".encode())
    (sighting,) = _events(client, source="ti")
    assert sighting["type"] == "ioc.seen_before_listing"
    assert sighting["actor"] == C2
    assert sighting["target"] == INSIDE
    attrs = sighting["attributes"]
    assert attrs["c2_connection"] is True
    assert (attrs["ioc_on"], attrs["seen_event_id"], attrs["seen_source"]) == (
        "peer",
        before["id"],
        "echo",
    )

    now = datetime.now(UTC)
    _process(client, [ev(actor="203.0.113.9", type_="probe")], now)
    _process(client, [ev(actor=INSIDE, type_="egress2", destination=C2)], now)
    _process(client, [ev(actor=INSIDE, type_="egress3", destination=OTHER)], now)
    by_type = {e["type"]: e["attributes"] for e in _events(client, source="echo")}
    assert by_type["probe"]["ioc_match"] is True
    assert by_type["probe"]["ioc_on"] == "actor"
    assert "c2_connection" not in by_type["probe"]  # inbound: listed, not a C2 connection
    assert by_type["egress2"]["c2_connection"] is True
    assert by_type["egress2"]["ioc_feeds"] == ["ti"]
    assert "ioc_match" not in by_type["egress3"]

    # nothing new listed: no second sighting
    _poll(client, f"{C2}\n{LISTED_NET}\n".encode())
    assert len(_events(client, source="ti")) == 1


def test_a_list_read_later_marks_inbound_events_and_raises_no_event(
    client: TestClient,
) -> None:
    """ADR 0054: an external address seen earlier is marked on its own event, at its own
    hour; only an internal host that reached a listed address is a new finding."""
    yesterday = datetime.now(UTC) - timedelta(days=1)
    scanner = "203.0.113.9"  # inside LISTED_NET
    _process(client, [ev(actor=scanner, type_="probe")], yesterday)
    _process(client, [ev(actor=scanner, type_="probe2")], yesterday + timedelta(hours=1))
    _process(client, [ev(actor=INSIDE, type_="egress", destination=C2)], yesterday)
    summary = client.get("/api/v1/display/summary", params={"site": "default"}).json()

    _poll(client, f"{C2}\n{LISTED_NET}\n".encode())
    # one finding (the internal host that reached C2), none for the scanner
    assert [e["type"] for e in _events(client, source="ti")] == ["ioc.seen_before_listing"]
    by_type = {e["type"]: e["attributes"] for e in _events(client, source="echo")}
    for kind in ("probe", "probe2"):
        marked = by_type[kind]
        assert marked["ioc_match"] is True
        assert (marked["ioc_feeds"], marked["ioc_on"]) == (["ti"], "actor")
        assert "c2_connection" not in marked  # inbound: listed, never a C2 connection
        assert marked["ioc_listed_at"]
    # the internal host's own event is marked too, where it happened
    assert by_type["egress"]["c2_connection"] is True
    assert by_type["egress"]["ioc_on"] == "peer"
    page = client.get("/settings/sources/ti").text
    assert "The last read marked 3 earlier events as listed." in page
    assert "1 internal host had reached a listed address." in page
    # the display counts nothing new: the derived event restates a stored one
    from teufelsberg.display_data import forget

    forget(runtime_of(client))
    after = client.get("/api/v1/display/summary", params={"site": "default"}).json()
    assert after["counters"] == summary["counters"]
    feed = client.get("/api/v1/display/feed", params={"site": "default"}).json()
    assert "ioc.seen_before_listing" not in {i["type"] for i in feed["items"]}
    # an event page says the listing came later
    probe = next(e for e in _events(client, source="echo") if e["type"] == "probe")
    assert "listed it after the event" in client.get(f"/events/{probe['id']}").text


def test_marking_a_second_list_keeps_the_first(client: TestClient) -> None:
    from teufelsberg.feeds.ioc import mark_listed

    scanner = "203.0.113.9"
    _process(client, [ev(actor=scanner, type_="probe")], datetime.now(UTC) - timedelta(hours=2))
    (event,) = _events(client, source="echo")
    rt = runtime_of(client)
    now = datetime.now(UTC)

    async def go() -> list[int]:
        async with rt.sessionmaker.begin() as s:
            first = await mark_listed(s, {event["id"]: "actor"}, "ti", now)
        async with rt.sessionmaker.begin() as s:
            second = await mark_listed(s, {event["id"]: "actor"}, "other-list", now)
        async with rt.sessionmaker.begin() as s:
            again = await mark_listed(s, {event["id"]: "actor"}, "ti", now)
        return [first, second, again]

    assert call(client, go) == [1, 1, 0]
    (marked,) = _events(client, source="echo")
    assert marked["attributes"]["ioc_feeds"] == ["other-list", "ti"]


def test_a_bad_fetch_keeps_the_last_list(client: TestClient) -> None:
    _poll(client, f"{C2}\n".encode())
    _poll(client, b"", status=503)
    detail = client.get("/api/v1/sources/ti").json()
    assert detail["status"] == "error"
    _poll(client, b"# nothing listed today\n")  # empty after a list: kept, and said
    assert "empty list" in (client.get("/api/v1/sources/ti").json()["last_error"] or "")
    _process(client, [ev(actor=INSIDE, type_="egress", destination=C2)], datetime.now(UTC))
    (event,) = _events(client, source="echo")
    assert event["attributes"]["c2_connection"] is True


def test_the_source_says_what_the_feed_kept_and_skipped(client: TestClient) -> None:
    _poll(client, f"{C2}\n{LISTED_NET}\nevil.example\nhttps://evil.example/x\n10.0.0.1\n".encode())
    detail = client.get("/api/v1/sources/ti").json()
    assert detail["indicators"] == {
        "addresses": 2,
        "c2": 2,  # a list of kind c2: every address is one
        "skipped": {"domain": 1, "url": 1, "private": 1},
    }
    page = client.get("/settings/sources/ti").text
    assert "2 addresses kept, 2 of them command-and-control servers." in page
    assert "Skipped: 1 domain, 1 URL, 1 private or reserved address." in page
    assert C2 not in page  # counts only, never the indicators themselves
    echo = client.get("/api/v1/sources/echo").json()
    assert "indicators" not in echo  # only for indicator feeds


def test_a_plugin_cannot_plant_the_core_keys(client: TestClient) -> None:
    _process(
        client,
        [ev(actor=INSIDE, type_="x", attributes={"ioc_feeds": ["fake"], "ioc_on": "actor"})],
        datetime.now(UTC),
    )
    (event,) = _events(client, source="echo")
    assert "ioc_feeds" not in event["attributes"]


def test_a_retired_feed_keeps_no_list(client: TestClient) -> None:
    from sqlalchemy import func, select

    from teufelsberg.db.models import IocIndicator

    client.post(
        "/api/v1/sources",
        json={"name": "ti2", "plugin": "ioc-feed", "options": {"url": URL}},
    ).raise_for_status()
    rt = runtime_of(client)

    async def seed_and_count() -> int:
        async with rt.sessionmaker.begin() as s:
            s.add(
                IocIndicator(
                    site_id=rt.sources["ti2"].site_id,
                    source_id=rt.sources["ti2"].id,
                    value="198.51.100.1/32",
                    added_at=datetime.now(UTC),
                )
            )
        return 1

    call(client, seed_and_count)
    client.delete("/api/v1/sources/ti2").raise_for_status()

    async def count() -> int:
        async with rt.sessionmaker() as s:
            return int(await s.scalar(select(func.count()).select_from(IocIndicator)) or 0)

    assert call(client, count) == 0


def test_a_listed_event_says_so_in_lists_episodes_and_its_page(client: TestClient) -> None:
    """A match is visible where people look, not only as raw attributes."""
    _poll(client, f"{C2}\n{LISTED_NET}\n".encode())
    now = datetime.now(UTC)
    _process(client, [ev(actor="203.0.113.9", type_="probe")], now)
    _process(client, [ev(actor=INSIDE, type_="egress2", destination=C2)], now)
    by_type = {e["type"]: e for e in _events(client, source="echo")}

    flat = client.get("/events", params={"view": "all"}).text
    assert flat.count(">listed by ti<") == 1  # the inbound probe
    assert flat.count(">C2, listed by ti<") == 1  # the connection from inside
    assert ">listed by ti<" in client.get("/events").text  # its episode says it too
    assert ">listed by ti<" in client.get(f"/episodes/{by_type['probe']['id']}").text

    page = client.get(f"/events/{by_type['probe']['id']}").text
    assert "Threat intelligence" in page
    assert "This address is listed by ti." in page
    assert ">ioc_match<" not in page
    assert ">ioc_feeds<" not in page
    assert "[&#39;" not in page
    page = client.get(f"/events/{by_type['egress2']['id']}").text
    assert "The address it reached is listed by ti as a command-and-control server." in page
