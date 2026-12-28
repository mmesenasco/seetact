"""TAXII 2.1 indicator source (ADR 0052): STIX indicators with address patterns, read
page by page, incrementally, with revocations and expiry, matched like ``ioc-feed``.

Objects here are synthetic; addresses are RFC 5737 / RFC 3849."""

from __future__ import annotations

import json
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
from teufelsberg.feeds.taxii import MATCH_TYPES, TaxiiFeed, TaxiiOptions, indicator, read_collection

from .conftest import csrf_header, login
from .ingest_support import call, ev, runtime_of
from .test_ioc_feed import _process

ROOT = "https://taxii.example/api1/"
COLLECTION = "91a7b528-80eb-42ed-a74d-c6fbd5a26116"
OBJECTS = f"{ROOT}collections/{COLLECTION}/objects/"
INSIDE = "192.0.2.10"
C2 = "198.51.100.7"
BAD = "203.0.113.9"
NOW = datetime.now(UTC)


def ind(
    n: int,
    pattern: str,
    *,
    c2: bool = False,
    revoked: bool = False,
    valid_until: datetime | None = None,
    modified: str = "2026-12-01T10:00:00.000Z",
) -> dict[str, Any]:
    obj: dict[str, Any] = {
        "type": "indicator",
        "spec_version": "2.1",
        "id": f"indicator--00000000-0000-4000-8000-{n:012d}",
        "created": "2026-12-01T10:00:00.000Z",
        "modified": modified,
        "pattern": pattern,
        "pattern_type": "stix",
        "valid_from": "2026-12-01T10:00:00Z",
    }
    if c2:
        obj["kill_chain_phases"] = [
            {"kill_chain_name": "mitre-attack", "phase_name": "command-and-control"}
        ]
    if revoked:
        obj["revoked"] = True
    if valid_until is not None:
        obj["valid_until"] = valid_until.isoformat().replace("+00:00", "Z")
    return obj


# --- reading one indicator ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("pattern", "networks"),
    [
        (f"[ipv4-addr:value = '{C2}']", {f"{C2}/32"}),
        (f"[ipv4-addr:value IN ('{C2}', '203.0.113.0/24')]", {f"{C2}/32", "203.0.113.0/24"}),
        ("[ipv4-addr:value ISSUBSET '203.0.113.0/24']", {"203.0.113.0/24"}),
        ("[ipv6-addr:value = '2001:db8::1']", {"2001:db8::1/128"}),
        (f"[ipv4-addr:value = '{C2}'] OR [ipv4-addr:value = '{BAD}']", {f"{C2}/32", f"{BAD}/32"}),
    ],
)
def test_address_patterns_are_read(pattern: str, networks: set[str]) -> None:
    found = indicator(ind(1, pattern), NOW)
    assert found is not None
    assert {str(n) for n in found.networks} == networks


@pytest.mark.parametrize(
    "pattern",
    [
        "[domain-name:value = 'c2.example']",
        f"[ipv4-addr:value = '{C2}'] AND [file:hashes.MD5 = 'd41d8cd98f00b204e9800998ecf8427e']",
        "[network-traffic:dst_ref.value = '198.51.100.9']",
        "[ipv4-addr:value = '10.0.0.1']",  # private: would match the site
        "[ipv4-addr:value = '0.0.0.0/1']",  # too wide
        "[ipv4-addr:value = ",  # does not parse
        "[ipv4-addr:value != '198.51.100.7']",
    ],
)
def test_other_patterns_are_counted_not_kept(pattern: str) -> None:
    found = indicator(ind(1, pattern), NOW)
    assert found is not None
    assert found.networks == frozenset()


def test_revoked_expired_and_non_stix_indicators_are_dropped() -> None:
    pattern = f"[ipv4-addr:value = '{C2}']"
    assert indicator(ind(1, pattern, revoked=True), NOW).networks == frozenset()  # type: ignore[union-attr]
    old = ind(1, pattern, valid_until=NOW - timedelta(days=1))
    assert indicator(old, NOW).networks == frozenset()  # type: ignore[union-attr]
    assert indicator({**ind(1, pattern), "pattern_type": "sigma"}, NOW).networks == frozenset()  # type: ignore[union-attr]
    assert indicator({"type": "malware", "id": "malware--x"}, NOW) is None


def test_a_command_and_control_phase_marks_c2() -> None:
    found = indicator(ind(1, f"[ipv4-addr:value = '{C2}']", c2=True), NOW)
    assert found is not None
    assert found.c2


def test_a_hostile_pattern_stays_data() -> None:
    huge = "[ipv4-addr:value = '" + "1" * 50_000 + "']"
    found = indicator(ind(1, huge), NOW)
    assert found is not None
    assert found.networks == frozenset()


# --- the protocol ---------------------------------------------------------------------------


def _envelope(objects: list[dict[str, Any]], more: bool = False, nxt: str | None = None) -> bytes:
    body: dict[str, Any] = {"more": more, "objects": objects}
    if nxt:
        body["next"] = nxt
    return json.dumps(body).encode()


async def test_pages_are_followed_and_headers_sent() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.params.get("next") == "p2":
            return httpx.Response(
                200,
                content=_envelope([ind(2, f"[ipv4-addr:value = '{BAD}']")]),
                headers={"X-TAXII-Date-Added-Last": "2026-12-02T00:00:00.000Z"},
            )
        return httpx.Response(
            200,
            content=_envelope([ind(1, f"[ipv4-addr:value = '{C2}']")], more=True, nxt="p2"),
            headers={"X-TAXII-Date-Added-Last": "2026-12-01T12:00:00.000Z"},
        )

    options = TaxiiOptions(api_root=ROOT, collection=COLLECTION)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        read = await read_collection(
            http, options, ("user", "pw"), None, added_after="2026-11-30T00:00:00.000Z"
        )
    assert [o["id"][-1] for o in read.objects] == ["1", "2"]
    assert read.added_last == "2026-12-02T00:00:00.000Z"
    first = seen[0]
    assert str(first.url).startswith(OBJECTS)
    assert first.url.params["added_after"] == "2026-11-30T00:00:00.000Z"
    assert first.url.params["match[type]"] == MATCH_TYPES
    assert first.headers["accept"] == "application/taxii+json;version=2.1"
    assert first.headers["authorization"].startswith("Basic ")


@pytest.mark.parametrize(
    ("status", "code"),
    [
        (401, "taxii_refused"),
        (403, "taxii_refused"),
        (404, "taxii_no_collection"),
        (500, "taxii_unreachable"),
    ],
)
async def test_errors_have_codes(status: int, code: str) -> None:
    options = TaxiiOptions(api_root=ROOT, collection=COLLECTION)
    transport = httpx.MockTransport(lambda r: httpx.Response(status))
    async with httpx.AsyncClient(transport=transport) as http:
        with pytest.raises(FeedError) as exc:
            await read_collection(http, options, None, None)
    assert exc.value.code == code


async def test_a_redirect_is_not_followed_with_credentials() -> None:
    options = TaxiiOptions(api_root=ROOT, collection=COLLECTION)
    transport = httpx.MockTransport(
        lambda r: httpx.Response(302, headers={"location": "https://evil.example/"})
    )
    async with httpx.AsyncClient(transport=transport) as http:
        with pytest.raises(FeedError) as exc:
            await read_collection(http, options, ("u", "p"), None)
    assert exc.value.code == "taxii_unreachable"


async def test_not_json_and_endless_pages_are_refused() -> None:
    options = TaxiiOptions(api_root=ROOT, collection=COLLECTION)
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda r: httpx.Response(200, content=b"<html>"))
    ) as http:
        with pytest.raises(FeedError) as exc:
            await read_collection(http, options, None, None)
    assert exc.value.code == "taxii_invalid"

    def endless(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=_envelope([], more=True, nxt="again"))

    async with httpx.AsyncClient(transport=httpx.MockTransport(endless)) as http:
        with pytest.raises(FeedError) as exc:
            await read_collection(http, options, None, None)
    assert exc.value.code == "taxii_too_large"


def test_options_are_checked(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        TaxiiOptions(api_root="http://taxii.example/api1/", collection=COLLECTION)
    with pytest.raises(ValidationError):
        TaxiiOptions(api_root=ROOT, collection="../../etc")
    key = tmp_path / "key"
    key.write_text("k")
    with pytest.raises(ValidationError, match="key header"):
        TaxiiOptions(api_root=ROOT, collection=COLLECTION, key_file=str(key))
    assert (
        TaxiiOptions(api_root="https://taxii.example/api1", collection=COLLECTION).api_root == ROOT
    )


# --- the feed, with the app -----------------------------------------------------------------


@pytest.fixture
def client(
    make_settings: Callable[..., Settings], secret_file: Path, monkeypatch: pytest.MonkeyPatch
) -> Iterator[TestClient]:
    async def idle(self: TaxiiFeed, ctx: Any, core: Any) -> None:
        while not await ctx.pause(3600):
            pass

    monkeypatch.setattr(TaxiiFeed, "run_feed", idle)
    settings = make_settings(
        sites=[{"name": "default", "internal_networks": ["192.0.2.0/24"]}],
        sources=[
            {"name": "echo", "plugin": "echo", "secret_file": secret_file},
            {
                "name": "cert",
                "plugin": "taxii-feed",
                "options": {"api_root": ROOT, "collection": COLLECTION},
            },
        ],
    )
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


class Server:
    """A collection whose objects the test sets; records the requests."""

    def __init__(self) -> None:
        self.objects: list[dict[str, Any]] = []
        self.status = 200
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.status != 200:
            return httpx.Response(self.status)
        return httpx.Response(
            200,
            content=_envelope(self.objects),
            headers={"X-TAXII-Date-Added-Last": "2026-12-05T00:00:00.000Z"},
        )


def _poll(c: TestClient, server: Server, feed: TaxiiFeed, now: datetime | None = None) -> None:
    rt = runtime_of(c)
    src = rt.sources["cert"]
    ctx = rt.plugin_host.context("cert")
    core = FeedCore(rt.sessionmaker, src.site_id, src.id, rt.freshness.writer, rt.ingest.indicators)

    async def go() -> None:
        async with httpx.AsyncClient(transport=httpx.MockTransport(server)) as http:
            await feed.poll(
                ctx,
                core,
                http,
                TaxiiOptions.model_validate(dict(src.options)),
                now or datetime.now(UTC),
            )

    call(c, go)


def _events(c: TestClient, **params: str) -> list[dict[str, Any]]:
    return list(c.get("/api/v1/events", params=params).json()["items"])


def test_indicators_match_at_ingest_with_their_own_kind(client: TestClient) -> None:
    server, feed = Server(), TaxiiFeed()
    server.objects = [
        ind(1, f"[ipv4-addr:value = '{C2}']", c2=True),
        ind(2, f"[ipv4-addr:value = '{BAD}']"),
        ind(3, "[domain-name:value = 'c2.example']"),
    ]
    _poll(client, server, feed)
    now = datetime.now(UTC)
    _process(client, [ev(actor=INSIDE, type_="to-c2", destination=C2)], now)
    _process(client, [ev(actor=INSIDE, type_="to-bad", destination=BAD)], now)
    by_type = {e["type"]: e["attributes"] for e in _events(client, source="echo")}
    assert by_type["to-c2"]["c2_connection"] is True
    assert by_type["to-c2"]["ioc_feeds"] == ["cert"]
    assert by_type["to-bad"]["ioc_match"] is True
    assert "c2_connection" not in by_type["to-bad"]  # listed, not named as C2
    state = client.get("/api/v1/sources/cert").json()
    assert state["status"] == "ok"


def test_the_source_says_what_the_feed_kept_and_skipped(client: TestClient) -> None:
    server, feed = Server(), TaxiiFeed()
    server.objects = [
        ind(1, f"[ipv4-addr:value = '{C2}']", c2=True),
        ind(2, f"[ipv4-addr:value = '{BAD}' OR ipv4-addr:value = '10.0.0.1']"),
        ind(3, "[domain-name:value = 'c2.example']"),
        ind(4, "[url:value = 'https://c2.example/x']"),
        ind(5, "[file:hashes.'SHA-256' = 'aa']"),
        ind(6, "[ipv4-addr:value = '198.51.100.8']", revoked=True),
        ind(7, "[ipv4-addr:value = "),
    ]
    _poll(client, server, feed)
    assert client.get("/api/v1/sources/cert").json()["indicators"] == {
        "addresses": 2,
        "c2": 1,
        "skipped": {
            "private": 1,
            "domain": 1,
            "url": 1,
            "hash": 1,
            "revoked_or_expired": 1,
            "unreadable": 1,
        },
    }


def test_the_next_read_is_incremental_and_honours_revocation(client: TestClient) -> None:
    server, feed = Server(), TaxiiFeed()
    server.objects = [ind(1, f"[ipv4-addr:value = '{C2}']", c2=True)]
    _poll(client, server, feed)
    assert "added_after" not in server.requests[-1].url.params  # the first read is whole
    server.objects = [
        ind(
            1,
            f"[ipv4-addr:value = '{C2}']",
            c2=True,
            revoked=True,
            modified="2026-12-04T10:00:00.000Z",
        )
    ]
    _poll(client, server, feed)
    assert server.requests[-1].url.params["added_after"] == "2026-12-05T00:00:00.000Z"
    _process(client, [ev(actor=INSIDE, type_="later", destination=C2)], datetime.now(UTC))
    (event,) = _events(client, source="echo")
    assert "ioc_match" not in event["attributes"]  # revoked: no longer listed


def test_a_full_read_comes_back_every_day(client: TestClient) -> None:
    server, feed = Server(), TaxiiFeed()
    server.objects = [ind(1, f"[ipv4-addr:value = '{C2}']")]
    start = datetime.now(UTC)
    _poll(client, server, feed, start)
    _poll(client, server, feed, start + timedelta(hours=2))
    assert "added_after" in server.requests[-1].url.params
    server.objects = []  # the server dropped it: only a full read can tell
    server.objects = [ind(2, f"[ipv4-addr:value = '{BAD}']")]
    _poll(client, server, feed, start + timedelta(days=1, minutes=1))
    assert "added_after" not in server.requests[-1].url.params
    _process(client, [ev(actor=INSIDE, type_="old", destination=C2)], datetime.now(UTC))
    (event,) = _events(client, source="echo")
    assert "ioc_match" not in event["attributes"]


def test_a_failure_keeps_the_last_list_and_says_so(client: TestClient) -> None:
    server, feed = Server(), TaxiiFeed()
    server.objects = [ind(1, f"[ipv4-addr:value = '{C2}']", c2=True)]
    _poll(client, server, feed)
    server.status = 503
    _poll(client, server, feed)
    assert client.get("/api/v1/sources/cert").json()["status"] == "error"
    _process(client, [ev(actor=INSIDE, type_="still", destination=C2)], datetime.now(UTC))
    (event,) = _events(client, source="echo")
    assert event["attributes"]["c2_connection"] is True


def test_a_restart_keeps_which_addresses_are_c2(client: TestClient) -> None:
    server = Server()
    server.objects = [
        ind(1, f"[ipv4-addr:value = '{C2}']", c2=True),
        ind(2, f"[ipv4-addr:value = '{BAD}']"),
    ]
    _poll(client, server, TaxiiFeed())
    rt = runtime_of(client)
    rt.ingest.indicators.drop(rt.sources["cert"].site_id, "cert")
    ctx = rt.plugin_host.context("cert")
    src = rt.sources["cert"]
    core = FeedCore(rt.sessionmaker, src.site_id, src.id, rt.freshness.writer, rt.ingest.indicators)
    call(
        client,
        lambda: TaxiiFeed().restore(ctx, core, TaxiiOptions.model_validate(dict(src.options))),
    )
    now = datetime.now(UTC)
    _process(client, [ev(actor=INSIDE, type_="c2-again", destination=C2)], now)
    _process(client, [ev(actor=INSIDE, type_="bad-again", destination=BAD)], now)
    by_type = {e["type"]: e["attributes"] for e in _events(client, source="echo")}
    assert by_type["c2-again"]["c2_connection"] is True
    assert "c2_connection" not in by_type["bad-again"]


def test_the_feed_is_offered_with_the_threat_intelligence_feeds(client: TestClient) -> None:
    page = client.get("/settings/sources/new").text
    assert "taxii-feed" in page
