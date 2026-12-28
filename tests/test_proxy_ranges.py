# ruff: noqa: F811  (the client fixture comes from test_ioc_feed)
"""CDN and proxy addresses (ADR 0070, point 3): the ranges a CDN publishes, read at run
time with the last good copy kept; an actor in them is not matched against the lists,
not counted as an attacker on the live display, and the source is pointed out."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx2 as httpx
import pytest
from starlette.testclient import TestClient

from teufelsberg import proxy_ranges as pr
from teufelsberg.feeds.http import FeedError

from .ingest_support import _process, call, ev, runtime_of
from .test_ioc_feed import _events, _poll, client  # noqa: F401 - fixture

PROXY_NET = "198.51.100.0/24"
PROXY = "198.51.100.77"  # listed below, and in the CDN's range
NOW = datetime(2026, 12, 13, 22, 0, tzinfo=UTC)


def _answer(ranges: list[str], ok: bool = True) -> bytes:
    return json.dumps(
        {"success": ok, "result": {"ipv4_cidrs": ranges, "ipv6_cidrs": ["2001:db8::/32"]}}
    ).encode()


def _update(ranges: pr.ProxyRanges, body: bytes, status: int = 200) -> list[str]:
    asked: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        asked.append(str(request.url))
        return httpx.Response(status, content=body)

    async def go() -> None:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            await ranges.update(http, NOW)

    asyncio.run(go())
    return asked


def _ranges(tmp_path: Path) -> pr.ProxyRanges:
    return pr.ProxyRanges(tmp_path / "data", only_global=False)


# --- the list ---------------------------------------------------------------------------------


def test_cloudflare_is_read_from_its_own_published_list(tmp_path: Path) -> None:
    ranges = _ranges(tmp_path)
    assert ranges.operator_of(PROXY) is None  # never read: nothing excluded
    asked = _update(ranges, _answer([PROXY_NET]))
    assert asked == ["https://api.cloudflare.com/client/v4/ips"]
    op = ranges.operator_of(PROXY)
    assert op is not None
    assert (op.name, op.header) == ("Cloudflare", "CF-Connecting-IP")
    assert ranges.operator_of("203.0.113.5") is None
    assert ranges.status()["cloudflare"]["ranges"] == 2


def test_the_last_good_copy_is_kept_and_reloaded(tmp_path: Path) -> None:
    ranges = _ranges(tmp_path)
    _update(ranges, _answer([PROXY_NET]))
    _update(ranges, b"", status=502)
    assert ranges.operator_of(PROXY) is not None  # the failure keeps the copy
    assert ranges.status()["cloudflare"]["last_error"] == "http_error"
    again = _ranges(tmp_path)
    again.load()
    assert again.operator_of(PROXY) is not None


@pytest.mark.parametrize(
    ("values", "why"),
    [
        ([], "invalid_list"),
        (["0.0.0.0/0"], "invalid_list"),  # would hide every attacker
        (["10.0.0.0/7"], "invalid_list"),
        (["not a range"], "invalid_list"),
        ([f"203.0.113.{i}/32" for i in range(pr.MAX_RANGES + 1)], "invalid_list"),
    ],
)
def test_an_implausible_list_is_refused_whole(values: list[str], why: str) -> None:
    with pytest.raises(FeedError) as err:
        pr.checked(values, only_global=False)
    assert err.value.code == why


def test_only_public_ranges_in_production() -> None:
    with pytest.raises(FeedError):
        pr.checked(["192.168.0.0/16"])


def test_a_bad_answer_changes_nothing(tmp_path: Path) -> None:
    ranges = _ranges(tmp_path)
    _update(ranges, _answer([PROXY_NET], ok=False))
    assert ranges.operator_of(PROXY) is None
    _update(ranges, b"<html>", status=200)
    assert ranges.status()["cloudflare"]["last_error"] == "invalid_list"


# --- at ingest, on the pages and on the display ---------------------------------------------


def _with_proxies(c: TestClient, tmp_path: Path) -> pr.ProxyRanges:
    rt = runtime_of(c)
    ranges = _ranges(tmp_path)
    _update(ranges, _answer([PROXY_NET]))
    rt.proxies = ranges
    rt.ingest.indicators.proxy = lambda ip: ranges.operator_of(ip) is not None
    return ranges


def test_a_proxy_actor_is_not_matched_against_the_lists(client: TestClient, tmp_path: Path) -> None:
    _with_proxies(client, tmp_path)
    _poll(client, f"{PROXY}\n".encode())  # a list that happens to name the CDN's address
    _process(client, [ev(actor=PROXY, type_="probe")], datetime.now(UTC))
    (probe,) = _events(client, source="echo")
    assert "ioc_match" not in probe["attributes"]
    page = client.get(f"/events/{probe['id']}").text
    assert "CDN or proxy" in page
    assert "own address is hidden behind it" in page
    assert "CF-Connecting-IP" in page
    episode = client.get(f"/episodes/{probe['id']}").text
    assert "Cloudflare address: the requests came through Cloudflare" in episode


def test_needs_attention_names_the_source_once(client: TestClient, tmp_path: Path) -> None:
    _with_proxies(client, tmp_path)
    now = datetime.now(UTC)
    _process(client, [ev(actor=PROXY, type_="probe")], now)
    _process(client, [ev(actor="198.51.100.78", type_="probe2")], now)
    page = client.get("/").text
    assert page.count("echo reports Cloudflare addresses as attackers") == 1
    assert "the CF-Connecting-IP header" in page


def test_the_notice_closes_after_seven_quiet_days(client: TestClient, tmp_path: Path) -> None:
    _with_proxies(client, tmp_path)
    _process(client, [ev(actor=PROXY, type_="probe")], datetime.now(UTC) - timedelta(days=8))
    assert "reports Cloudflare addresses" not in client.get("/").text


def test_the_display_does_not_count_a_proxy_as_an_attacker(
    client: TestClient, tmp_path: Path
) -> None:
    from teufelsberg import display_data

    rt = runtime_of(client)
    _with_proxies(client, tmp_path)
    now = datetime.now(UTC)
    _process(client, [ev(actor=PROXY, type_="probe")], now)
    _process(client, [ev(actor="203.0.113.9", type_="probe")], now)

    async def summary() -> dict:  # type: ignore[type-arg]
        return await display_data._summary(rt, "default", datetime.now(UTC))

    counters = call(client, summary)["counters"]
    assert (counters["events"], counters["addresses"]) == (1, 1)  # the other actor only
    feed = call(client, lambda: display_data.feed(rt, "default", None))
    by_actor = {i["actor"]: i for i in feed["items"]}
    assert by_actor[PROXY]["proxy"] == "Cloudflare"
    assert by_actor[PROXY]["country"] is None  # no place, no arc
    assert by_actor["203.0.113.9"]["proxy"] is None


def test_a_list_read_later_does_not_mark_a_proxy_actor(client: TestClient, tmp_path: Path) -> None:
    _with_proxies(client, tmp_path)
    _process(client, [ev(actor=PROXY, type_="probe")], datetime.now(UTC) - timedelta(days=1))
    _poll(client, f"{PROXY}\n".encode())
    (probe,) = _events(client, source="echo")
    assert "ioc_match" not in probe["attributes"]
    assert _events(client, source="ti") == []
