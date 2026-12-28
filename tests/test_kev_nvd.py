"""KEV through NVD for products with a CPE (ADR 0051): which KEV CVEs concern a CPE,
for which versions, how sure each match is, and what happens when NVD cannot be reached.

The NVD answer in fixtures/nvd is synthetic (CVE-2099-*), in the API 2.0 format."""

from __future__ import annotations

import asyncio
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
from teufelsberg.config import InventoryItemSettings, Settings
from teufelsberg.cpe import product_cpe
from teufelsberg.db.models import InventoryItem, KevMatch, NvdCpeCache
from teufelsberg.feeds.http import FeedError
from teufelsberg.feeds.kev import evaluate, parse_catalogue, record
from teufelsberg.feeds.nvd import (
    FRESH,
    STALE_AFTER,
    NvdRange,
    affected,
    kev_cves,
    load_cache,
    parse_answer,
    refresh,
)
from teufelsberg.inventory import parse_csv
from teufelsberg.plugins.api import EventIn

from .conftest import csrf_header, login
from .ingest_support import call, runtime_of
from .test_kev import NOV_01

NVD = Path(__file__).parent / "fixtures" / "nvd" / "fortios-kev.json"
FORTIOS = "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*"
T0 = datetime(2026, 12, 6, 12, tzinfo=UTC)


def _answer() -> dict[str, list[NvdRange]]:
    return parse_answer(json.loads(NVD.read_bytes()), product_cpe(FORTIOS))


# --- reading NVD ---------------------------------------------------------------------------


def test_only_configurations_where_the_cpe_is_vulnerable_count() -> None:
    answer = _answer()
    assert sorted(answer) == ["CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0004"]
    assert answer["CVE-2099-0002"] == [NvdRange(start="7.4.0", start_incl=True, end="7.4.5")]


@pytest.mark.parametrize(
    ("cve", "version", "expected"),
    [
        ("CVE-2099-0001", "7.4.3", False),  # fixed in 7.4.2
        ("CVE-2099-0001", "7.4.1", True),
        ("CVE-2099-0001", "7.2.9", False),  # before the range
        ("CVE-2099-0002", "7.4.3", True),
        ("CVE-2099-0004", "7.4.3", True),  # listed exactly
        ("CVE-2099-0004", "7.0.1", None),  # only "-" left: cannot tell
        ("CVE-2099-0002", "build-x", None),
        ("CVE-2099-0002", None, None),  # no version declared
    ],
)
def test_is_a_version_affected(cve: str, version: str | None, expected: bool | None) -> None:
    assert affected(_answer()[cve], version) is expected


def test_a_range_seetact_cannot_read_is_not_a_no() -> None:
    assert affected([NvdRange(end="R16B", end_incl=True)], "7.4.3") is None
    assert affected([], "7.4.3") is None


async def test_the_query_names_the_cpe_only_and_pages() -> None:
    seen: list[httpx.Request] = []
    body = json.loads(NVD.read_bytes())

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        start = int(request.url.params.get("startIndex", "0"))
        page = {**body, "totalResults": 4, "resultsPerPage": 2, "startIndex": start}
        page["vulnerabilities"] = body["vulnerabilities"][start : start + 2]
        return httpx.Response(200, json=page)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        answer = await kev_cves(http, product_cpe(FORTIOS), key="k-123", pause=_no_pause)
    assert sorted(answer) == ["CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0004"]
    assert len(seen) == 2
    first = seen[0]
    assert first.url.params["virtualMatchString"] == "cpe:2.3:o:fortinet:fortios"
    assert "hasKev" in str(first.url)
    assert first.headers["apiKey"] == "k-123"
    assert "7.4" not in str(first.url)  # never the product's version


async def test_nvd_errors_have_codes() -> None:
    async def fail(code: int) -> FeedError:
        transport = httpx.MockTransport(lambda r: httpx.Response(code))
        async with httpx.AsyncClient(transport=transport) as http:
            with pytest.raises(FeedError) as exc:
                await kev_cves(http, product_cpe(FORTIOS), key=None, pause=_no_pause)
        return exc.value

    assert (await fail(403)).code == "nvd_refused"
    assert (await fail(503)).code == "nvd_unreachable"
    redirect = httpx.MockTransport(
        lambda r: httpx.Response(302, headers={"location": "https://evil.example.com/"})
    )
    async with httpx.AsyncClient(transport=redirect) as http:
        with pytest.raises(FeedError) as exc:
            await kev_cves(http, product_cpe(FORTIOS), key="k", pause=_no_pause)
    assert exc.value.code == "nvd_unreachable"  # a redirect is never followed with the key


async def _no_pause(seconds: float) -> bool:
    return False


# --- the inventory takes CPEs --------------------------------------------------------------


def test_settings_keep_cpes_without_version() -> None:
    item = InventoryItemSettings(
        vendor="Fortinet",
        product="FortiOS",
        cpes=["cpe:/o:fortinet:fortios", "cpe:2.3:o:fortinet:fortios", "cpe:2.3:a:netgate:pfsense"],
    )
    assert item.cpes == [
        "cpe:2.3:a:netgate:pfsense:*:*:*:*:*:*:*:*",
        "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*",
    ]
    with pytest.raises(ValueError, match="version in its own field"):
        InventoryItemSettings(vendor="a", product="b", cpes=["cpe:2.3:o:fortinet:fortios:7.4"])
    with pytest.raises(ValueError, match="at most 8"):
        InventoryItemSettings(vendor="a", product="b", cpes=[f"cpe:2.3:a:v:p{i}" for i in range(9)])


def test_the_csv_import_takes_a_cpes_column() -> None:
    [item] = parse_csv(
        b"vendor,product,cpes\nFortinet,FortiOS,cpe:2.3:o:fortinet:fortios;cpe:/a:fortinet:fortiproxy\n"
    )
    assert item.cpes == [
        "cpe:2.3:a:fortinet:fortiproxy:*:*:*:*:*:*:*:*",
        "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*",
    ]


# --- matching with a running app -----------------------------------------------------------


@pytest.fixture
def make_client(make_settings: Callable[..., Settings]) -> Iterator[Callable[..., TestClient]]:
    clients: list[Any] = []

    def make(*inventory: dict[str, Any]) -> TestClient:
        settings = make_settings(sites=[{"name": "default", "inventory": list(inventory)}])
        cm = TestClient(create_app(settings))
        client = cm.__enter__()
        clients.append(cm)
        login(client)
        client.headers.update(csrf_header(client))
        return client

    yield make
    while clients:
        clients.pop().__exit__(None, None, None)


FORTI = {"vendor": "Fortinet", "product": "FortiOS", "version": "7.4.3", "cpes": [FORTIOS]}


def _cache(client: TestClient, fetched: datetime, answer: dict[str, Any] | None = None) -> None:
    rt = runtime_of(client)

    async def go() -> None:
        async with rt.sessionmaker.begin() as s:
            s.add(
                NvdCpeCache(
                    site_id=rt.site_ids["default"],
                    cpe=FORTIOS,
                    fetched_at=fetched,
                    checked_at=fetched,
                    cves={k: [r.dump() for r in v] for k, v in (answer or _answer()).items()},
                )
            )

    call(client, go)


def _run(client: TestClient) -> list[EventIn]:
    rt = runtime_of(client)
    catalogue = parse_catalogue(NOV_01.read_bytes())

    async def go() -> list[EventIn]:
        async with rt.sessionmaker() as s:
            nvd = await load_cache(s, rt.site_ids["default"])
            evaluation = await evaluate(s, rt.site_ids["default"], catalogue, T0, nvd)
            await record(s, evaluation, T0)
            await s.commit()
            return evaluation.events

    return call(client, go)  # type: ignore[no-any-return]


def _matches(client: TestClient) -> dict[str, KevMatch]:
    async def go() -> dict[str, KevMatch]:
        async with runtime_of(client).sessionmaker() as s:
            return {m.cve_id: m for m in await s.scalars(select(KevMatch))}

    return call(client, go)  # type: ignore[no-any-return]


def test_a_cpe_finds_what_the_name_misses_and_drops_what_the_version_excludes(
    make_client: Callable[..., TestClient],
) -> None:
    client = make_client(FORTI)
    _cache(client, T0)
    events = _run(client)
    matches = _matches(client)
    # 0001: the name matches, but NVD lists 7.4.3 as fixed: no match
    # 0002: CPE and version inside the range: certain
    # 0004: KEV calls it Microsoft Windows; NVD lists FortiOS 7.4.3: certain, through the CPE
    assert sorted(matches) == ["CVE-2099-0002", "CVE-2099-0004"]
    assert {c: (m.basis, m.version_certain) for c, m in matches.items()} == {
        "CVE-2099-0002": ("cpe", True),
        "CVE-2099-0004": ("cpe", True),
    }
    [baseline] = events
    assert baseline.attributes["cves"] == ["CVE-2099-0002", "CVE-2099-0004"]


def test_without_a_cpe_the_name_matches_as_before(make_client: Callable[..., TestClient]) -> None:
    client = make_client({**FORTI, "cpes": []})
    _cache(client, T0)  # a cache for a CPE the product does not have changes nothing
    _run(client)
    matches = _matches(client)
    assert sorted(matches) == ["CVE-2099-0001", "CVE-2099-0002"]
    assert {m.basis for m in matches.values()} == {"name"}


def test_without_a_version_a_cpe_match_is_probable(make_client: Callable[..., TestClient]) -> None:
    client = make_client({**FORTI, "version": None})
    _cache(client, T0)
    _run(client)
    matches = _matches(client)
    assert sorted(matches) == ["CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0004"]
    assert {m.version_certain for m in matches.values()} == {False}
    assert {m.basis for m in matches.values()} == {"cpe"}


def test_the_api_says_how_each_match_was_made(make_client: Callable[..., TestClient]) -> None:
    client = make_client(FORTI)
    # a fresh answer whatever day the test runs: the API reads staleness against now
    fresh = datetime.now(UTC).replace(microsecond=0) - timedelta(hours=1)
    _cache(client, fresh)
    _run(client)
    item_id = client.get("/api/v1/inventory").json()[0]["id"]
    item = client.get(f"/api/v1/inventory/items/{item_id}").json()
    assert item["cpes"] == [FORTIOS]
    assert {m["cve"]: m["basis"] for m in item["matches"]["kev"]} == {
        "CVE-2099-0002": "cpe",
        "CVE-2099-0004": "cpe",
    }
    assert item["nvd"] == [{"cpe": FORTIOS, "checked_at": fresh.isoformat(), "stale": False}]


def test_changing_the_cpes_starts_again(make_client: Callable[..., TestClient]) -> None:
    client = make_client()
    r = client.post("/api/v1/inventory/items", json={"vendor": "Fortinet", "product": "FortiOS"})
    item_id = r.json()["id"]
    r = client.patch(
        f"/api/v1/inventory/items/{item_id}", json={"cpes": ["cpe:/o:fortinet:fortios"]}
    )
    assert r.status_code == 200, r.text
    assert r.json()["cpes"] == [FORTIOS]
    rt = runtime_of(client)

    async def entry() -> Any:
        from teufelsberg.db.models import AuditEntry

        async with rt.sessionmaker() as s:
            rows = await s.scalars(
                select(AuditEntry).where(AuditEntry.action == "inventory.updated")
            )
            return list(rows)[-1].details

    assert call(client, entry)["rebaselined"] is True
    bad = client.patch(f"/api/v1/inventory/items/{item_id}", json={"cpes": ["fortios"]})
    assert bad.status_code == 422


# --- refreshing the cache ------------------------------------------------------------------


def _items(client: TestClient) -> list[InventoryItem]:
    async def go() -> list[InventoryItem]:
        async with runtime_of(client).sessionmaker() as s:
            return list(await s.scalars(select(InventoryItem)))

    return call(client, go)  # type: ignore[no-any-return]


def _refresh(
    client: TestClient, handler: Callable[[httpx.Request], httpx.Response], now: datetime
) -> Any:
    rt = runtime_of(client)

    async def go() -> Any:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            return await refresh(
                rt.sessionmaker, rt.site_ids["default"], http, None, now, _no_pause
            )

    return call(client, go)


def test_a_fresh_answer_is_not_asked_again(make_client: Callable[..., TestClient]) -> None:
    client = make_client(FORTI)
    calls: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(1)
        return httpx.Response(200, content=NVD.read_bytes())

    outcome = _refresh(client, handler, T0)
    assert outcome.asked == 1
    assert not outcome.stale
    _refresh(client, handler, T0 + FRESH - timedelta(minutes=1))
    assert len(calls) == 1
    _refresh(client, handler, T0 + FRESH + timedelta(minutes=1))
    assert len(calls) == 2


def test_a_failure_keeps_the_last_answer_and_reports_after_a_week(
    make_client: Callable[..., TestClient],
) -> None:
    client = make_client(FORTI)
    _refresh(client, lambda r: httpx.Response(200, content=NVD.read_bytes()), T0)
    down = lambda r: httpx.Response(503)  # noqa: E731
    outcome = _refresh(client, down, T0 + timedelta(days=2))
    assert outcome.failed == 1
    assert not outcome.stale
    rt = runtime_of(client)

    async def cached() -> Any:
        async with rt.sessionmaker() as s:
            return await load_cache(s, rt.site_ids["default"])

    assert sorted(call(client, cached)[FORTIOS]) == [
        "CVE-2099-0001",
        "CVE-2099-0002",
        "CVE-2099-0004",
    ]
    outcome = _refresh(client, down, T0 + STALE_AFTER + timedelta(hours=1))
    assert outcome.stale == [FORTIOS]


def test_the_feed_refreshes_and_reports_nvd_unreachable(
    make_client: Callable[..., TestClient],
) -> None:
    client = make_client(FORTI)
    rt = runtime_of(client)

    async def never() -> Any:
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(lambda r: httpx.Response(503))
        ) as http:
            return await refresh(rt.sessionmaker, rt.site_ids["default"], http, None, T0, _no_pause)

    outcome = call(client, never)
    assert outcome.stale == [FORTIOS]  # never answered: stale at once


def test_the_stop_is_honoured_between_requests(make_client: Callable[..., TestClient]) -> None:
    client = make_client(
        FORTI,
        {"vendor": "Netgate", "product": "pfSense", "cpes": ["cpe:2.3:a:netgate:pfsense"]},
    )
    rt = runtime_of(client)
    calls: list[int] = []

    async def stop(seconds: float) -> bool:
        return True

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(1)
        return httpx.Response(200, content=NVD.read_bytes())

    async def go() -> Any:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            return await refresh(rt.sessionmaker, rt.site_ids["default"], http, None, T0, stop)

    outcome = call(client, go)
    assert len(calls) == 1
    assert outcome.stopped


def test_core_feed_kev_offers_an_nvd_key_credential() -> None:
    from teufelsberg.feeds.kev import KevFeed
    from teufelsberg.plugins.api import credential_options

    assert credential_options(KevFeed.options_model) == {"nvd_key_file"}


def test_names_and_cpes_never_leave_with_the_version() -> None:
    # the request is built from the CPE alone
    assert product_cpe(FORTIOS).short() == "cpe:2.3:o:fortinet:fortios"
    assert asyncio.iscoroutinefunction(kev_cves)
