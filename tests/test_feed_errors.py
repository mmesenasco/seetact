"""A feed's errors in words, a provider's rate limit respected, and "Fetch now".

The case behind it: an indicator list answering HTTP 429 showed only "HTTP 429 from the
feed", counted as a broken source, and nothing let a person read it again sooner.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from pathlib import Path
from typing import Any

import httpx2 as httpx
import pytest
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import AuditEntry, Source
from teufelsberg.feeds import FeedCore
from teufelsberg.feeds.http import MAX_RETRY_AFTER_S, FeedError, get, retry_after
from teufelsberg.feeds.ioc import IocFeed, IocOptions
from teufelsberg.source_errors import error_text

from .conftest import csrf_header, login
from .ingest_support import call, runtime_of

URL = "https://feeds.example/list.txt"
NOW = datetime(2026, 12, 9, 15, 54, tzinfo=UTC)


# --- Retry-After and the provider's answer ------------------------------------------------


def test_retry_after_in_seconds_or_as_a_date_and_capped() -> None:
    assert retry_after("600") == 600
    assert retry_after(format_datetime(NOW + timedelta(minutes=5), usegmt=True), NOW) == 300
    assert retry_after(format_datetime(NOW - timedelta(minutes=5), usegmt=True), NOW) == 0
    assert retry_after("9999999") == MAX_RETRY_AFTER_S
    assert retry_after("soon") is None
    assert retry_after(None) is None


def _answer(status: int, headers: dict[str, str] | None = None) -> FeedError:
    transport = httpx.MockTransport(lambda r: httpx.Response(status, headers=headers or {}))

    async def go() -> None:
        async with httpx.AsyncClient(transport=transport) as http:
            await get(http, URL, 1024)

    with pytest.raises(FeedError) as exc:
        asyncio.run(go())
    return exc.value


def test_a_429_is_a_rate_limit_with_its_wait_and_other_answers_keep_their_status() -> None:
    limited = _answer(429, {"Retry-After": "600"})
    assert (limited.code, limited.status, limited.retry_after_s) == ("rate_limited", 429, 600)
    unavailable = _answer(503, {"Retry-After": "120"})
    assert (unavailable.code, unavailable.status, unavailable.retry_after_s) == (
        "http_error",
        503,
        120,
    )
    refused = _answer(403, {"Retry-After": "120"})
    assert (refused.code, refused.status, refused.retry_after_s) == ("http_error", 403, None)


# --- the words -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("status", "words"),
    [
        (401, "the key is wrong"),
        (403, "The provider refused the request (HTTP 403)"),
        (404, "Nothing was found at this address (HTTP 404)"),
        (410, "no longer publishes"),
        (408, "did not answer in time"),
        (504, "did not answer in time"),
        (500, "a problem of its own (HTTP 500)"),
        (502, "a problem of its own"),
        (418, "refused the request (HTTP 418)"),
    ],
)
def test_each_http_status_in_words(status: int, words: str) -> None:
    text = error_text("http_error", status, now=NOW)
    assert text is not None
    assert words in text


def test_a_rate_limit_says_when_seetact_reads_again_and_what_stays_in_use() -> None:
    text = error_text(
        "rate_limited",
        429,
        now=NOW,
        retry_until=NOW + timedelta(minutes=26),
        last_good=NOW - timedelta(hours=2),
    )
    assert text is not None
    assert "limiting requests (HTTP 429)" in text
    assert "reads again in 26 min" in text
    assert "read 2 h ago stays in use" in text
    without_wait = error_text("rate_limited", 429, now=NOW)
    assert without_wait is not None
    assert "a full interval" in without_wait
    assert "Nothing has been read from it yet" in without_wait


def test_known_codes_without_a_status_and_unknown_ones() -> None:
    assert "could not reach the provider" in (error_text("fetch_failed", None, now=NOW) or "")
    assert error_text("something_else", None, now=NOW) is None


# --- when the next read comes --------------------------------------------------------------


class _Ctx:
    """Records the waits asked of it; ``stop`` after a number of them."""

    def __init__(self, stop_after: int = 99) -> None:
        self.waits: list[float] = []
        self.stop_after = stop_after
        self.reported: list[dict[str, Any]] = []

    async def pause(self, seconds: float) -> bool:
        self.waits.append(seconds)
        await asyncio.sleep(0)
        return len(self.waits) >= self.stop_after

    async def report_error(self, message: str, **kw: Any) -> None:
        self.reported.append({"message": message, **kw})


def _core(sessionmaker: Any = None) -> FeedCore:
    return FeedCore(sessionmaker, "site", "src")  # type: ignore[arg-type]


def test_the_next_read_never_comes_before_the_interval_nor_the_retry_after() -> None:
    core = _core()
    assert all(3600 <= core.next_wait(3600) <= 3960 for _ in range(500))
    core.pace.retry_until = NOW + timedelta(hours=2)
    assert core.next_wait(3600, NOW) == 7200


def test_a_report_keeps_the_status_and_the_wait() -> None:
    core, ctx = _core(), _Ctx()
    error = FeedError("HTTP 429 from the feed", code="rate_limited", status=429, retry_after_s=600)
    asyncio.run(core.report(ctx, error))  # type: ignore[arg-type]
    assert ctx.reported == [
        {
            "message": "HTTP 429 from the feed",
            "code": "rate_limited",
            "status": 429,
            "retry_after_s": 600,
        }
    ]
    assert core.pace.retry_until is not None
    assert core.next_wait(60) >= 590
    asyncio.run(core.report(ctx, FeedError("down", code="fetch_failed")))  # type: ignore[arg-type]
    assert core.pace.retry_until is None


def test_fetch_now_ends_the_wait() -> None:
    core = _core()

    class Slow(_Ctx):
        async def pause(self, seconds: float) -> bool:
            self.waits.append(seconds)
            await asyncio.sleep(30)
            return False

    async def go() -> bool:
        waiting = asyncio.ensure_future(core.wait_next(Slow(), 3600))  # type: ignore[arg-type]
        await asyncio.sleep(0.01)
        core.fetch_now.set()
        return await asyncio.wait_for(waiting, 2)

    assert asyncio.run(go()) is False  # read now, not stopping
    assert not core.fetch_now.is_set()


# --- end to end --------------------------------------------------------------------------------


@pytest.fixture
def client(
    make_settings: Callable[..., Settings], secret_file: Path, monkeypatch: pytest.MonkeyPatch
) -> Iterator[TestClient]:
    async def idle(self: IocFeed, ctx: Any, core: Any) -> None:
        while not await ctx.pause(3600):
            pass

    monkeypatch.setattr(IocFeed, "run_feed", idle)
    settings = make_settings(
        sources=[
            {"name": "ti", "plugin": "ioc-feed", "options": {"url": URL, "interval_min": 60}},
        ],
    )
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def _poll(c: TestClient, status: int, body: bytes = b"", headers: dict[str, str] | None = None):  # type: ignore[no-untyped-def]
    rt = runtime_of(c)
    src = rt.sources["ti"]
    ctx = rt.plugin_host.context("ti")
    core = FeedCore(rt.sessionmaker, src.site_id, src.id, rt.freshness.writer, rt.ingest.indicators)
    transport = httpx.MockTransport(
        lambda request: httpx.Response(status, content=body, headers=headers or {})
    )

    async def go() -> None:
        async with httpx.AsyncClient(transport=transport) as http:
            await IocFeed().poll(ctx, core, http, IocOptions.model_validate(dict(src.options)))

    call(c, go)


def _set_until(c: TestClient, until: datetime | None) -> None:
    rt = runtime_of(c)

    async def go() -> None:
        async with rt.sessionmaker.begin() as s:
            row = (await s.execute(select(Source).where(Source.config_ref == "ti"))).scalar_one()
            row.retry_after_until = until

    call(c, go)


def test_a_rate_limit_is_not_an_error_and_says_what_it_means(client: TestClient) -> None:
    _poll(client, 200, b"198.51.100.66\n")
    _poll(client, 429, headers={"Retry-After": "1800"})
    detail = client.get("/api/v1/sources/ti").json()
    assert detail["status"] == "ok"  # the last list stays in use: not a broken source
    assert (detail["last_error_code"], detail["last_error_status"]) == ("rate_limited", 429)
    assert detail["retry_after_until"] is not None
    overview = client.get("/").text
    assert "limiting requests" not in overview  # not in Needs attention while the list holds
    assert "ti reports an error" not in overview
    page = client.get("/settings/sources/ti").text
    assert "limiting requests (HTTP 429)" in page
    assert re.search(r"reads again in (29|30) min", page)
    assert "The provider asked to wait" in page
    assert 'action="/settings/sources/ti/fetch"' not in page  # no button while it asks to wait
    refused = client.post("/api/v1/sources/ti/fetch")
    assert refused.status_code == 409
    assert refused.json()["code"] == "provider_asked_to_wait"
    _poll(client, 200, b"198.51.100.66\n")  # a good read ends the wait
    assert client.get("/api/v1/sources/ti").json()["retry_after_until"] is None


def test_an_error_in_needs_attention_says_what_it_means(client: TestClient) -> None:
    _poll(client, 403)
    assert client.get("/api/v1/sources/ti").json()["status"] == "error"
    overview = client.get("/").text
    assert "The provider refused the request (HTTP 403)" in overview
    assert "HTTP 403 from the feed" not in overview  # the words, not the raw message


def test_fetch_now_wakes_the_feed_and_is_audited(client: TestClient) -> None:
    rt = runtime_of(client)
    page = client.get("/settings/sources/ti").text
    assert 'action="/settings/sources/ti/fetch"' in page
    assert "Fetch now" in page
    core = rt.plugin_host._feeds["ti"]
    assert not core.fetch_now.is_set()
    answer = client.post("/settings/sources/ti/fetch", follow_redirects=False)
    assert answer.status_code == 303
    assert re.search(r"\?fetch=requested&at=\d+#working$", answer.headers["location"])
    assert core.fetch_now.is_set()
    assert client.post("/api/v1/sources/ti/fetch").status_code == 202

    async def audited() -> list[str]:
        async with rt.sessionmaker() as s:
            rows = await s.scalars(
                select(AuditEntry.action).where(AuditEntry.action == "source.fetch_requested")
            )
            return list(rows)

    assert len(call(client, audited)) == 2
    _set_until(client, datetime.now(UTC) + timedelta(minutes=10))
    refused = client.post("/settings/sources/ti/fetch", follow_redirects=False)
    assert refused.headers["location"].endswith("?fetch=refused#working")


def test_fetch_now_needs_an_admin_and_a_reading_source(
    client: TestClient, make_settings: Callable[..., Settings]
) -> None:
    assert client.post("/api/v1/sources/nothing/fetch").status_code == 404
    client.cookies.clear()
    client.headers.pop("x-csrf-token", None)
    assert client.post("/api/v1/sources/ti/fetch").status_code in (401, 403)


@pytest.mark.parametrize("seconds_ago", [600, None])
def test_a_restart_does_not_read_again_before_the_interval(
    client: TestClient, seconds_ago: int | None
) -> None:
    rt = runtime_of(client)
    src = rt.sources["ti"]

    async def go() -> list[float]:
        async with rt.sessionmaker.begin() as s:
            row = await s.get(Source, src.id)
            assert row is not None
            row.last_success_at = (
                datetime.now(UTC) - timedelta(seconds=seconds_ago) if seconds_ago else None
            )
            row.updated_at = datetime.now(UTC) - timedelta(days=1)
        ctx = _Ctx(stop_after=1)
        core = FeedCore(rt.sessionmaker, src.site_id, src.id)
        await core.wait_first(ctx, 3600)  # type: ignore[arg-type]
        return ctx.waits

    waits = call(client, go)
    if seconds_ago is None:
        assert waits == []  # never read: read at once
    else:
        assert len(waits) == 1
        assert 2990 <= waits[0] <= 3000


def test_changed_options_read_at_once_but_a_retry_after_still_holds(client: TestClient) -> None:
    rt = runtime_of(client)
    src = rt.sources["ti"]

    async def go(until: datetime | None) -> list[float]:
        async with rt.sessionmaker.begin() as s:
            row = await s.get(Source, src.id)
            assert row is not None
            row.last_success_at = datetime.now(UTC) - timedelta(minutes=10)
            row.updated_at = datetime.now(UTC) - timedelta(minutes=1)  # options changed since
            row.retry_after_until = until
        ctx = _Ctx(stop_after=1)
        await FeedCore(rt.sessionmaker, src.site_id, src.id).wait_first(ctx, 3600)  # type: ignore[arg-type]
        return ctx.waits

    assert call(client, lambda: go(None)) == []
    (wait,) = call(client, lambda: go(datetime.now(UTC) + timedelta(minutes=20)))
    assert 1190 <= wait <= 1200


def test_a_rate_limit_after_an_error_ends_the_error(client: TestClient) -> None:
    """Rc1 had marked ThreatFox's 429 as an error, and rc2's rate
    limits never cleared it: the source stayed "Error" with its list in use."""
    _poll(client, 200, b"198.51.100.66\n")
    _poll(client, 500)
    assert client.get("/api/v1/sources/ti").json()["status"] == "error"
    _poll(client, 429, headers={"Retry-After": "7200"})
    detail = client.get("/api/v1/sources/ti").json()
    assert detail["status"] == "ok"
    assert detail["last_error_code"] == "rate_limited"


def test_a_rate_limit_with_nothing_read_keeps_the_error(client: TestClient) -> None:
    _poll(client, 500)
    _poll(client, 429, headers={"Retry-After": "7200"})
    overview = client.get("/").text
    assert client.get("/api/v1/sources/ti").json()["status"] == "error"
    assert "limiting requests (HTTP 429)" in overview
    assert re.search(r"reads again in (1 h|2 h|119 min|120 min)", overview)


def _client_certificate_expires(c: TestClient, days: int) -> None:
    rt = runtime_of(c)
    day = (datetime.now(UTC) + timedelta(days=days)).date().isoformat()

    async def go() -> None:
        async with rt.sessionmaker.begin() as s:
            row = (await s.execute(select(Source).where(Source.config_ref == "ti"))).scalar_one()
            row.plugin_state = {
                **(row.plugin_state or {}),
                "client_certificate": {
                    "subject": "seetact.example.org",
                    "issuer": "Example Issuing CA",
                    "sha256": "0" * 64,
                    "expires": day,
                },
            }

    call(c, go)


def test_a_client_certificate_close_to_expiry_needs_attention(client: TestClient) -> None:
    _client_certificate_expires(client, 90)
    assert "client certificate expires" not in client.get("/").text
    page = client.get("/settings/sources/ti").text
    assert "seetact.example.org, issued by Example Issuing CA, valid until" in page
    _client_certificate_expires(client, 20)
    assert "ti: its client certificate expires on" in client.get("/").text
    _client_certificate_expires(client, -1)
    assert "ti: its client certificate expired on" in client.get("/").text
    assert "expired on" in client.get("/settings/sources/ti").text
