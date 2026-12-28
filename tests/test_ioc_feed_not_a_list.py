"""What an indicator feed refuses to take for a list: a web page, an
answer that is mostly unreadable, and a first read with no address at all. Each keeps the
last good list, puts the source in error and says why, instead of a healthy-looking
list that matches nothing."""

from __future__ import annotations

from collections.abc import Callable

import httpx2 as httpx
import pytest
from starlette.testclient import TestClient

from teufelsberg.feeds import FeedCore
from teufelsberg.feeds.http import FeedError, Fetched
from teufelsberg.feeds.ioc import IocFeed, IocOptions, judge, not_a_page, parse_list
from teufelsberg.source_errors import error_text

from .ingest_support import call, runtime_of
from .test_ioc_feed import C2, URL, client  # noqa: F401 - fixture

HTML = b"<!DOCTYPE html>\n<html><head><title>Sign in</title></head><body>x</body></html>\n"


def _poll_with(c: TestClient, handler: Callable[[httpx.Request], httpx.Response]) -> None:
    rt = runtime_of(c)
    src = rt.sources["ti"]
    ctx = rt.plugin_host.context("ti")
    core = FeedCore(rt.sessionmaker, src.site_id, src.id, rt.freshness.writer, rt.ingest.indicators)

    async def go() -> None:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            await IocFeed().poll(ctx, core, http, IocOptions.model_validate(dict(src.options)))

    call(c, go)


def _answer(body: bytes, content_type: str = "text/plain") -> Callable[..., httpx.Response]:
    return lambda request: httpx.Response(200, content=body, headers={"content-type": content_type})


def _detail(c: TestClient) -> dict:  # type: ignore[type-arg]
    return c.get("/api/v1/sources/ti").json()  # type: ignore[no-any-return]


# --- the checks -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "done",
    [
        Fetched(b"198.51.100.66\n", "text/html; charset=utf-8", None),  # declared
        Fetched(HTML, "text/plain", None),  # or recognised
        Fetched(b"\n  <html lang=en>", "application/octet-stream", None),
    ],
)
def test_a_web_page_is_not_a_list(done: Fetched) -> None:
    with pytest.raises(FeedError) as err:
        not_a_page(done)
    assert err.value.code == "web_page"


def test_a_list_is_no_web_page() -> None:
    not_a_page(Fetched(b"198.51.100.66\n", "text/plain", None))


def test_a_redirect_to_another_host_is_named() -> None:
    with pytest.raises(FeedError) as err:
        not_a_page(Fetched(HTML, "text/html", "platform.example"))
    assert err.value.moved_to == "platform.example"
    assert "redirected to platform.example" in str(err.value)


@pytest.mark.parametrize("first", [True, False])
def test_mostly_unreadable_is_refused_at_any_read(first: bool) -> None:
    raw = b"198.51.100.66\n" + b"".join(b"Error: please sign in %d\n" % i for i in range(20))
    parsed = parse_list(raw, IocOptions.model_validate({"url": URL}))
    with pytest.raises(FeedError) as err:
        judge(parsed, first)
    assert err.value.code == "mostly_unreadable"


def test_a_first_read_needs_an_address() -> None:
    domains = parse_list(b"evil.example\nbad.example\n", IocOptions.model_validate({"url": URL}))
    with pytest.raises(FeedError) as err:
        judge(domains, first=True)
    assert err.value.code == "no_addresses"
    assert "none of the 2 entries" in str(err.value)
    judge(domains, first=False)  # later, an empty list is publish()'s matter (empty_list)


def test_each_code_has_words() -> None:
    from datetime import UTC, datetime

    for code in ("web_page", "no_addresses", "mostly_unreadable", "empty_list"):
        assert error_text(code, None, now=datetime.now(UTC))


# --- end to end ---------------------------------------------------------------------------------


def test_a_first_read_of_a_sign_in_page_is_an_error(client: TestClient) -> None:  # noqa: F811
    """ELLIO's community feed on 13 December 2026: the address redirects to a platform
    that asks for an account and answers 200 with HTML."""

    def moved(request: httpx.Request) -> httpx.Response:
        if request.url.host == "feeds.example":
            return httpx.Response(301, headers={"location": "https://platform.example/"})
        return httpx.Response(200, content=HTML, headers={"content-type": "text/html"})

    _poll_with(client, moved)
    detail = _detail(client)
    assert detail["status"] == "error"
    assert "redirected to platform.example" in detail["last_error"]
    assert "indicators" not in detail or not (detail["indicators"] or {}).get("addresses")
    page = client.get("/settings/sources/ti").text
    assert "The address returns a web page, not a list" in page


def test_a_first_read_with_no_address_is_an_error(client: TestClient) -> None:  # noqa: F811
    _poll_with(client, _answer(b"# a list of domains\nevil.example\n"))
    detail = _detail(client)
    assert detail["status"] == "error"
    assert "none of the 1 entries" in detail["last_error"]


def test_a_garbled_read_keeps_the_last_list(client: TestClient) -> None:  # noqa: F811
    _poll_with(client, _answer(f"{C2}\n".encode()))
    assert _detail(client)["status"] == "ok"
    garbled = f"{C2}\n".encode() + b"".join(b"Service unavailable %d\n" % i for i in range(30))
    _poll_with(client, _answer(garbled))
    detail = _detail(client)
    assert detail["status"] == "error"
    assert "not readable" in detail["last_error"]
    assert detail["indicators"]["addresses"] == 1  # the last good list, untouched
    _poll_with(client, _answer(f"{C2}\n198.51.100.67\n".encode()))
    detail = _detail(client)
    assert detail["status"] == "ok"
    assert detail["indicators"]["addresses"] == 2
