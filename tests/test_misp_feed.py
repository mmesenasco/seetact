"""MISP indicator source (ADR 0052): published, to_ids address attributes from
/attributes/restSearch, with tag filters and C2 tags, matched like ``ioc-feed``.

Attributes here are synthetic; addresses are RFC 5737."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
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
from teufelsberg.feeds.misp import MispFeed, MispOptions, attributes, search

from .conftest import csrf_header, login
from .ingest_support import call, ev, runtime_of
from .test_ioc_feed import _process

URL = "https://misp.example"
INSIDE = "192.0.2.10"
C2 = "198.51.100.7"
BAD = "203.0.113.9"


def attr(value: str, type_: str = "ip-dst", tags: list[str] | None = None) -> dict[str, Any]:
    return {
        "type": type_,
        "value": value,
        "to_ids": True,
        "Tag": [{"name": t} for t in tags or []],
    }


def _body(items: list[dict[str, Any]]) -> bytes:
    return json.dumps({"response": {"Attribute": items}}).encode()


@pytest.fixture
def key_file(tmp_path: Path) -> Path:
    path = tmp_path / "misp_key"
    path.write_text("k" * 40)
    return path


def _options(key_file: Path, **kw: Any) -> MispOptions:
    return MispOptions(url=URL, key_file=str(key_file), **kw)


# --- reading the answer ---------------------------------------------------------------------


def test_addresses_and_c2_tags_are_read() -> None:
    found = attributes(
        [
            attr(C2, tags=["kill-chain:Command and Control"]),
            attr(f"{BAD}|443", "ip-dst|port"),
            attr("198.51.100.0/24", "ip-src"),
            attr("10.0.0.1"),  # private: would match the site
            attr("c2.example", "domain"),
            {**attr("198.51.100.99"), "to_ids": False},
            "not an attribute",
        ],
        c2_tags=["kill-chain:command and control"],
    )
    assert {str(n) for n in found.networks} == {f"{C2}/32", f"{BAD}/32", "198.51.100.0/24"}
    assert {str(n) for n in found.c2} == {f"{C2}/32"}
    assert found.skipped == {
        "private": 1,
        "domain": 1,
        "not_for_detection": 1,
        "unreadable": 1,  # not an attribute
    }


async def test_the_search_asks_for_published_detection_attributes(key_file: Path) -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        body = json.loads(request.content)
        items = [attr(C2)] * 2 if body["page"] == 1 else [attr(BAD)]
        return httpx.Response(200, content=_body(items))

    options = _options(key_file, days=30, tags=["tlp:clear"], not_tags=["false-positive"])
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        items = await search(http, options, "secret-key", page_size=2)
    assert len(items) == 3
    assert len(seen) == 2  # the second page was shorter: the last
    request = seen[0]
    assert str(request.url) == f"{URL}/attributes/restSearch"
    assert request.headers["authorization"] == "secret-key"
    body = json.loads(request.content)
    assert body["type"] == ["ip-src", "ip-dst", "ip-src|port", "ip-dst|port"]
    assert (body["to_ids"], body["published"], body["deleted"]) == (1, 1, 0)
    assert body["last"] == "30d"
    assert body["tags"] == ["tlp:clear", "!false-positive"]
    assert body["includeEventTags"] == 1


@pytest.mark.parametrize(
    ("status", "code"),
    [(401, "misp_refused"), (403, "misp_refused"), (500, "misp_unreachable")],
)
async def test_errors_have_codes(key_file: Path, status: int, code: str) -> None:
    transport = httpx.MockTransport(lambda r: httpx.Response(status))
    async with httpx.AsyncClient(transport=transport) as http:
        with pytest.raises(FeedError) as exc:
            await search(http, _options(key_file), "k")
    assert exc.value.code == code


async def test_redirects_and_odd_answers_are_refused(key_file: Path) -> None:
    for response, code in (
        (httpx.Response(302, headers={"location": "https://evil.example/"}), "misp_unreachable"),
        (httpx.Response(200, content=b"<html>"), "misp_invalid"),
        (httpx.Response(200, content=b'{"response": []}'), "misp_invalid"),
    ):
        transport = httpx.MockTransport(lambda r, resp=response: resp)
        async with httpx.AsyncClient(transport=transport) as http:
            with pytest.raises(FeedError) as exc:
                await search(http, _options(key_file), "k")
        assert exc.value.code == code


async def test_endless_pages_are_refused(key_file: Path) -> None:
    transport = httpx.MockTransport(lambda r: httpx.Response(200, content=_body([attr(C2)] * 2)))
    async with httpx.AsyncClient(transport=transport) as http:
        with pytest.raises(FeedError) as exc:
            await search(http, _options(key_file), "k", page_size=2, max_pages=3)
    assert exc.value.code == "misp_too_large"


def test_options_are_checked(key_file: Path) -> None:
    with pytest.raises(ValidationError):
        MispOptions(url="http://misp.example", key_file=str(key_file))
    with pytest.raises(ValidationError):
        MispOptions(url=URL)  # a key is needed
    with pytest.raises(ValidationError):
        _options(key_file, tags=["a" * 300])
    assert MispOptions(url="https://misp.example/", key_file=str(key_file)).url == URL


# --- the feed, with the app -----------------------------------------------------------------


@pytest.fixture
def client(
    make_settings: Callable[..., Settings],
    secret_file: Path,
    key_file: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> Iterator[TestClient]:
    async def idle(self: MispFeed, ctx: Any, core: Any) -> None:
        while not await ctx.pause(3600):
            pass

    monkeypatch.setattr(MispFeed, "run_feed", idle)
    settings = make_settings(
        sites=[{"name": "default", "internal_networks": ["192.0.2.0/24"]}],
        sources=[
            {"name": "echo", "plugin": "echo", "secret_file": secret_file},
            {
                "name": "isac",
                "plugin": "misp-feed",
                "options": {"url": URL, "key_file": str(key_file)},
            },
        ],
    )
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def _poll(c: TestClient, handler: Callable[[httpx.Request], httpx.Response]) -> None:
    rt = runtime_of(c)
    src = rt.sources["isac"]
    ctx = rt.plugin_host.context("isac")
    core = FeedCore(rt.sessionmaker, src.site_id, src.id, rt.freshness.writer, rt.ingest.indicators)

    async def go() -> None:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            await MispFeed().poll(ctx, core, http, MispOptions.model_validate(dict(src.options)))

    call(c, go)


def _events(c: TestClient, **params: str) -> list[dict[str, Any]]:
    return list(c.get("/api/v1/events", params=params).json()["items"])


def test_attributes_match_at_ingest_with_their_kind(client: TestClient) -> None:
    items = [attr(C2, tags=["kill-chain:Command and Control"]), attr(BAD)]
    _poll(client, lambda r: httpx.Response(200, content=_body(items)))
    now = datetime.now(UTC)
    _process(client, [ev(actor=INSIDE, type_="to-c2", destination=C2)], now)
    _process(client, [ev(actor=INSIDE, type_="to-bad", destination=BAD)], now)
    by_type = {e["type"]: e["attributes"] for e in _events(client, source="echo")}
    assert by_type["to-c2"]["c2_connection"] is True
    assert by_type["to-c2"]["ioc_feeds"] == ["isac"]
    assert by_type["to-bad"]["ioc_match"] is True
    assert "c2_connection" not in by_type["to-bad"]
    assert client.get("/api/v1/sources/isac").json()["status"] == "ok"


def test_the_source_says_what_the_feed_kept_and_skipped(client: TestClient) -> None:
    items = [
        attr(C2, tags=["kill-chain:Command and Control"]),
        attr(BAD),
        attr("10.0.0.1"),
        attr("0.0.0.0/1"),
        attr("d41d8cd98f00b204e9800998ecf8427e", "md5"),
    ]
    _poll(client, lambda r: httpx.Response(200, content=_body(items)))
    assert client.get("/api/v1/sources/isac").json()["indicators"] == {
        "addresses": 2,
        "c2": 1,
        "skipped": {"private": 1, "too_wide": 1, "hash": 1},
    }
    page = client.get("/settings/sources/isac").text
    assert "2 addresses kept, 1 of them a command-and-control server." in page


def test_a_failure_or_an_empty_answer_keeps_the_last_list(client: TestClient) -> None:
    _poll(client, lambda r: httpx.Response(200, content=_body([attr(C2)])))
    _poll(client, lambda r: httpx.Response(503))
    assert client.get("/api/v1/sources/isac").json()["status"] == "error"
    _poll(client, lambda r: httpx.Response(200, content=_body([])))
    assert "empty list" in (client.get("/api/v1/sources/isac").json()["last_error"] or "")
    _process(client, [ev(actor=INSIDE, type_="still", destination=C2)], datetime.now(UTC))
    (event,) = _events(client, source="echo")
    assert event["attributes"]["ioc_match"] is True


def test_the_feed_is_offered_in_the_wizard(client: TestClient) -> None:
    assert "misp-feed" in client.get("/settings/sources/new").text
