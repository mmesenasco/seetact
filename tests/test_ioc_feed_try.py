"""Trying an indicator list before creating the source: what seetact would read, the
format and column it recognises, and what went wrong in plain words (ADR 0040).

Addresses are RFC 5737 and RFC 3849; providers and keys are invented."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import httpx2 as httpx
import pytest
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.feeds import ioc
from teufelsberg.feeds.http import FeedError
from teufelsberg.feeds.ioc import IocOptions, detect, try_list

from .conftest import csrf_header, login

URL = "https://feeds.example/list.txt"
KEY = "k-123"
LIST = b"# drop list\n198.51.100.66\n203.0.113.0/24 ; SBL1\nevil.example\n"
THREATFOX = (
    b"################################################################\n"
    b"# ThreatFox IOCs: recent\n"
    b'# "first_seen_utc","ioc_id","ioc_value","ioc_type","threat_type"\n'
    b'"2026-12-07 10:00:00","1","198.51.100.7:443","ip:port","botnet_cc"\n'
    b'"2026-12-07 10:05:00","2","203.0.113.9:8080","ip:port","botnet_cc"\n'
)
CSV_HEADER = b"date,address,comment\n2026-12-01,198.51.100.66,scanner\n2026-12-02,2001:db8::5,bot\n"
HTML = b"<!DOCTYPE html>\n<html><head><title>Download</title></head><body>...</body></html>"


def _moved(request: httpx.Request) -> httpx.Response:
    if request.url.host == "feeds.example":
        return httpx.Response(302, headers={"location": "https://platform.example/login"})
    return httpx.Response(200, content=b"<p>sign in</p>", headers={"content-type": "text/html"})


def _opts(**kw: Any) -> IocOptions:
    return IocOptions.model_validate({"url": URL, **kw})


def _try(
    handler: Callable[[httpx.Request], httpx.Response], key: str | None = None, **kw: Any
) -> Any:
    import asyncio

    return asyncio.run(try_list(_opts(**kw), key, transport=httpx.MockTransport(handler)))


def _body(body: bytes, status: int = 200) -> Callable[[httpx.Request], httpx.Response]:
    return lambda request: httpx.Response(status, content=body)


# --- recognising the format -------------------------------------------------------------


def test_a_plain_list_is_recognised() -> None:
    assert detect(LIST) == ("list", None)


@pytest.mark.parametrize(
    ("raw", "column"),
    [
        (THREATFOX, "ioc_value"),  # a commented header, as ThreatFox exports it
        (CSV_HEADER, "address"),  # a header line
        (b"x,198.51.100.66\ny,203.0.113.9\nz,198.51.100.7\n", 2),  # no header: the number
    ],
)
def test_the_address_column_of_a_csv_is_found(raw: bytes, column: str | int) -> None:
    assert detect(raw) == ("csv", column)


def test_a_web_page_is_no_list() -> None:
    with pytest.raises(FeedError) as exc:
        detect(HTML)
    assert exc.value.code == "web_page"


# --- trying ------------------------------------------------------------------------------


def test_a_readable_list_says_what_it_would_keep() -> None:
    tried = _try(_body(LIST))
    assert tried.counts == {"addresses": 2, "c2": 0, "skipped": {"domain": 1}}
    assert tried.suggested is None  # the settings already fit


def test_a_csv_read_as_a_list_gets_a_suggestion() -> None:
    tried = _try(_body(THREATFOX))
    assert tried.suggested == {"format": "csv", "column": "ioc_value"}
    # what it would keep once the suggestion is applied
    assert tried.counts["addresses"] == 2


def test_the_status_of_a_refusal_is_kept() -> None:
    with pytest.raises(FeedError) as exc:
        _try(_body(b"denied", 403))
    assert (exc.value.code, exc.value.status) == ("http_error", 403)


def test_a_key_in_a_header_never_follows_a_redirect() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.host == "feeds.example":
            return httpx.Response(302, headers={"Location": "https://elsewhere.example/x"})
        return httpx.Response(200, content=LIST)

    with pytest.raises(FeedError) as exc:
        _try(handler, KEY, key_file="/dev/null", key_header="Auth-Key")
    assert exc.value.code == "redirect_with_key"
    assert [r.url.host for r in seen] == ["feeds.example"]  # the key went nowhere else


def test_without_a_key_a_redirect_is_followed() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "feeds.example":
            return httpx.Response(302, headers={"Location": "https://cdn.example/list.txt"})
        return httpx.Response(200, content=LIST)

    assert _try(handler).counts["addresses"] == 2


def test_the_feed_itself_never_follows_a_redirect_with_a_key_header() -> None:
    """The same rule for the running source, not only for the try."""
    assert ioc.follows_redirects(_opts(), None) is True
    assert ioc.follows_redirects(_opts(key_file="/dev/null", key_header="Auth-Key"), KEY) is False
    # a key in the address stays with the first host: a redirect carries no key
    assert ioc.follows_redirects(_opts(url=URL + "?k={key}", key_file="/dev/null"), KEY) is True


# --- the page ------------------------------------------------------------------------------


@pytest.fixture
def client(make_settings: Callable[..., Settings], secret_file: Path) -> Iterator[TestClient]:
    settings = make_settings(
        sites=[{"name": "default", "internal_networks": ["192.0.2.0/24"]}],
        sources=[{"name": "echo", "plugin": "echo", "secret_file": secret_file}],
    )
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def _form(c: TestClient, **extra: str) -> dict[str, str]:
    return {
        "plugin": "ioc-feed",
        "name": "drop",
        "site": "default",
        "opt_url": URL,
        "opt_format": "list",
        "opt_kind": "malicious",
        "csrf_token": c.headers["X-CSRF-Token"],
        **extra,
    }


def _page_try(c: TestClient, monkeypatch: pytest.MonkeyPatch, handler: Any, **extra: str) -> Any:
    monkeypatch.setattr(ioc, "TRY_TRANSPORT", httpx.MockTransport(handler))
    return c.post("/settings/sources/new/try", data=_form(c, **extra))


def test_what_the_list_holds_is_asked_in_words(client: TestClient) -> None:
    """The choice between c2 and malicious, with its consequences."""
    page = client.get("/settings/sources/new?plugin=ioc-feed").text
    assert "What is on this list?" in page
    assert 'type="radio" name="opt_kind" value="malicious" checked' in page
    assert 'type="radio" name="opt_kind" value="c2"' in page
    assert "Addresses known for bad behaviour" in page
    assert "Only command-and-control servers" in page
    assert "treated as infected: the level goes to 4" in page
    assert "Not sure? Choose the first one; you can change it later." in page
    # the malicious choice comes first
    assert page.index('value="malicious"') < page.index('value="c2"')


def test_the_form_has_a_try_button(client: TestClient) -> None:
    page = client.get("/settings/sources/new?plugin=ioc-feed").text
    assert 'formaction="/settings/sources/new/try#tried"' in page
    assert "Try the address" in page


def test_trying_shows_what_would_be_kept_and_creates_nothing(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    r = _page_try(client, monkeypatch, _body(LIST))
    assert r.status_code == 200, r.text
    assert "2 addresses kept" in r.text
    assert "1 domain" in r.text
    assert 'value="https://feeds.example/list.txt"' in r.text  # the form keeps its values
    names = [s["name"] for s in client.get("/api/v1/sources").json()]
    assert "drop" not in names


def test_trying_applies_the_format_it_recognised(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    r = _page_try(client, monkeypatch, _body(THREATFOX))
    assert "This is a CSV table" in r.text
    assert '<option value="csv" selected>' in r.text
    assert 'value="ioc_value"' in r.text


@pytest.mark.parametrize(
    ("handler", "sentence"),
    [
        (_body(b"", 403), "The provider refused the request (HTTP 403)"),
        (_body(b"", 404), "Nothing was found at this address (HTTP 404)"),
        (_body(HTML), "The address returns a web page, not a list"),
        (_body(b"# nothing here\n"), "Nothing in it is an address or a network"),
        # What the source would refuse, said before it exists
        (_moved, "it sends the request on to platform.example"),
        (
            _body(b"198.51.100.66\n" + b"".join(b"Error %d occurred\n" % i for i in range(20))),
            "Almost nothing in it can be read as a list",
        ),
    ],
)
def test_trying_says_what_went_wrong(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, handler: Any, sentence: str
) -> None:
    r = _page_try(client, monkeypatch, handler)
    assert sentence in r.text


def test_the_key_is_used_and_never_shown_back(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, content=LIST)

    r = _page_try(client, monkeypatch, handler, opt_key_file=KEY, opt_key_header="Auth-Key")
    assert seen[0].headers["Auth-Key"] == KEY
    assert KEY not in r.text
    assert "Type the key again" in r.text


def test_trying_needs_admin(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    client.cookies.clear()
    client.headers.clear()
    r = client.post(
        "/settings/sources/new/try", data={"plugin": "ioc-feed"}, follow_redirects=False
    )
    assert r.status_code in (303, 401, 403)


def test_only_the_indicator_feed_can_be_tried(client: TestClient) -> None:
    r = client.post("/settings/sources/new/try", data=_form(client, plugin="crowdsec"))
    assert r.status_code == 404
