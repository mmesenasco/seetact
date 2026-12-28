"""CPEs in the product form (ADR 0051): suggested from the NVD dictionary through seetact,
picked or typed, and shown on the product page with how sure each KEV match is.

NVD answers in fixtures/nvd are synthetic. Addresses are RFC 5737."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx2 as httpx
import pytest
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.feeds import nvd

from .conftest import csrf_header, login
from .test_kev import NOV_01, _source
from .test_kev_nvd import FORTIOS, _cache, _run

FIXTURES = Path(__file__).parent / "fixtures" / "nvd"
CPES = FIXTURES / "cpes-fortios.json"


@pytest.fixture
def nvd_calls(monkeypatch: pytest.MonkeyPatch) -> list[httpx.Request]:
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        if request.url.params.get("keywordSearch") == "down":
            return httpx.Response(503)
        return httpx.Response(200, content=CPES.read_bytes())

    monkeypatch.setattr(nvd, "TRANSPORT", httpx.MockTransport(handler))
    nvd.clear_search_cache()
    monkeypatch.setattr(nvd, "SEARCH_PAUSE_S", 0.0)
    return calls


@pytest.fixture
def client(
    make_settings: Callable[..., Settings], nvd_calls: list[httpx.Request]
) -> Iterator[TestClient]:
    settings = make_settings(sites=[{"name": "default", "inventory": []}], sources=_source(NOV_01))
    with TestClient(create_app(settings)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def _token(c: TestClient) -> str:
    return csrf_header(c)["X-CSRF-Token"]


# --- searching the dictionary --------------------------------------------------------------


def test_the_api_groups_the_dictionary_by_product(
    client: TestClient, nvd_calls: list[httpx.Request]
) -> None:
    r = client.get("/api/v1/inventory/cpes", params={"q": "fortios"})
    assert r.status_code == 200, r.text
    found = r.json()
    assert [f["cpe"] for f in found] == [
        "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*",
        "cpe:2.3:a:fortinet:fortios-6k7k:*:*:*:*:*:*:*:*",
    ]  # most entries first; deprecated and unreadable names left out
    assert found[0]["entries"] == 5
    assert found[0]["part"] == "o"
    assert found[0]["example"] == "Fortinet FortiOS 7.4.0"
    assert nvd_calls[0].url.params["keywordSearch"] == "fortios"
    # asked once a day: the same search is answered from the cache
    client.get("/api/v1/inventory/cpes", params={"q": "FortiOS "})
    assert len(nvd_calls) == 1


def test_searching_needs_admin_and_a_word(client: TestClient) -> None:
    assert client.get("/api/v1/inventory/cpes", params={"q": "a"}).status_code == 422
    token = client.post("/api/v1/tokens", json={"name": "ro", "scopes": ["read"]}).json()["token"]
    client.cookies.clear()
    r = client.get(
        "/api/v1/inventory/cpes",
        params={"q": "fortios"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert r.status_code == 403  # it makes a request to NVD: admins only


def test_nvd_down_is_said_not_hidden(client: TestClient) -> None:
    r = client.get("/api/v1/inventory/cpes", params={"q": "down"})
    assert r.status_code == 502
    page = client.get("/settings/inventory/cpes", params={"vendor": "down", "product": ""})
    assert "NVD could not be reached" in page.text


def test_the_form_offers_the_suggestions_to_tick(client: TestClient) -> None:
    form = client.get("/settings/inventory/products/new").text
    assert 'name="cpes"' in form
    assert 'hx-get="/settings/inventory/cpes"' in form
    assert " style=" not in form
    page = client.get(
        "/settings/inventory/cpes", params={"vendor": "Fortinet", "product": "FortiOS"}
    ).text
    assert 'name="cpe_pick" value="cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*"' in page
    assert "Fortinet FortiOS 7.4.0" in page


# --- saving ---------------------------------------------------------------------------------


def _add(c: TestClient, **fields: Any) -> Any:
    data = {
        "csrf_token": _token(c),
        "site": "default",
        "vendor": "Fortinet",
        "product": "FortiOS",
        "version": "7.4.3",
        **fields,
    }
    return c.post("/settings/inventory/products/new", data=data, follow_redirects=False)


def _id(location: str) -> str:
    match = re.search(r"/settings/inventory/products/([^/?#]+)", location)
    assert match
    return match.group(1)


def test_ticked_and_typed_cpes_are_saved_together(client: TestClient) -> None:
    r = _add(
        client,
        cpes="cpe:/a:fortinet:fortiproxy",
        cpe_pick=["cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*"],
    )
    assert r.status_code == 303, r.text
    item = client.get(f"/api/v1/inventory/items/{_id(r.headers['location'])}").json()
    assert item["cpes"] == [
        "cpe:2.3:a:fortinet:fortiproxy:*:*:*:*:*:*:*:*",
        "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*",
    ]
    page = client.get(r.headers["location"]).text
    assert "cpe:2.3:o:fortinet:fortios" in page


def test_a_cpe_with_a_version_is_explained(client: TestClient) -> None:
    r = _add(client, cpes="cpe:2.3:o:fortinet:fortios:7.4.3")
    assert r.status_code == 422
    assert "version in its own field" in r.text


# --- the product page -----------------------------------------------------------------------


def test_the_page_says_how_sure_each_match_is(client: TestClient) -> None:
    r = _add(client, cpes=FORTIOS)
    item_id = _id(r.headers["location"])
    # an answer from yesterday: fresh whatever day the test runs (stale after 7 days)
    answered = datetime.now(UTC).replace(hour=12, minute=0, second=0, microsecond=0)
    answered -= timedelta(days=1)
    _cache(client, answered)
    _run(client)
    page = client.get(f"/settings/inventory/products/{item_id}").text
    assert "Certain: NVD lists this version for its CPE." in page
    assert f"NVD answered on {answered:%Y-%m-%d}" in page


def test_a_cpe_nvd_never_answered_is_shown(client: TestClient) -> None:
    item_id = _id(_add(client, cpes=FORTIOS).headers["location"])
    page = client.get(f"/settings/inventory/products/{item_id}").text
    assert "not answered yet" in page


def test_the_parsed_dictionary_answer() -> None:
    found = nvd.parse_cpes(json.loads(CPES.read_bytes()))
    assert [(f["cpe"], f["entries"]) for f in found] == [
        ("cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*", 5),
        ("cpe:2.3:a:fortinet:fortios-6k7k:*:*:*:*:*:*:*:*", 2),
    ]
