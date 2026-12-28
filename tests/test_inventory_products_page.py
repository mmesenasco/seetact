"""Settings → Inventory, products in the GUI (part 2): add and change a product with
every field matching needs, names the catalogues use as suggestions, and a page per
product with its matches or the reason there are none.

KEV snapshots in fixtures/kev are synthetic (CVE-2099-*). Addresses are RFC 5737."""

from __future__ import annotations

import asyncio
import re
from collections.abc import Callable, Iterator
from typing import Any

import pytest
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings

from .conftest import csrf_header, login
from .ingest_support import call
from .test_kev import NOV_01, _source

YAML_ITEM = {"vendor": "Synology", "product": "DSM"}


@pytest.fixture
def client(make_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    settings = make_settings(
        sites=[{"name": "default", "inventory": [YAML_ITEM]}], sources=_source(NOV_01)
    )
    with TestClient(create_app(settings)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        _wait_for(c, lambda: bool(c.get("/api/v1/inventory/names").json()))
        yield c


def _wait_for(client: TestClient, predicate: Callable[[], bool]) -> None:
    for _ in range(200):
        if predicate():
            return
        call(client, lambda: asyncio.sleep(0.05))
    raise AssertionError("condition not reached")


def _token(c: TestClient) -> str:
    return csrf_header(c)["X-CSRF-Token"]


FORM = {
    "site": "default",
    "vendor": "Fortinet",
    "product": "FortiOS",
    "version": "7.4.3",
    "aliases": "",
    "addresses": "192.0.2.1",
    "hostnames": "fw.example.com",
}


def _add(c: TestClient, **fields: Any) -> Any:
    data = {**FORM, "csrf_token": _token(c), **fields}
    return c.post("/settings/inventory/products/new", data=data, follow_redirects=False)


def _id(location: str) -> str:
    match = re.search(r"/settings/inventory/products/([^/?#]+)", location)
    assert match
    return match.group(1)


# --- the list --------------------------------------------------------------------------------


def test_the_list_explains_the_inventory_and_links_each_product(client: TestClient) -> None:
    page = client.get("/settings/inventory").text
    assert "vulnerabilities that arrive" in page
    assert 'href="/settings/inventory/products/new' in page
    yaml_id = client.get("/api/v1/inventory").json()[0]["id"]
    assert f'href="/settings/inventory/products/{yaml_id}"' in page
    assert " style=" not in page


# --- adding ----------------------------------------------------------------------------------


def test_the_form_has_every_field_and_asks_for_suggestions(client: TestClient) -> None:
    page = client.get("/settings/inventory/products/new").text
    for name in ("vendor", "product", "version", "aliases", "exposed", "addresses", "hostnames"):
        assert f'name="{name}"' in page
    assert 'hx-get="/settings/inventory/names"' in page
    assert 'list="vendor-names"' in page
    assert 'list="product-names"' in page
    assert " style=" not in page


def test_adding_a_product_opens_its_page(client: TestClient) -> None:
    r = _add(client, exposed="1")
    assert r.status_code == 303, r.text
    page = client.get(r.headers["location"]).text
    assert "fortinet fortios" in page
    assert "7.4.3" in page
    assert "reachable from the internet" in page
    assert "fw.example.com" in page
    assert "added here" in page


def test_a_wrong_value_is_explained_and_kept(client: TestClient) -> None:
    r = _add(client, addresses="not-an-address", version="9.9")
    assert r.status_code == 422
    assert "addresses" in r.text
    assert 'value="9.9"' in r.text  # what was typed stays
    r = _add(client, vendor="Synology", product="DSM")
    assert r.status_code == 422
    assert "already in the inventory" in r.text


def test_aliases_are_one_per_line_vendor_colon_product(client: TestClient) -> None:
    r = _add(client, aliases="Fortinet: FortiOS-6\n\nFortinet: FortiGate")
    assert r.status_code == 303, r.text
    item = client.get(f"/api/v1/inventory/items/{_id(r.headers['location'])}").json()
    assert item["aliases"] == [
        {"vendor": "fortinet", "product": "fortios-6"},
        {"vendor": "fortinet", "product": "fortigate"},
    ]
    r = _add(client, product="Other", aliases="no colon here")
    assert r.status_code == 422
    assert "vendor: product" in r.text


# --- suggestions -----------------------------------------------------------------------------


def test_vendor_and_product_suggestions_come_from_the_catalogues(client: TestClient) -> None:
    vendors = client.get("/settings/inventory/names", params={"field": "vendor", "vendor": "forti"})
    assert vendors.status_code == 200
    assert '<datalist id="vendor-names">' in vendors.text
    assert '<option value="fortinet">' in vendors.text
    products = client.get(
        "/settings/inventory/names", params={"field": "product", "vendor": "Fortinet"}
    )
    assert '<datalist id="product-names">' in products.text
    assert '<option value="fortios">' in products.text
    assert "dsm" not in products.text  # only the vendor's products


def test_the_preview_says_how_many_entries_use_the_name(client: TestClient) -> None:
    r = client.get(
        "/settings/inventory/names/preview", params={"vendor": "Fortinet", "product": "FortiOS"}
    )
    assert "2 KEV entries" in r.text
    r = client.get(
        "/settings/inventory/names/preview", params={"vendor": "Nobody", "product": "Nothing"}
    )
    assert "No catalogue on this site uses this name" in r.text
    assert client.get("/settings/inventory/names/preview").text.strip() == ""


# --- the product page ------------------------------------------------------------------------


def test_the_page_lists_matches_with_links(client: TestClient) -> None:
    item_id = _id(_add(client).headers["location"])
    _wait_for(
        client,
        lambda: client.get(f"/api/v1/inventory/items/{item_id}").json()["evaluated"]["kev"],
    )
    page = client.get(f"/settings/inventory/products/{item_id}").text
    assert 'href="https://nvd.nist.gov/vuln/detail/CVE-2099-0001"' in page
    assert "CVE-2099-0002" in page
    assert "Name only: the catalogue names the product" in page  # no CPE: matched by name
    assert "No EUVD feed runs on this site" in page
    assert "No CSAF feed runs on this site" in page


def test_the_page_says_why_nothing_matches(client: TestClient) -> None:
    item_id = _id(_add(client, vendor="Nobody", product="Nothing").headers["location"])
    _wait_for(
        client,
        lambda: client.get(f"/api/v1/inventory/items/{item_id}").json()["evaluated"]["kev"],
    )
    page = client.get(f"/settings/inventory/products/{item_id}").text
    assert "No KEV entry uses this name" in page


# --- changing --------------------------------------------------------------------------------


def _change(c: TestClient, item_id: str, revision: str, **fields: Any) -> Any:
    data = {**FORM, "csrf_token": _token(c), "revision": revision, **fields}
    data.pop("site")
    return c.post(f"/settings/inventory/products/{item_id}", data=data, follow_redirects=False)


def test_changing_a_product(client: TestClient) -> None:
    item_id = _id(_add(client).headers["location"])
    page = client.get(f"/settings/inventory/products/{item_id}").text
    assert f'action="/settings/inventory/products/{item_id}"' in page
    assert 'name="revision" value="1"' in page
    r = _change(client, item_id, "1", version="7.4.4")
    assert r.status_code == 303, r.text
    assert "saved=1" in r.headers["location"]
    page = client.get(r.headers["location"]).text
    assert "7.4.4" in page
    assert "matching starts again" in page  # the version changed: a new baseline


def test_a_concurrent_change_is_not_overwritten(client: TestClient) -> None:
    item_id = _id(_add(client).headers["location"])
    client.patch(f"/api/v1/inventory/items/{item_id}", json={"exposed": True})
    r = _change(client, item_id, "1", version="7.4.9")
    assert r.status_code == 422
    assert "changed since you opened this page" in r.text
    assert client.get(f"/api/v1/inventory/items/{item_id}").json()["version"] == "7.4.3"


def test_a_configured_product_is_read_only(client: TestClient) -> None:
    yaml_id = client.get("/api/v1/inventory").json()[0]["id"]
    page = client.get(f"/settings/inventory/products/{yaml_id}").text
    assert f'action="/settings/inventory/products/{yaml_id}"' not in page
    assert "configuration file" in page
    assert _change(client, yaml_id, "1").status_code == 409


def test_only_admins_change_and_csrf_is_needed(client: TestClient) -> None:
    item_id = _id(_add(client).headers["location"])
    data = {**FORM}
    r = client.post("/settings/inventory/products/new", data=data, headers={"X-CSRF-Token": ""})
    assert r.status_code == 403
    token = client.post("/api/v1/tokens", json={"name": "ro", "scopes": ["read"]}).json()["token"]
    client.cookies.clear()
    ro = {"Authorization": f"Bearer {token}"}
    assert client.get(f"/settings/inventory/products/{item_id}", headers=ro).status_code == 200
    listing = client.get("/settings/inventory", headers=ro).text
    assert "/settings/inventory/products/new" not in listing
    assert client.get("/settings/inventory/products/new", headers=ro).status_code == 403
    assert client.post("/settings/inventory/products/new", data=data, headers=ro).status_code == 403
