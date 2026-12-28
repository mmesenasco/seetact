"""CSAF advisories read the identifiers they give (ADR 0051, part 2): a CPE or a PURL in
``product_identification_helper`` matches a product through its own CPEs and PURLs,
whatever the advisory calls it. PURLs on products, read with packageurl-python.

Advisories here are synthetic (Acme, Example Linux; CVE-2099-*)."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg.config import InventoryItemSettings
from teufelsberg.db.models import CsafMatch
from teufelsberg.feeds.csaf import parse_advisory
from teufelsberg.inventory import parse_csv
from teufelsberg.purl import PurlError, product_purl

from .ingest_support import call, runtime_of
from .test_csaf import _feed, advisory, body, make_client  # noqa: F401 - the fixture


def with_helper(doc: dict[str, Any], **helper: Any) -> dict[str, Any]:
    """The first product leaf gets a product_identification_helper."""
    leaf = doc["product_tree"]["branches"][0]["branches"][0]["branches"][0]["product"]
    leaf["product_identification_helper"] = helper
    return doc


def rpm_advisory() -> dict[str, Any]:
    """As Red Hat writes them: names that are not the inventory's, a PURL with version."""
    doc = advisory(
        tracking="EXL-2099-0001",
        products=[
            ("Example Linux", "Example Linux 9 BaseOS", "1.2.3-4.el9", None, "known_affected")
        ],
    )
    return with_helper(doc, purl="pkg:rpm/example/openssh@1.2.3-4.el9?arch=x86_64")


# --- PURLs on products ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "stored"),
    [
        ("pkg:rpm/example/openssh", "pkg:rpm/example/openssh"),
        ("pkg:rpm/example/openssh?arch=x86_64", "pkg:rpm/example/openssh"),
        ("pkg:PyPI/Django_Rest", "pkg:pypi/django-rest"),
        ("pkg:docker/library/nginx", "pkg:docker/library/nginx"),
    ],
)
def test_a_product_purl_keeps_type_namespace_and_name(text: str, stored: str) -> None:
    assert product_purl(text) == stored


@pytest.mark.parametrize("text", ["openssh", "pkg:", "pkg:rpm/", "x" * 400])
def test_wrong_purls_are_refused(text: str) -> None:
    with pytest.raises(PurlError):
        product_purl(text)


def test_a_product_purl_has_no_version() -> None:
    with pytest.raises(PurlError, match="version in its own field"):
        product_purl("pkg:rpm/example/openssh@1.2.3")


def test_settings_and_csv_take_purls() -> None:
    item = InventoryItemSettings(
        vendor="Example", product="OpenSSH", purls=["pkg:rpm/example/openssh?arch=x86_64"]
    )
    assert item.purls == ["pkg:rpm/example/openssh"]
    with pytest.raises(ValueError, match="at most 8"):
        InventoryItemSettings(vendor="a", product="b", purls=[f"pkg:npm/p{i}" for i in range(9)])
    [row] = parse_csv(b"vendor,product,purls\nExample,OpenSSH,pkg:rpm/example/openssh\n")
    assert row.purls == ["pkg:rpm/example/openssh"]


# --- reading the advisories -----------------------------------------------------------------


def test_the_helper_is_read_with_both_cpe_forms() -> None:
    doc = with_helper(advisory(), cpe="cpe:/h:acme:prologic_plc")
    [product] = parse_advisory(body(doc)).products
    assert product.cpe == "h:acme:prologic_plc"
    [product] = parse_advisory(body(rpm_advisory())).products
    assert product.purl == "pkg:rpm/example/openssh"
    assert product.version == "1.2.3-4.el9"


def test_a_leaf_with_an_identifier_but_no_names_is_kept() -> None:
    doc = advisory()
    doc["product_tree"] = {
        "full_product_names": [
            {
                "product_id": "CSAFPID-0001",
                "name": "openssh-1.2.3",
                "product_identification_helper": {"purl": "pkg:rpm/example/openssh@1.2.3"},
            }
        ]
    }
    [product] = parse_advisory(body(doc)).products
    assert product.purl == "pkg:rpm/example/openssh"
    assert product.version == "1.2.3"


def test_a_wrong_identifier_is_ignored_not_fatal() -> None:
    doc = with_helper(advisory(), cpe="not a cpe", purl="pkg:")
    [product] = parse_advisory(body(doc)).products
    assert product.cpe is None
    assert product.purl is None


# --- matching -------------------------------------------------------------------------------


def _matches(client: TestClient) -> dict[str, CsafMatch]:
    async def go() -> dict[str, CsafMatch]:
        async with runtime_of(client).sessionmaker() as s:
            return {m.tracking_id: m for m in await s.scalars(select(CsafMatch))}

    return call(client, go)  # type: ignore[no-any-return]


OPENSSH = {
    "vendor": "OpenBSD",
    "product": "OpenSSH",
    "version": "1.2.3-4.el9",
    "purls": ["pkg:rpm/example/openssh"],
}


def test_a_purl_matches_whatever_the_advisory_calls_the_product(
    make_client: Callable[..., TestClient],  # noqa: F811
    tmp_path: Path,
) -> None:
    client = make_client(tmp_path, OPENSSH)
    _feed(client, rpm_advisory())
    match = _matches(client)["EXL-2099-0001"]
    assert match.basis == "purl"
    assert match.version_certain is True


def test_a_purl_with_another_version_does_not_match(
    make_client: Callable[..., TestClient],  # noqa: F811
    tmp_path: Path,
) -> None:
    client = make_client(tmp_path, {**OPENSSH, "version": "1.2.4-1.el9"})
    _feed(client, rpm_advisory())
    assert _matches(client) == {}


def test_a_cpe_matches_through_the_helper(
    make_client: Callable[..., TestClient],  # noqa: F811
    tmp_path: Path,
) -> None:
    plc = {
        "vendor": "Acme",
        "product": "PLC",  # not what the advisory calls it
        "version": "2.4",
        "cpes": ["cpe:2.3:h:acme:prologic_plc"],
    }
    client = make_client(tmp_path, plc)
    _feed(client, with_helper(advisory(), cpe="cpe:2.3:h:acme:prologic_plc:-:*:*:*:*:*:*:*"))
    match = _matches(client)["TEST-2099-001"]
    assert (match.basis, match.version_certain) == ("cpe", True)


def test_without_identifiers_names_match_as_before(
    make_client: Callable[..., TestClient],  # noqa: F811
    tmp_path: Path,
) -> None:
    plc = {"vendor": "Acme Automation", "product": "ProLogic PLC", "version": "2.4"}
    client = make_client(tmp_path, plc)
    _feed(client, with_helper(advisory(), cpe="cpe:2.3:h:acme:prologic_plc"))
    match = _matches(client)["TEST-2099-001"]
    assert match.basis == "name"


def test_the_api_says_how_each_match_was_made(
    make_client: Callable[..., TestClient],  # noqa: F811
    tmp_path: Path,
) -> None:
    client = make_client(tmp_path, OPENSSH)
    [event] = _feed(client, rpm_advisory())
    assert event.type in ("csaf.baseline", "csaf.match")  # the folder poll may come first
    rt = runtime_of(client)

    async def first_item() -> str:
        from teufelsberg.db.models import InventoryItem

        async with rt.sessionmaker() as s:
            return (await s.scalars(select(InventoryItem.id))).one()

    item_id = call(client, first_item)
    view = call(client, lambda: _view(rt, item_id))
    assert view["purls"] == ["pkg:rpm/example/openssh"]
    assert view["matches"]["csaf"][0]["basis"] == "purl"


async def _view(rt: Any, item_id: str) -> dict[str, Any]:
    from teufelsberg.auth.scopes import Principal
    from teufelsberg.inventory_api import item_view

    reader = Principal("test", frozenset({"read"}), "session", all_sites=frozenset({"read"}))
    return await item_view(rt, item_id, reader)


def test_the_form_saves_purls_and_the_page_says_how(
    make_client: Callable[..., TestClient],  # noqa: F811
    tmp_path: Path,
) -> None:
    from .conftest import csrf_header, login

    client = make_client(tmp_path)
    login(client)
    client.headers.update(csrf_header(client))
    assert 'name="purls"' in client.get("/settings/inventory/products/new").text
    r = client.post(
        "/settings/inventory/products/new",
        data={
            "csrf_token": csrf_header(client)["X-CSRF-Token"],
            "site": "default",
            "vendor": "OpenBSD",
            "product": "OpenSSH",
            "version": "1.2.3-4.el9",
            "purls": "pkg:rpm/example/openssh?arch=x86_64",
        },
        follow_redirects=False,
    )
    assert r.status_code == 303, r.text
    _feed(client, rpm_advisory())
    page = client.get(r.headers["location"]).text
    assert "pkg:rpm/example/openssh" in page
    assert "Certain: the advisory names its PURL and this version." in page
    bad = client.post(
        "/settings/inventory/products/new",
        data={
            "csrf_token": csrf_header(client)["X-CSRF-Token"],
            "site": "default",
            "vendor": "X",
            "product": "Y",
            "purls": "pkg:rpm/example/openssh@1.0",
        },
    )
    assert bad.status_code == 422
    assert "version in its own field" in bad.text
