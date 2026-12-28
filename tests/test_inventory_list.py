"""Inventory in the look of Sources: a summary line, a bar of filter links with counts and
a search box, compact rows with devices to classify first, then by criticality.

Addresses are RFC 5737."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator

import pytest
from starlette.testclient import TestClient

from .conftest import login
from .ingest_support import _process, ev
from .test_assets import T0, _sites, make_client  # noqa: F401

INVENTORY = [
    {"vendor": "Synology", "product": "DSM", "version": "7.2", "addresses": ["192.0.2.50"]},
    {"vendor": "Acme", "product": "VPN", "exposed": True, "addresses": ["192.0.2.1"]},
]


@pytest.fixture
def client(make_client: Callable[..., TestClient]) -> Iterator[TestClient]:  # noqa: F811
    sites = _sites(inventory=INVENTORY, ot_networks=["192.0.2.128/25"])
    with make_client(sites=sites) as c:
        login(c)
        _process(
            c,
            [
                ev(actor="192.0.2.50"),  # product declared: normal
                ev(actor="192.0.2.1", type_="b"),  # exposed: high
                ev(actor="192.0.2.200", type_="c"),  # OT: critical
                ev(actor="192.0.2.30", type_="d"),  # nothing known: to classify
            ],
            T0,
        )
        yield c


def _ips(page: str) -> list[str]:
    return re.findall(r'<a class="dev-addr" href="/settings/inventory/assets/[^"]+">([^<]+)<', page)


def _bar(page: str) -> str:
    return page.split('class="list-bar"', 1)[1].split("</nav>", 1)[0]


def test_devices_to_classify_come_first_then_by_criticality(client: TestClient) -> None:
    page = client.get("/settings/inventory").text
    assert _ips(page) == ["192.0.2.30", "192.0.2.200", "192.0.2.1", "192.0.2.50"]
    assert " style=" not in page


def test_the_bar_counts_and_links_each_filter(client: TestClient) -> None:
    bar = _bar(client.get("/settings/inventory").text)
    assert re.search(r'href="/settings/inventory"[^>]*aria-current="page"[^>]*>All 4<', bar)
    assert re.search(r'href="/settings/inventory\?unclassified=1"[^>]*>To classify 1<', bar)
    assert re.search(r'href="/settings/inventory\?criticality=critical"[^>]*>Critical 1<', bar)
    assert re.search(
        r'href="/settings/inventory\?zone=exposed"[^>]*>Reachable from the internet 1<', bar
    )
    assert re.search(r'href="/settings/inventory\?zone=ot"[^>]*>Industrial \(OT\) 1<', bar)
    assert re.search(r'href="/settings/inventory\?zone=internal"[^>]*>Internal 2<', bar)


@pytest.mark.parametrize(
    ("query", "ips"),
    [
        ("unclassified=1", ["192.0.2.30"]),
        ("criticality=critical", ["192.0.2.200"]),
        ("zone=exposed", ["192.0.2.1"]),
        ("q=synology", ["192.0.2.50"]),
    ],
)
def test_a_filter_link_keeps_one_kind(client: TestClient, query: str, ips: list[str]) -> None:
    page = client.get(f"/settings/inventory?{query}").text
    assert _ips(page) == ips


def test_the_current_filter_is_marked_and_search_keeps_it(client: TestClient) -> None:
    page = client.get("/settings/inventory?zone=internal&q=192.0.2").text
    bar = _bar(page)
    assert re.search(
        r'href="/settings/inventory\?zone=internal(&amp;q=192\.0\.2)?"[^>]*aria-current="page"', bar
    )
    form = page.split('class="dev-search"', 1)[1].split("</form>", 1)[0]
    assert 'name="zone" value="internal"' in form  # searching stays inside the filter
    assert 'value="192.0.2"' in form


def test_rows_show_zone_criticality_and_what_runs(client: TestClient) -> None:
    page = client.get("/settings/inventory").text
    nas = page.split(">192.0.2.50<", 1)[1].split("</li>", 1)[0]
    assert "synology dsm 7.2" in nas
    assert 'class="tag"' in nas
    assert "Internal" in nas
    assert "Normal" in nas
    unknown = page.split(">192.0.2.30<", 1)[1].split("</li>", 1)[0]
    assert "to classify" in unknown


def test_the_summary_line_counts_devices_and_products(client: TestClient) -> None:
    page = client.get("/settings/inventory").text
    summary = page.split('class="dev-summary"', 1)[1].split("</p>", 1)[0]
    for text in ("4 devices", "1 to classify", "2 declared products"):
        assert text in summary, text


def test_the_device_page_uses_the_same_tags(client: TestClient) -> None:
    page = client.get("/settings/inventory").text
    href = re.search(
        r'<a class="dev-addr" href="(/settings/inventory/assets/[^"]+)">192\.0\.2\.200<', page
    )
    assert href
    detail = client.get(href.group(1)).text
    assert 'class="tag tag-critical"' in detail
    assert "Industrial (OT)" in detail
    assert '<details class="advanced decide"' in detail
    assert " style=" not in detail
