"""The product the inventory proposes for a device without products (ADR 0064, point 7):
from the host name and the network card's vendor, by trigrams only, always a name the
catalogues hold, and added only when a person opens the filled-in form and saves it.

Addresses are RFC 5737; vendors and host names are made up from public product names."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from starlette.testclient import TestClient

from teufelsberg.feeds.names import replace_names

from .conftest import csrf_header, login
from .ingest_support import call, runtime_of
from .test_assets import MAC_A, _assets, _dhcp, make_client  # noqa: F401 - fixture

T0 = datetime(2026, 12, 12, 9, tzinfo=UTC)
FIREBOX_MAC = "00:11:bb:00:00:50"
NAMES = {
    ("fortinet", "fortios"): 9,
    ("fortinet", "fortiweb"): 2,
    ("synology", "diskstation manager (dsm)"): 3,
    ("yealink", "device management"): 1,
    ("watchguard", "firebox"): 4,
    ("watchguard", "fireware"): 1,
}


def _names(c: TestClient) -> None:
    rt = runtime_of(c)

    async def go() -> None:
        async with rt.sessionmaker.begin() as s:
            source_id = next(src.id for src in rt.sources.values() if src.name == "fw")
            await replace_names(s, rt.site_ids["default"], source_id, "kev", NAMES, T0)

    call(c, go)


def _device(c: TestClient, ip: str, mac: str, host: str) -> dict[str, Any]:
    _dhcp(c, ip, mac, host)
    (asset,) = [a for a in _assets(c) if a["ip"] == ip]
    detail: dict[str, Any] = c.get(f"/api/v1/assets/{asset['id']}").json()
    return detail


def _client(make_client: Callable[..., TestClient], tmp_path: Path) -> TestClient:  # noqa: F811
    oui = tmp_path / "oui.csv"
    oui.write_text(
        "Registry,Assignment,Organization Name,Organization Address\n"
        'MA-L,001122,"Synology Incorporated",Taipei\n'
        'MA-L,0011AA,"Yealink(Xiamen) Network Technology Co.,Ltd.",Xiamen\n'
        'MA-L,0011BB,"WatchGuard Technologies, Inc.",Seattle\n',
        encoding="utf-8",
    )
    c = make_client(inventory={"oui_file": str(oui)})
    c.__enter__()
    login(c)
    c.headers.update(csrf_header(c))
    _names(c)
    return c


def test_the_host_name_proposes_a_catalogue_name(
    make_client: Callable[..., TestClient],  # noqa: F811
    tmp_path: Path,
) -> None:
    c = _client(make_client, tmp_path)
    try:
        found = _device(c, "192.0.2.50", FIREBOX_MAC, "Firebox-T40")["suggested_product"]
        assert found == {
            "vendor": "watchguard",
            "product": "firebox",
            "basis": "name",
            "entries": {"kev": 4},
        }
    finally:
        c.__exit__(None, None, None)


def test_the_cards_vendor_with_one_product(
    make_client: Callable[..., TestClient],  # noqa: F811
    tmp_path: Path,
) -> None:
    c = _client(make_client, tmp_path)
    try:
        found = _device(c, "192.0.2.51", MAC_A, "nas")["suggested_product"]
        assert found is not None
        assert (found["vendor"], found["product"], found["basis"]) == (
            "synology",
            "diskstation manager (dsm)",
            "vendor",
        )
        # a phone's host name is not the vendor's only product
        phone = _device(c, "192.0.2.52", "00:11:aa:00:00:52", "SIP-T46S")
        assert phone["vendor"].startswith("Yealink")
        assert phone["suggested_product"] is None
    finally:
        c.__exit__(None, None, None)


def test_a_persons_device_gets_nothing(
    make_client: Callable[..., TestClient],  # noqa: F811
    tmp_path: Path,
) -> None:
    c = _client(make_client, tmp_path)
    try:
        assert _device(c, "192.0.2.53", MAC_A, "iPhone-di-Anna")["suggested_product"] is None
        assert _device(c, "192.0.2.54", "02:00:00:00:00:54", "pfsense")["suggested_product"] is None
    finally:
        c.__exit__(None, None, None)


def test_a_device_with_a_product_gets_nothing(
    make_client: Callable[..., TestClient],  # noqa: F811
    tmp_path: Path,
) -> None:
    c = _client(make_client, tmp_path)
    try:
        made = c.post(
            "/api/v1/inventory/items",
            json={
                "site": "default",
                "vendor": "Fortinet",
                "product": "FortiOS",
                "addresses": ["192.0.2.55"],
            },
        )
        assert made.status_code in (200, 201), made.text
        detail = _device(c, "192.0.2.55", "00:11:bb:00:00:55", "Firebox-T40")
        assert detail["products"]
        assert detail["suggested_product"] is None
    finally:
        c.__exit__(None, None, None)


def test_the_page_proposes_and_the_form_is_filled_in(
    make_client: Callable[..., TestClient],  # noqa: F811
    tmp_path: Path,
) -> None:
    c = _client(make_client, tmp_path)
    try:
        detail = _device(c, "192.0.2.56", "00:11:bb:00:00:56", "Firebox-T40")
        page = c.get(f"/settings/inventory/assets/{detail['id']}").text
        assert "It looks like watchguard firebox (from the host name)." in page
        url = (
            "/settings/inventory/products/new?site=default&amp;vendor=watchguard"
            "&amp;product=firebox&amp;addresses=192.0.2.56"
        )
        assert url in page
        form = c.get(url.replace("&amp;", "&")).text
        assert 'value="watchguard"' in form
        assert 'value="firebox"' in form
        assert "192.0.2.56" in form
        # nothing is added until the person saves the form
        assert not _device(c, "192.0.2.56", "00:11:bb:00:00:56", "Firebox-T40")["products"]
    finally:
        c.__exit__(None, None, None)


def test_the_filled_in_form_takes_only_its_own_fields(
    make_client: Callable[..., TestClient],  # noqa: F811
    tmp_path: Path,
) -> None:
    c = _client(make_client, tmp_path)
    try:
        form = c.get(
            "/settings/inventory/products/new",
            params={
                "site": "elsewhere",
                "vendor": "<b>x</b>",
                "cpes": "cpe:2.3:a:x",
                "product": "y" * 500,
            },
        )
        assert form.status_code == 200
        assert "<b>x</b>" not in form.text  # escaped
        assert "cpe:2.3:a:x" not in form.text
        assert "y" * 201 not in form.text
    finally:
        c.__exit__(None, None, None)
