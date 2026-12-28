"""Products a source reports about itself (ADR 0061): a connected firewall enters the
inventory with its product, and a person always wins."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg import source_products
from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import AuditEntry, InventoryItem
from teufelsberg.plugins.registry import available_plugins

from .conftest import csrf_header, login
from .ingest_support import call, runtime_of

QUERIES = Path(__file__).parent / "data" / "catalogue_name_queries.yaml"
SENDER = "10.0.0.1"


def _client(make_settings: Callable[..., Settings], **site: Any) -> TestClient:
    settings = make_settings(
        sites=[{"name": "default", **site}],
        sources=[
            {"name": "fw", "plugin": "opnsense", "senders": {"addresses": [f"{SENDER}/32"]}},
            {"name": "esx", "plugin": "esxi", "senders": {"addresses": ["10.1.0.0/24"]}},
            {"name": "ids", "plugin": "suricata", "senders": {"addresses": ["10.2.0.30"]}},
        ],
    )
    return TestClient(create_app(settings), client=("198.51.100.5", 1))


@pytest.fixture
def client(make_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    with _client(make_settings) as c:
        login(c)
        c.headers.update(csrf_header(c))
        sync(c)  # as at start; the background loop may not have run yet
        yield c


def items(c: TestClient) -> list[InventoryItem]:
    async def go() -> list[InventoryItem]:
        async with runtime_of(c).sessionmaker() as s:
            return list(await s.scalars(select(InventoryItem).order_by(InventoryItem.product)))

    return call(c, go)  # type: ignore[no-any-return]


def sync(c: TestClient) -> int:
    rt = runtime_of(c)
    return call(c, lambda: source_products.sync(rt))  # type: ignore[no-any-return]


# --- what plugins declare -----------------------------------------------------------------


def test_device_plugins_declare_their_product_and_generic_ones_none() -> None:
    declared = {
        name: cls.device_product for name, cls in available_plugins().items() if cls.device_product
    }
    assert set(declared) == {
        "fortigate",
        "opnsense",
        "sophos",
        "watchguard",
        "sonicwall",
        "esxi",
        "veeam",
    }
    plugins = available_plugins()
    for name in ("syslog", "webhook", "suricata", "crowdsec", "opencanary", "wazuh", "m365"):
        if name in plugins:
            assert plugins[name].device_product is None, name


def test_declared_names_are_the_catalogues_names() -> None:
    """The names the bench of catalogue names expects for these products (KEV's)."""
    expected: set[tuple[str, ...]] = set()
    for q in yaml.safe_load(QUERIES.read_text())["queries"]:
        pairs = q["expected"] if isinstance(q["expected"][0], list) else [q["expected"]]
        expected.update(tuple(pair) for pair in pairs)
    for name, cls in available_plugins().items():
        # OPNsense is not in KEV; SonicOS is, but not among the bench's questions
        if cls.device_product is None or name in ("opnsense", "sonicwall"):
            continue
        vendor, product = cls.device_product
        assert (vendor.casefold(), product.casefold()) in expected, name


# --- the inventory follows the source -----------------------------------------------------


def test_a_device_source_puts_its_product_on_its_sender(client: TestClient) -> None:
    [row] = items(client)  # esx has only a range, suricata declares nothing
    assert (row.vendor, row.product, row.version) == ("OPNsense", "OPNsense", None)
    assert (row.origin, row.addresses, row.exposed) == ("source", [SENDER], False)
    assert row.source_id == runtime_of(client).sources["fw"].id
    assert sync(client) == 0  # nothing to change the second time

    async def audit() -> list[str]:
        async with runtime_of(client).sessionmaker() as s:
            rows = await s.scalars(select(AuditEntry).where(AuditEntry.action == "inventory.added"))
            return [r.actor_id for r in rows]

    assert "source_products" in call(client, audit)
    page = client.get("/settings/inventory").text
    assert "reported by fw" in page


def test_a_person_declaring_the_product_takes_its_place(client: TestClient) -> None:
    r = client.post(
        "/api/v1/inventory/items",
        json={"site": "default", "vendor": "OPNsense", "product": "OPNsense", "version": "24.7"},
    )
    assert r.status_code == 201, r.text
    sync(client)
    [row] = items(client)  # the person's item, alone
    assert (row.origin, row.version) == ("manual", "24.7")


def test_changing_it_makes_it_the_persons(client: TestClient) -> None:
    [row] = items(client)
    r = client.patch(
        f"/api/v1/inventory/items/{row.id}",
        json={"version": "24.7.1"},
        headers={"If-Match": str(row.revision)},
    )
    assert r.status_code == 200, r.text
    assert sync(client) == 0
    [after] = items(client)
    assert (after.origin, after.source_id, after.version) == ("manual", None, "24.7.1")


def test_it_cannot_be_removed_while_the_source_reports_it(client: TestClient) -> None:
    [row] = items(client)
    r = client.delete(f"/api/v1/inventory/{row.id}")
    assert r.status_code == 409
    assert "retire the source" in r.json()["detail"]


def test_it_goes_with_the_source(client: TestClient) -> None:
    rt = runtime_of(client)

    async def retired() -> None:
        rt.registry._deactivate("fw")

    call(client, retired)
    assert sync(client) == 1
    assert items(client) == []


def test_the_configuration_file_wins(make_settings: Callable[..., Settings]) -> None:
    declared = {"vendor": "OPNsense", "product": "OPNsense", "version": "24.1"}
    with _client(make_settings, inventory=[declared]) as c:
        sync(c)
        [row] = items(c)
        assert (row.origin, row.version) == ("config", "24.1")


def test_only_single_addresses_name_a_device() -> None:
    assert source_products.single_addresses(
        ["10.0.0.1/32", "10.0.0.0/24", "2001:db8::1/128", "127.0.0.1/32", "::/128"]
    ) == (
        "10.0.0.1",
        "2001:db8::1",
    )
