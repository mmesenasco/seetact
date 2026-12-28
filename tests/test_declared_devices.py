"""Devices a person declares (ADR 0053): named, kept until removed, one device not two.

Addresses are RFC 5737; MAC addresses and names are invented.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import text
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings

from .conftest import csrf_header, login
from .helpers import run_sql
from .ingest_support import _process, call, ev, runtime_of

T0 = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)
MAC = "00:11:22:33:44:55"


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


def _declare(c: TestClient, **body: Any) -> Any:
    return c.post("/api/v1/assets?site=default", json=body)


def _assets(c: TestClient) -> list[dict[str, Any]]:
    r = c.get("/api/v1/assets")
    assert r.status_code == 200, r.text
    return list(r.json()["items"])


def _audit(c: TestClient) -> list[tuple[str, str]]:
    rows = run_sql(
        runtime_of(c).settings,
        text("SELECT action, details FROM audit_entry WHERE action LIKE 'asset.%' ORDER BY seq"),
    )
    return [(r[0], json.dumps(r[1])) for r in rows]


# --- declaring -----------------------------------------------------------------------------


def test_a_declared_device_has_a_name_and_says_where_it_comes_from(client: TestClient) -> None:
    r = _declare(client, name="Backup NAS", ip="192.0.2.50", mac=MAC.upper(), hostname="NAS")
    assert r.status_code == 201, r.text
    device = r.json()
    assert device["name"] == "Backup NAS"
    assert (device["ip"], device["mac"], device["hostname"]) == ("192.0.2.50", MAC, "nas")
    assert device["origin"] == "declared"
    assert device["seen"] is False  # no source has named it yet
    assert device["criticality_basis"] == "unclassified"
    assert _assets(client)[0]["id"] == device["id"]


def test_reachable_from_the_internet_without_a_product(client: TestClient) -> None:
    device = _declare(client, name="Web server", ip="192.0.2.80", exposed=True).json()
    assert (device["zone"], device["criticality"], device["criticality_basis"]) == (
        "exposed",
        "high",
        "exposed",
    )
    device = _declare(client, name="PLC", hostname="plc-1", criticality="critical").json()
    assert (device["criticality"], device["criticality_basis"]) == ("critical", "override")


@pytest.mark.parametrize(
    ("body", "problem"),
    [
        ({"name": "x"}, "an address, a host name or a MAC"),
        ({"name": "", "ip": "192.0.2.9"}, "name"),
        ({"name": "x" * 65, "ip": "192.0.2.9"}, "name"),
        ({"name": "outside", "ip": "198.51.100.9"}, "internal networks"),
        ({"name": "x", "ip": "not-an-ip"}, "ip"),
        ({"name": "x", "mac": "00:11:22"}, "mac"),
        ({"name": "x", "hostname": "no spaces allowed"}, "hostname"),
        ({"name": "x", "ip": "192.0.2.9", "note": "free text"}, "note"),
        ({"name": "x", "ip": "192.0.2.9", "criticality": "extreme"}, "criticality"),
    ],
)
def test_what_a_declaration_refuses(client: TestClient, body: dict[str, Any], problem: str) -> None:
    r = _declare(client, **body)
    assert r.status_code == 422, r.text
    assert problem in r.text
    assert _assets(client) == []


def test_declaring_a_device_already_seen_takes_it_over(client: TestClient) -> None:
    _process(client, [ev(actor="192.0.2.20")], T0)
    (seen,) = _assets(client)
    device = _declare(client, name="Printer", ip="192.0.2.20").json()
    assert device["id"] == seen["id"]  # one device, not two
    assert (device["origin"], device["seen"], device["name"]) == ("declared", True, "Printer")
    assert device["first_seen_at"] == seen["first_seen_at"]
    assert len(_assets(client)) == 1


def test_naming_a_discovered_device_declares_it(client: TestClient) -> None:
    _process(client, [ev(actor="192.0.2.20")], T0)
    (seen,) = _assets(client)
    r = client.patch(f"/api/v1/assets/{seen['id']}", json={"name": "Reception PC"})
    assert r.status_code == 200, r.text
    assert (r.json()["origin"], r.json()["name"]) == ("declared", "Reception PC")


def test_a_declared_device_can_be_changed(client: TestClient) -> None:
    device = _declare(client, name="NAS", ip="192.0.2.50").json()
    url = f"/api/v1/assets/{device['id']}"
    r = client.patch(url, json={"name": "Backup NAS", "exposed": True, "ip": "192.0.2.51"})
    assert r.status_code == 200, r.text
    assert (r.json()["name"], r.json()["ip"], r.json()["zone"]) == (
        "Backup NAS",
        "192.0.2.51",
        "exposed",
    )
    assert client.patch(url, json={"ip": None, "hostname": None, "mac": None}).status_code == 422
    other = _declare(client, name="Other", ip="192.0.2.60").json()
    taken = client.patch(f"/api/v1/assets/{other['id']}", json={"ip": "192.0.2.51"})
    assert taken.status_code == 409


def test_a_mac_belongs_to_one_device(client: TestClient) -> None:
    assert _declare(client, name="A", mac=MAC).status_code == 201
    first = _assets(client)[0]
    again = _declare(client, name="B", mac=MAC, ip="192.0.2.70").json()
    assert again["id"] == first["id"]  # the same device: the MAC says so
    assert again["name"] == "B"


# --- keeping and removing --------------------------------------------------------------------


def test_retention_keeps_declared_devices(client: TestClient) -> None:
    now = datetime.now(UTC)
    _process(client, [ev(actor="192.0.2.20")], now - timedelta(days=40))
    _process(client, [ev(actor="192.0.2.21", type_="b")], now - timedelta(days=40))
    (named,) = [a for a in _assets(client) if a["ip"] == "192.0.2.21"]
    client.patch(f"/api/v1/assets/{named['id']}", json={"name": "Old server"})
    quiet = _declare(client, name="PLC", ip="192.0.2.90").json()
    job = runtime_of(client).retention
    report = call(client, lambda: job.run_once(now + timedelta(days=60)))
    assert report.assets == 1
    assert sorted(a["id"] for a in _assets(client)) == sorted([named["id"], quiet["id"]])


def test_the_retention_plan_counts_declared_devices_apart(client: TestClient) -> None:
    from teufelsberg.retention import kept

    _declare(client, name="NAS", ip="192.0.2.50")

    async def go() -> Any:
        async with runtime_of(client).sessionmaker() as s:
            return await kept(s)

    assert call(client, go) == {"declared_devices": 1}
    assert "kept until you remove them" in client.get("/settings/retention").text


def test_removing_a_device_seen_keeps_it_as_discovered(client: TestClient) -> None:
    _process(client, [ev(actor="192.0.2.20")], datetime.now(UTC) - timedelta(hours=1))
    (seen,) = _assets(client)
    client.patch(f"/api/v1/assets/{seen['id']}", json={"name": "Printer", "exposed": True})
    r = client.delete(f"/api/v1/assets/{seen['id']}")
    assert r.status_code == 200, r.text
    assert r.json() == {"removed": False, "now": "discovered"}
    (left,) = _assets(client)
    assert (left["origin"], left["name"], left["zone"]) == ("discovered", None, "internal")


def test_removing_a_device_never_seen_deletes_it(client: TestClient) -> None:
    device = _declare(client, name="NAS", ip="192.0.2.50").json()
    r = client.delete(f"/api/v1/assets/{device['id']}")
    assert r.json() == {"removed": True, "now": None}
    assert _assets(client) == []


def test_a_discovered_device_is_not_removed_by_hand(client: TestClient) -> None:
    _process(client, [ev(actor="192.0.2.20")], T0)
    (seen,) = _assets(client)
    assert client.delete(f"/api/v1/assets/{seen['id']}").status_code == 409


# --- evidence and scope ----------------------------------------------------------------------


def test_changes_are_audited_without_clear_values(client: TestClient) -> None:
    device = _declare(client, name="Anna's laptop", ip="192.0.2.50", mac=MAC).json()
    client.patch(f"/api/v1/assets/{device['id']}", json={"hostname": "anna-pc"})
    client.delete(f"/api/v1/assets/{device['id']}")
    audit = _audit(client)
    assert [a for a, _ in audit] == ["asset.declared", "asset.changed", "asset.removed"]
    details = " ".join(d for _, d in audit)
    for clear in ("192.0.2.50", MAC, "anna-pc", "Anna"):
        assert clear not in details
    assert "pd:" in details


def test_declaring_needs_the_admin_scope(client: TestClient) -> None:
    token = client.post("/api/v1/tokens", json={"name": "screen", "scopes": ["read"]}).json()[
        "token"
    ]
    client.cookies.clear()
    client.headers.clear()
    reader = {"Authorization": f"Bearer {token}"}
    assert (
        client.post(
            "/api/v1/assets?site=default", json={"name": "x", "ip": "192.0.2.9"}, headers=reader
        ).status_code
        == 403
    )


# --- the pages -------------------------------------------------------------------------------


def test_the_inventory_page_adds_a_device(client: TestClient) -> None:
    page = client.get("/settings/inventory?site=default")
    assert "Add a device" in page.text
    r = client.post(
        "/settings/inventory/assets",
        data={
            "site": "default",
            "name": "Backup NAS",
            "ip": "192.0.2.50",
            "hostname": "",
            "mac": "",
            "criticality": "high",
            "csrf_token": client.headers["X-CSRF-Token"],
        },
        follow_redirects=False,
    )
    assert r.status_code == 303, r.text
    (device,) = _assets(client)
    assert (device["name"], device["criticality"]) == ("Backup NAS", "high")
    assert f"/settings/inventory/assets/{device['id']}" in r.headers["location"]
    listed = client.get("/settings/inventory?site=default").text
    assert "Backup NAS" in listed
    assert "declared by you" in listed


def test_the_form_says_what_is_wrong(client: TestClient) -> None:
    r = client.post(
        "/settings/inventory/assets",
        data={
            "site": "default",
            "name": "x",
            "ip": "198.51.100.9",
            "csrf_token": client.headers["X-CSRF-Token"],
        },
    )
    assert r.status_code == 422
    assert "inside your internal networks" in r.text
    assert _assets(client) == []


def test_the_device_page_changes_and_removes(client: TestClient) -> None:
    device = _declare(client, name="NAS", ip="192.0.2.50").json()
    url = f"/settings/inventory/assets/{device['id']}"
    page = client.get(url).text
    assert "Change this device" in page
    assert "Remove" in page
    csrf = client.headers["X-CSRF-Token"]
    r = client.post(
        f"{url}/edit",
        data={
            "name": "Backup NAS",
            "ip": "192.0.2.50",
            "hostname": "",
            "mac": "",
            "exposed": "on",
            "csrf_token": csrf,
        },
        follow_redirects=False,
    )
    assert r.status_code == 303, r.text
    assert _assets(client)[0]["zone"] == "exposed"
    r = client.post(f"{url}/remove", data={"csrf_token": csrf}, follow_redirects=False)
    assert r.status_code == 303
    assert _assets(client) == []
