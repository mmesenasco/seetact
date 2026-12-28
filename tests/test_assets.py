"""Assets (ADR 0035): layer 0 from events and DHCP, bindings, criticality, CSV import.

Addresses are RFC 5737; MAC addresses and names are invented.
"""

from __future__ import annotations

import ipaddress
import json
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError
from sqlalchemy import func, select, text
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.assets import WRITE_EVERY, AssetBook, OuiTable
from teufelsberg.config import ConfigError, InventoryItemSettings, Settings
from teufelsberg.db.models import Asset, Event, Site
from teufelsberg.plugins.api import ObservationIn, clean_hostname, clean_mac

from .conftest import csrf_header, login
from .helpers import run_sql
from .ingest_support import _process, call, ev, push, runtime_of

T0 = datetime(2026, 11, 25, 10, 0, tzinfo=UTC)
LOOPBACK = "127.0.0.1"  # local test sender only
MAC_A = "00:11:22:33:44:55"
MAC_B = "00:11:22:33:44:66"
DHCP_ACK = (
    '<189>date=2026-11-25 time=10:00:00 devname="FGT-TEST" devid="FGVM00TEST000001" '
    'logid="0100026001" type="event" subtype="system" level="information" '
    'logdesc="DHCP Ack log" interface="internal" dhcp_msg="Ack" mac="{mac}" ip={ip} '
    'lease=604800 hostname="{host}" msg="DHCP server sends a DHCPACK"'
)


def _sites(**extra: Any) -> list[dict[str, Any]]:
    return [{"name": "default", "internal_networks": ["192.0.2.0/24"], **extra}]


@pytest.fixture
def make_client(
    make_settings: Callable[..., Settings], secret_file: Path
) -> Callable[..., TestClient]:
    def _make(**overrides: Any) -> TestClient:
        settings = make_settings(
            **{
                "sites": _sites(),
                "sources": [
                    {"name": "echo", "plugin": "echo", "secret_file": secret_file},
                    {
                        "name": "fw",
                        "plugin": "fortigate",
                        "senders": {"addresses": [f"{LOOPBACK}/32"]},
                    },
                ],
                "syslog": {"host": LOOPBACK, "tcp_port": 0},
                **overrides,
            }
        )
        return TestClient(create_app(settings), client=("198.51.100.5", 1))

    return _make


@pytest.fixture
def client(make_client: Callable[..., TestClient]) -> Iterator[TestClient]:
    with make_client() as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def _assets(c: TestClient, query: str = "") -> list[dict[str, Any]]:
    response = c.get(f"/api/v1/assets{query}")
    assert response.status_code == 200, response.text
    items: list[dict[str, Any]] = response.json()["items"]
    return items


def _dhcp(c: TestClient, ip: str, mac: str, host: str = "printer") -> None:
    listener = runtime_of(c).syslog
    src = listener.resolve(LOOPBACK, None)
    assert src is not None
    listener.receive(
        src, LOOPBACK, DHCP_ACK.format(ip=ip, mac=mac, host=host).encode(), truncated=False
    )
    call(c, listener.flush)


def _count(c: TestClient, model: Any) -> int:
    async def go() -> int:
        async with runtime_of(c).sessionmaker() as s:
            return int(await s.scalar(select(func.count()).select_from(model)) or 0)

    return int(call(c, go))


# --- the plugin API ----------------------------------------------------------------------------


def test_observation_values_are_validated() -> None:
    o = ObservationIn(
        kind="dhcp_lease", observed_at=T0, ip=" 192.0.2.7 ", mac="00-11-22-33-44-55", hostname="PC."
    )
    assert (o.ip, o.mac, o.hostname) == ("192.0.2.7", MAC_A, "pc")
    unspecified = {"ip": "0.0.0.0"}  # noqa: S104 - a value under test
    for bad in (unspecified, {"ip": "224.0.0.1"}, {"mac": "ff:ff:ff:ff:ff:ff"}):
        with pytest.raises(ValidationError):
            ObservationIn.model_validate(
                {"kind": "arp", "observed_at": T0, "ip": "192.0.2.7", **bad}
            )
    with pytest.raises(ValidationError):
        ObservationIn(kind="arp", observed_at=T0, ip="192.0.2.7", hostname="a b")
    assert clean_mac("0011.2233.4455") == MAC_A
    assert clean_mac("01:00:5e:00:00:01") is None  # multicast
    assert clean_hostname("x" * 254) is None
    assert clean_hostname("-bad") is None
    assert clean_hostname("nas.example.") == "nas.example"


# --- layer 0 from events -----------------------------------------------------------------------


def test_internal_addresses_in_events_become_assets(client: TestClient) -> None:
    body = {
        "events": [
            ev(actor="192.0.2.20", target="198.51.100.80"),
            ev(actor="203.0.113.9", target="192.0.2.30", type_="scan"),
        ]
    }
    assert push(client, "echo", body).status_code == 202
    found = _assets(client)
    assert [a["ip"] for a in found] == ["192.0.2.20", "192.0.2.30"]
    first = found[0]
    assert first["seen_via"] == ["events"]
    assert first["precision"] == 0.5
    assert (first["zone"], first["criticality"], first["unclassified"]) == (
        "internal",
        "normal",
        True,
    )


def test_sightings_are_throttled(client: TestClient) -> None:
    _process(client, [ev(actor="192.0.2.20")], T0)
    _process(client, [ev(actor="192.0.2.20", type_="again")], T0 + timedelta(minutes=1))
    (asset,) = _assets(client)
    assert asset["last_seen_at"] == T0.isoformat()
    _process(client, [ev(actor="192.0.2.20", type_="later")], T0 + WRITE_EVERY)
    (asset,) = _assets(client)
    assert asset["last_seen_at"] == (T0 + WRITE_EVERY).isoformat()


# --- layer 0 from DHCP -------------------------------------------------------------------------


def test_dhcp_leases_update_assets_and_never_events(client: TestClient) -> None:
    _process(client, [ev(actor="192.0.2.40")], T0)
    _dhcp(client, "192.0.2.40", MAC_A, host="Printer-2F")
    (asset,) = _assets(client)  # the address-only asset took the MAC: merged, not doubled
    assert (asset["ip"], asset["mac"], asset["hostname"]) == ("192.0.2.40", MAC_A, "printer-2f")
    assert asset["seen_via"] == ["dhcp", "events"]
    assert _count(client, Event) == 1  # the lease is not an event
    windows = run_sql(runtime_of(client).settings, text("SELECT SUM(filtered) FROM ingest_window"))
    assert windows[0][0] >= 1  # it counts as filtered


def test_an_address_that_moves_to_another_device(client: TestClient) -> None:
    _dhcp(client, "192.0.2.41", MAC_A, host="old")
    _dhcp(client, "192.0.2.41", MAC_B, host="new")
    by_mac = {a["mac"]: a for a in _assets(client)}
    assert by_mac[MAC_A]["ip"] is None
    assert by_mac[MAC_B]["ip"] == "192.0.2.41"
    _dhcp(client, "192.0.2.42", MAC_A, host="old")  # a new lease for the first one
    by_mac = {a["mac"]: a for a in _assets(client)}
    assert by_mac[MAC_A]["ip"] == "192.0.2.42"
    assert len(by_mac) == 2


def test_external_leases_are_not_assets(client: TestClient) -> None:
    _dhcp(client, "198.51.100.7", MAC_A)
    assert _assets(client) == []


async def test_asset_book_merges_an_override_into_the_mac_asset(
    sessionmaker: Any, settings: Settings
) -> None:
    async with sessionmaker.begin() as s:
        site = Site(name="lab", internal_networks=["192.0.2.0/24"])
        s.add(site)
        await s.flush()
        s.add(
            Asset(
                site_id=site.id,
                ip="192.0.2.60",
                seen_via=["events"],
                criticality_override="high",
                first_seen_at=T0,
                last_seen_at=T0,
            )
        )
        site_id = site.id
    book = AssetBook(sessionmaker)
    nets = [ipaddress.ip_network("192.0.2.0/24")]
    lease = ObservationIn(kind="dhcp_lease", observed_at=T0, ip="192.0.2.60", mac=MAC_A)
    await book.record(site_id, nets, T0 + timedelta(hours=1), observations=[lease])
    async with sessionmaker() as s:
        rows = (await s.scalars(select(Asset))).all()
    assert len(rows) == 1
    assert (rows[0].mac, rows[0].criticality_override, rows[0].first_seen_at) == (
        MAC_A,
        "high",
        T0,
    )


# --- bindings, zones, criticality --------------------------------------------------------------


def test_declared_products_bind_to_assets(make_client: Callable[..., TestClient]) -> None:
    inventory = [
        {
            "vendor": "Synology",
            "product": "DSM",
            "version": "7.2",
            "addresses": ["192.0.2.50"],
        },
        {"vendor": "HP", "product": "LaserJet", "hostnames": ["Printer-2F"]},
        {"vendor": "Acme", "product": "VPN", "exposed": True, "addresses": ["192.0.2.1"]},
    ]
    sites = _sites(inventory=inventory, ot_networks=["192.0.2.128/25"])
    with make_client(sites=sites) as c:
        login(c)
        _process(c, [ev(actor="192.0.2.50"), ev(actor="192.0.2.1", type_="b")], T0)
        _process(c, [ev(actor="192.0.2.200", type_="c")], T0)
        _dhcp(c, "192.0.2.51", MAC_A, host="printer-2f")
        found = {a["ip"]: a for a in _assets(c)}
        nas, printer, vpn, plc = (
            found[ip] for ip in ("192.0.2.50", "192.0.2.51", "192.0.2.1", "192.0.2.200")
        )
        assert (nas["precision"], nas["criticality"], nas["criticality_basis"]) == (
            1.0,
            "normal",
            "product",
        )
        assert [p["product"] for p in nas["products"]] == ["dsm"]
        assert printer["precision"] == 0.7
        assert (vpn["zone"], vpn["criticality"]) == ("exposed", "high")
        assert (plc["zone"], plc["criticality"], plc["unclassified"]) == ("ot", "critical", False)
        assert [a["ip"] for a in _assets(c, "?zone=ot")] == ["192.0.2.200"]
        assert [a["ip"] for a in _assets(c, "?q=laserjet")] == ["192.0.2.51"]
        assert _assets(c, "?unclassified=true") == []
        assert c.get("/api/v1/assets?zone=moon").status_code == 422


def test_declared_addresses_are_tokens_in_the_evidence(
    make_client: Callable[..., TestClient],
) -> None:
    item = {"vendor": "Synology", "product": "DSM", "addresses": ["192.0.2.50"]}
    with make_client(sites=_sites(inventory=[item])) as c:
        settings = runtime_of(c).settings
    rows = run_sql(
        settings, text("SELECT details FROM audit_entry WHERE action = 'inventory.added'")
    )
    details = json.dumps([r[0] for r in rows])
    assert "192.0.2.50" not in details
    assert "pd:" in details


def test_bad_hostnames_are_refused_in_the_yaml() -> None:
    with pytest.raises(ValidationError):
        InventoryItemSettings(vendor="a", product="b", hostnames=["no spaces allowed"])


# --- criticality override ----------------------------------------------------------------------


def test_override_is_audited_and_needs_admin(client: TestClient) -> None:
    _process(client, [ev(actor="192.0.2.20")], T0)
    (asset,) = _assets(client)
    url = f"/api/v1/assets/{asset['id']}/criticality"
    response = client.put(url, json={"criticality": "critical"})
    assert response.status_code == 200, response.text
    assert (response.json()["criticality"], response.json()["criticality_basis"]) == (
        "critical",
        "override",
    )
    assert client.put(url, json={"criticality": "extreme"}).status_code == 422
    assert client.put(url, json={"criticality": None}).json()["criticality_basis"] == "unclassified"
    rows = run_sql(
        runtime_of(client).settings,
        text(
            "SELECT action, subject, actor_type, details FROM audit_entry"
            " WHERE action LIKE 'asset.%' ORDER BY seq"
        ),
    )
    assert [(r[0], r[1], r[2]) for r in rows] == [
        ("asset.criticality_set", f"asset:{asset['id']}", "user"),
        ("asset.criticality_cleared", f"asset:{asset['id']}", "user"),
    ]
    assert "192.0.2.20" not in json.dumps([r[3] for r in rows])
    assert (
        client.put("/api/v1/assets/nope/criticality", json={"criticality": "low"}).status_code
        == 404
    )


def test_override_needs_the_admin_scope(client: TestClient) -> None:
    _process(client, [ev(actor="192.0.2.20")], T0)
    (asset,) = _assets(client)
    token = client.post("/api/v1/tokens", json={"name": "screen", "scopes": ["read"]}).json()[
        "token"
    ]
    client.cookies.clear()
    client.headers.clear()
    reader = {"Authorization": f"Bearer {token}"}
    assert client.get("/api/v1/assets", headers=reader).status_code == 200
    url = f"/api/v1/assets/{asset['id']}/criticality"
    assert client.put(url, json={"criticality": "low"}, headers=reader).status_code == 403


# --- CSV import --------------------------------------------------------------------------------

CSV = (
    "vendor,product,version,exposed,addresses,hostnames\n"
    "Synology,DSM,7.2,no,192.0.2.50,nas\n"
    "Fortinet,FortiOS,7.4.3,yes,192.0.2.1;192.0.2.2,\n"
)


def _import(c: TestClient, body: str) -> Any:
    return c.post(
        "/api/v1/inventory/import?site=default",
        content=body.encode(),
        headers={"Content-Type": "text/csv"},
    )


def test_csv_import_adds_updates_and_skips_the_yaml(
    make_client: Callable[..., TestClient],
) -> None:
    yaml_item = {"vendor": "Fortinet", "product": "FortiOS", "version": "7.4.4"}
    with make_client(sites=_sites(inventory=[yaml_item])) as c:
        login(c)
        c.headers.update(csrf_header(c))
        result = _import(c, CSV)
        assert result.status_code == 200, result.text
        assert result.json() == {
            "added": 1,
            "updated": 0,
            "unchanged": 0,
            "skipped": [{"vendor": "fortinet", "product": "fortios"}],
        }
        again = _import(c, CSV.replace("7.2", "7.3")).json()
        assert (again["added"], again["updated"]) == (0, 1)
        items = {i["product"]: i for i in c.get("/api/v1/inventory").json()}
        assert items["fortios"]["version"] == "7.4.4"  # the YAML wins
        assert items["fortios"]["origin"] == "config"
        assert (items["dsm"]["origin"], items["dsm"]["addresses"]) == ("import", ["192.0.2.50"])
        assert c.delete(f"/api/v1/inventory/{items['fortios']['id']}").status_code == 409
        assert c.delete(f"/api/v1/inventory/{items['dsm']['id']}").status_code == 204
        assert [i["product"] for i in c.get("/api/v1/inventory").json()] == ["fortios"]
        settings = runtime_of(c).settings
    rows = run_sql(
        settings,
        text(
            "SELECT action, actor_type, details FROM audit_entry"
            " WHERE action LIKE 'inventory.%' ORDER BY seq"
        ),
    )
    assert [(r[0], r[1]) for r in rows][1:] == [
        ("inventory.added", "user"),
        ("inventory.updated", "user"),
        ("inventory.removed", "user"),
    ]
    assert "192.0.2.50" not in json.dumps([r[2] for r in rows])


@pytest.mark.parametrize(
    ("body", "problem"),
    [
        ("name,version\nx,1\n", "The first row must name the columns"),
        ("vendor,product,colour\na,b,red\n", "Unknown columns: colour"),
        ("vendor,product,exposed\na,b,maybe\n", "Line 2: exposed must be yes or no"),
        ("vendor,product,addresses\na,b,not-an-ip\n", "Line 2: the addresses value"),
        ("vendor,product\na,b\nA,B\n", "Line 3: this product is listed twice"),
        ("vendor,product\na,b,c\n", "Line 2: more values than columns"),
    ],
)
def test_csv_import_refuses_a_bad_file_whole(client: TestClient, body: str, problem: str) -> None:
    response = _import(client, body)
    assert response.status_code == 422
    assert any(problem in p for p in response.json()["detail"])
    assert client.get("/api/v1/inventory").json() == []


def test_csv_import_size_limit(client: TestClient) -> None:
    response = _import(client, "vendor,product\n" + "a,b\n" * 70_000)
    assert response.status_code == 413


# --- retention and MAC vendors -----------------------------------------------------------------


def test_retention_removes_assets_not_seen(client: TestClient) -> None:
    now = datetime.now(UTC)
    _process(client, [ev(actor="192.0.2.20")], now - timedelta(days=40))
    _process(client, [ev(actor="192.0.2.21", type_="b")], now - timedelta(days=1))
    job = runtime_of(client).retention
    report = call(client, lambda: job.run_once(now))
    assert report.assets == 1
    assert [a["ip"] for a in _assets(client)] == ["192.0.2.21"]
    rows = run_sql(
        runtime_of(client).settings,
        text("SELECT details FROM audit_entry WHERE action = 'assets.purged'"),
    )
    assert len(rows) == 1


def test_mac_vendors_come_only_from_the_operator_file(
    make_client: Callable[..., TestClient], tmp_path: Path
) -> None:
    oui = tmp_path / "oui.csv"
    oui.write_text(
        "Registry,Assignment,Organization Name,Organization Address\n"
        'MA-L,001122,"Example Devices, Inc.",Somewhere\n',
        encoding="utf-8",
    )
    with make_client(inventory={"oui_file": str(oui)}) as c:
        login(c)
        _dhcp(c, "192.0.2.40", MAC_A)
        _dhcp(c, "192.0.2.41", "02:11:22:33:44:55")  # locally administered: no vendor
        vendors = {a["ip"]: a["vendor"] for a in _assets(c)}
    assert vendors == {"192.0.2.40": "Example Devices, Inc.", "192.0.2.41": None}
    txt = tmp_path / "oui.txt"
    txt.write_text("00-11-22   (hex)\t\tExample Devices\n", encoding="utf-8")
    assert OuiTable.load(txt).vendor(MAC_A) == "Example Devices"
    empty = tmp_path / "empty.txt"
    empty.write_text("nothing here\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        OuiTable.load(empty)


# --- pages -------------------------------------------------------------------------------------


def test_inventory_pages(client: TestClient) -> None:
    _process(client, [ev(actor="192.0.2.20")], T0)
    page = client.get("/settings/inventory")
    assert page.status_code == 200
    assert "192.0.2.20" in page.text
    assert "to classify" in page.text
    assert "/settings/inventory" in client.get("/settings").text
    (asset,) = _assets(client)
    detail = client.get(f"/settings/inventory/assets/{asset['id']}")
    assert detail.status_code == 200
    assert "Latest events naming this address" in detail.text
    assert "net.probe" in detail.text or "network: probe" in detail.text
    saved = client.post(
        f"/settings/inventory/assets/{asset['id']}/criticality",
        data={"criticality": "high", "csrf_token": client.headers["X-CSRF-Token"]},
        follow_redirects=False,
    )
    assert saved.status_code == 303
    assert _assets(client)[0]["criticality"] == "high"


def test_inventory_page_import_and_errors(client: TestClient) -> None:
    token = client.headers["X-CSRF-Token"]
    done = client.post(
        "/settings/inventory/import",
        data={"site": "default", "csrf_token": token},
        files={"file": ("inv.csv", CSV.encode(), "text/csv")},
        follow_redirects=False,
    )
    assert done.status_code == 303
    page = client.get(done.headers["location"])
    assert "Products imported" in page.text
    assert "fortios" in page.text
    bad = client.post(
        "/settings/inventory/import",
        data={"site": "default", "csrf_token": token},
        files={"file": ("inv.csv", b"vendor,product,exposed\na,b,<b>maybe</b>\n", "text/csv")},
    )
    assert bad.status_code == 422
    assert "exposed must be yes or no" in bad.text
    assert "<b>maybe" not in bad.text


def test_empty_inventory_says_why(make_client: Callable[..., TestClient]) -> None:
    with make_client(sites=[{"name": "default"}]) as c:
        login(c)
        page = c.get("/settings/inventory").text
    assert "No internal networks are configured for default" in page
    assert "No devices yet" in page
