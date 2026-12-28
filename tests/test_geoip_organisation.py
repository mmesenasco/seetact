"""The organisation that announces an address (ADR 0070): DB-IP IP to ASN Lite beside the
locations, the same monthly download or a file of your own, looked up when a page shows
an address and never stored."""

from __future__ import annotations

import asyncio
import ipaddress
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from mmdb_writer import MMDBWriter
from netaddr import IPSet
from starlette.testclient import TestClient

from teufelsberg import geoip
from teufelsberg.config import GeoIPSettings

from .ingest_support import runtime_of
from .test_ai_triage import SCANNER, _ready, canary_hit, first_event, make_triage_client  # noqa: F401
from .test_geoip import BASE, DEC, NOV, Server, _update, build, gz

ASN_TYPE = "DBIP-ASN-Lite (compat=GeoLite2-ASN)"


def build_asn(path: Path, name: Any = "Example Hosting, LLC") -> Path:
    w = MMDBWriter(ip_version=6, ipv4_compatible=True, database_type=ASN_TYPE)
    w.insert_network(
        IPSet(["203.0.113.0/24"]),
        {"autonomous_system_number": 64500, "autonomous_system_organization": name},
    )
    w.insert_network(IPSet(["198.51.100.0/24"]), {"autonomous_system_number": 64501})
    w.to_db_file(str(path))
    return path


def _orgs(tmp_path: Path, **kw: Any) -> geoip.GeoIP:
    settings = GeoIPSettings(base_url=BASE, **kw)
    return geoip.GeoIP(settings, tmp_path / "data", only_global=False, kind="organisation")


# --- lookups ---------------------------------------------------------------------------------


def test_a_file_of_your_own_names_the_organisation(tmp_path: Path) -> None:
    orgs = _orgs(tmp_path, asn_file=build_asn(tmp_path / "asn.mmdb"))
    orgs.load()
    found = orgs.organisation(SCANNER)
    assert found == geoip.Organisation(64500, "Example Hosting, LLC")
    assert found is not None
    assert found.label == "Example Hosting, LLC (AS64500)"
    unnamed = orgs.organisation("198.51.100.9")
    assert unnamed is not None
    assert unnamed.label == "AS64501"
    assert orgs.organisation("192.0.2.1") is None  # not in the file
    assert orgs.lookup(SCANNER) is None  # no location in an organisation database
    assert orgs.status()["edition"] == "asn"


@pytest.mark.parametrize(
    ("name", "label"),
    [("  Example\n\tHosting ", "Example Hosting (AS64500)"), ("x" * 300, "x" * 100 + " (AS64500)")],
)
def test_the_name_is_third_party_text_cleaned_and_cut(
    tmp_path: Path, name: str, label: str
) -> None:
    orgs = _orgs(tmp_path, asn_file=build_asn(tmp_path / "asn.mmdb", name))
    orgs.load()
    found = orgs.organisation(SCANNER)
    assert found is not None
    assert found.label == label


def test_each_kind_refuses_the_other_file(tmp_path: Path) -> None:
    orgs = _orgs(tmp_path, asn_file=build(tmp_path / "city.mmdb"))
    orgs.load()
    assert orgs.organisation(SCANNER) is None
    assert orgs.status()["available"] is False
    places = geoip.GeoIP(
        GeoIPSettings(file=build_asn(tmp_path / "asn.mmdb")), tmp_path / "d", only_global=False
    )
    places.load()
    assert places.lookup(SCANNER) is None
    assert places.status()["available"] is False


def test_public_addresses_only_in_production(tmp_path: Path) -> None:
    settings = GeoIPSettings(asn_file=build_asn(tmp_path / "asn.mmdb"))
    orgs = geoip.GeoIP(settings, tmp_path / "d", kind="organisation")
    orgs.load()
    assert orgs.organisation(SCANNER) is None  # documentation range: never looked up
    assert orgs.organisation("10.0.0.1") is None


# --- the monthly download --------------------------------------------------------------------


def test_the_monthly_download_has_its_own_file_and_state(tmp_path: Path) -> None:
    asn = gz(build_asn(tmp_path / "asn.mmdb"))
    city = gz(build(tmp_path / "city.mmdb"))
    server = Server({"dbip-asn-lite-2026-11.mmdb.gz": asn, "dbip-city-lite-2026-11.mmdb.gz": city})
    orgs = _orgs(tmp_path)
    places = geoip.GeoIP(GeoIPSettings(base_url=BASE), tmp_path / "data", only_global=False)
    asyncio.run(_update(orgs, server, NOV))
    asyncio.run(_update(places, server, NOV))
    assert orgs.organisation(SCANNER) is not None
    assert places.lookup(SCANNER) is not None
    data = tmp_path / "data" / "geoip"
    assert (data / "dbip-asn-lite.mmdb").exists()
    assert (data / "state-asn.json").exists()
    assert (data / "state.json").exists()
    assert orgs.status()["month"] == "2026-11"
    # December not published yet: last month's file stays, without an error
    asyncio.run(_update(orgs, server, DEC))
    assert orgs.status()["last_error"] is None
    assert orgs.organisation(SCANNER) is not None


def test_a_file_of_your_own_is_never_replaced(tmp_path: Path) -> None:
    own = build_asn(tmp_path / "asn.mmdb")
    orgs = _orgs(tmp_path, asn_file=own)
    orgs.load()
    server = Server({})
    asyncio.run(_update(orgs, server, NOV))
    assert server.asked == []
    assert orgs.status()["origin"] == "file"


# --- on the pages ----------------------------------------------------------------------------


@pytest.fixture
def client(make_triage_client: Callable[..., TestClient], tmp_path: Path) -> Iterator[TestClient]:  # noqa: F811
    with make_triage_client() as c:
        _ready(c, role=False)
        orgs = _orgs(tmp_path, asn_file=build_asn(tmp_path / "asn.mmdb"))
        orgs.load()
        runtime_of(c).organisations = orgs
        yield c


def test_the_event_and_episode_pages_name_the_organisation(client: TestClient) -> None:
    canary_hit(client)
    event = first_event(client)
    for url in (f"/events/{event}", f"/episodes/{event}"):
        page = client.get(url).text
        assert "Example Hosting, LLC (AS64500)" in page, url
        assert 'href="https://db-ip.com"' in page
        assert "context, not a verdict" in page


def test_nothing_is_stored(client: TestClient) -> None:
    canary_hit(client)
    event = first_event(client)
    client.get(f"/events/{event}")
    detail = client.get(f"/api/v1/events/{event}").json()
    assert "Example Hosting" not in str(detail)
    assert "64500" not in str(detail)


def test_the_sites_own_address_is_not_looked_up(client: TestClient) -> None:
    rt = runtime_of(client)
    canary_hit(client)
    event = first_event(client)
    site_id = rt.site_ids["default"]
    rt.ingest.indicators.set_own(site_id, (ipaddress.ip_network(f"{SCANNER}/32"),))
    page = client.get(f"/events/{event}").text
    assert "Example Hosting" not in page


def test_without_the_database_nothing_is_shown(client: TestClient) -> None:
    runtime_of(client).organisations = None
    canary_hit(client)
    page = client.get(f"/events/{first_event(client)}").text
    assert "<dt>Organisation</dt>" not in page
