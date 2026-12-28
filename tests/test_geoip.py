"""IP geolocation for the live display (ADR 0041, amended: a core service, not a source)."""

from __future__ import annotations

import gzip
import os
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx2 as httpx
import pytest
from mmdb_writer import MMDBWriter
from netaddr import IPSet
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg import geoip
from teufelsberg.__main__ import main
from teufelsberg.app import create_app
from teufelsberg.config import GeoIPSettings, Settings
from teufelsberg.db.models import SiteState

from .conftest import VAULT_KEY, csrf_header, login
from .ingest_support import call, runtime_of

NOV = datetime(2026, 11, 27, 12, 0, tzinfo=UTC)
DEC = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)
BASE = "https://geo.example/free/"


def build(path: Path, database_type: str = "DBIP-City-Lite", city: str = "Amsterdam") -> Path:
    w = MMDBWriter(ip_version=6, ipv4_compatible=True, database_type=database_type)
    w.insert_network(
        IPSet(["203.0.113.0/24"]),
        {
            "country": {"iso_code": "NL", "names": {"en": "Netherlands"}},
            "city": {"names": {"en": city}},
            "location": {"latitude": 52.3731, "longitude": 4.8922},
        },
    )
    w.insert_network(
        IPSet(["198.51.100.0/24"]),
        {"country": {"iso_code": "RU", "names": {"en": "Russia"}}},
    )
    w.to_db_file(str(path))
    return path


def gz(path: Path) -> bytes:
    return gzip.compress(path.read_bytes())


def _geo(tmp_path: Path, **kw: Any) -> geoip.GeoIP:
    settings = GeoIPSettings(base_url=BASE, **kw)
    return geoip.GeoIP(settings, tmp_path / "data", only_global=False)


class Server:
    """Serves monthly files by name; records what was asked."""

    def __init__(self, files: dict[str, bytes]) -> None:
        self.files = files
        self.asked: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.asked.append(str(request.url))
        name = str(request.url).removeprefix(BASE)
        if name in self.files:
            return httpx.Response(200, content=self.files[name])
        return httpx.Response(404)


async def _update(geo: geoip.GeoIP, server: Server, now: datetime) -> None:
    async with httpx.AsyncClient(transport=httpx.MockTransport(server)) as http:
        await geo.update(http, now)


# --- lookups ---------------------------------------------------------------------------


def test_a_local_file_answers_lookups(tmp_path: Path) -> None:
    db = build(tmp_path / "city.mmdb")
    geo = _geo(tmp_path, file=db)
    geo.load()
    hit = geo.lookup("203.0.113.9")
    assert hit == geoip.Location("NL", "Netherlands", "Amsterdam", 52.4, 4.9)
    assert geo.lookup("198.51.100.7") == geoip.Location("RU", "Russia", None, None, None)
    assert geo.lookup("192.0.2.1") is None  # not in the file
    assert geo.lookup("not an address") is None
    assert geo.status()["origin"] == "file"


def test_non_public_addresses_are_never_looked_up(tmp_path: Path) -> None:
    db = build(tmp_path / "city.mmdb")
    geo = geoip.GeoIP(GeoIPSettings(file=db), tmp_path / "data")
    geo.load()
    for ip in ("203.0.113.9", "10.1.2.3", "192.168.1.1", "127.0.0.1", "fe80::1", "2001:db8::1"):
        assert geo.lookup(ip) is None


def test_lookups_are_cached_and_bounded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(geoip, "CACHE_SIZE", 2)
    geo = _geo(tmp_path, file=build(tmp_path / "city.mmdb"))
    geo.load()
    for ip in ("203.0.113.1", "203.0.113.2", "203.0.113.3"):
        geo.lookup(ip)
    assert 0 < geo.cached() <= 2


def test_without_a_file_nothing_is_located(tmp_path: Path) -> None:
    geo = _geo(tmp_path)
    geo.load()
    assert geo.lookup("203.0.113.9") is None
    assert geo.status()["month"] is None


# --- monthly download ------------------------------------------------------------------


@pytest.mark.asyncio
async def test_downloads_the_current_month(tmp_path: Path) -> None:
    server = Server({"dbip-city-lite-2026-11.mmdb.gz": gz(build(tmp_path / "a.mmdb"))})
    geo = _geo(tmp_path)
    geo.load()
    await _update(geo, server, NOV)
    assert geo.lookup("203.0.113.9") is not None
    status = geo.status()
    assert status["month"] == "2026-11"
    assert status["origin"] == "download"
    assert status["last_error"] is None
    await _update(geo, server, NOV)  # already current: nothing asked
    assert len(server.asked) == 1


@pytest.mark.asyncio
async def test_a_month_not_yet_published_keeps_or_takes_the_previous(tmp_path: Path) -> None:
    server = Server({"dbip-city-lite-2026-11.mmdb.gz": gz(build(tmp_path / "a.mmdb"))})
    geo = _geo(tmp_path)
    geo.load()
    await _update(geo, server, DEC)  # December not out yet: November instead
    assert geo.status()["month"] == "2026-11"
    server.asked.clear()
    await _update(geo, server, DEC)  # tries December again, does not fetch November twice
    assert server.asked == [BASE + "dbip-city-lite-2026-12.mmdb.gz"]
    assert geo.status()["last_error"] is None  # waiting for a release is not an error


@pytest.mark.asyncio
async def test_the_country_edition(tmp_path: Path) -> None:
    db = build(tmp_path / "c.mmdb", database_type="DBIP-Country-Lite")
    server = Server({"dbip-country-lite-2026-11.mmdb.gz": gz(db)})
    geo = _geo(tmp_path, edition="country")
    geo.load()
    await _update(geo, server, NOV)
    assert geo.status()["edition"] == "country"
    assert geo.lookup("203.0.113.9") is not None


@pytest.mark.parametrize(
    ("body", "code"),
    [
        # mtime=0: gzip stamps the time, and xdist workers must collect the same tests
        (gzip.compress(b"not a database", mtime=0), "invalid_database"),
        (b"not even gzip", "invalid_database"),
    ],
    ids=["gzip_not_a_database", "not_gzip"],
)
@pytest.mark.asyncio
async def test_a_broken_download_keeps_the_last_good_file(
    tmp_path: Path, body: bytes, code: str
) -> None:
    good = Server({"dbip-city-lite-2026-11.mmdb.gz": gz(build(tmp_path / "a.mmdb"))})
    geo = _geo(tmp_path)
    geo.load()
    await _update(geo, good, NOV)
    await _update(geo, Server({"dbip-city-lite-2026-12.mmdb.gz": body}), DEC)
    status = geo.status()
    assert status["month"] == "2026-11"
    assert status["last_error"] == code
    assert geo.lookup("203.0.113.9") is not None
    assert not [p for p in (tmp_path / "data" / "geoip").iterdir() if p.suffix == ".part"]


@pytest.mark.asyncio
async def test_the_wrong_kind_of_database_is_refused(tmp_path: Path) -> None:
    db = build(tmp_path / "asn.mmdb", database_type="DBIP-ASN-Lite")
    geo = _geo(tmp_path)
    geo.load()
    await _update(geo, Server({"dbip-city-lite-2026-11.mmdb.gz": gz(db)}), NOV)
    assert geo.status()["last_error"] == "invalid_database"
    assert geo.lookup("203.0.113.9") is None


@pytest.mark.asyncio
async def test_oversized_downloads_are_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(geoip, "MAX_DOWNLOAD", 64)
    geo = _geo(tmp_path)
    geo.load()
    db = gz(build(tmp_path / "a.mmdb"))
    await _update(geo, Server({"dbip-city-lite-2026-11.mmdb.gz": db}), NOV)
    assert geo.status()["last_error"] == "too_large"


@pytest.mark.asyncio
async def test_unreachable_and_insecure_sources(tmp_path: Path) -> None:
    geo = _geo(tmp_path)
    geo.load()

    def down(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("down", request=request)

    async with httpx.AsyncClient(transport=httpx.MockTransport(down)) as http:
        await geo.update(http, NOV)
    assert geo.status()["last_error"] == "fetch_failed"
    with pytest.raises(ValueError, match="https"):
        GeoIPSettings(base_url="http://geo.example/")


@pytest.mark.asyncio
async def test_a_local_file_is_never_replaced(tmp_path: Path) -> None:
    server = Server({})
    geo = _geo(tmp_path, file=build(tmp_path / "mine.mmdb"))
    geo.load()
    await _update(geo, server, NOV)
    assert server.asked == []


def test_a_file_replaced_by_another_process_is_picked_up(tmp_path: Path) -> None:
    db = build(tmp_path / "mine.mmdb")
    geo = _geo(tmp_path, file=db)
    geo.load()
    assert geo.lookup("203.0.113.9").city == "Amsterdam"  # type: ignore[union-attr]
    build(tmp_path / "next.mmdb", city="Rotterdam")
    os.replace(tmp_path / "next.mmdb", db)
    geo.recheck_now()
    assert geo.lookup("203.0.113.10").city == "Rotterdam"  # type: ignore[union-attr]


def test_a_replacement_with_the_same_mtime_is_picked_up(tmp_path: Path) -> None:
    # Coarse file system timestamps can give two files written in quick succession the
    # same mtime; the replacement is a different file all the same.
    db = build(tmp_path / "mine.mmdb")
    geo = _geo(tmp_path, file=db)
    geo.load()
    assert geo.lookup("203.0.113.9").city == "Amsterdam"  # type: ignore[union-attr]
    same = db.stat().st_mtime_ns
    build(tmp_path / "next.mmdb", city="Rotterdam")
    os.utime(tmp_path / "next.mmdb", ns=(same, same))
    os.replace(tmp_path / "next.mmdb", db)
    geo.recheck_now()
    assert geo.lookup("203.0.113.10").city == "Rotterdam"  # type: ignore[union-attr]


# --- in the application ----------------------------------------------------------------


@pytest.fixture
def client(make_settings: Callable[..., Settings], tmp_path: Path) -> Iterator[TestClient]:
    db = build(tmp_path / "geo.mmdb")
    settings = make_settings(geoip={"enabled": True, "file": str(db)})
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def test_the_displays_page_shows_the_map_data_and_its_credit(client: TestClient) -> None:
    page = client.get("/settings/displays").text
    assert "Map data" in page
    assert 'href="https://db-ip.com"' in page
    assert runtime_of(client).geoip is not None


def test_geolocation_never_touches_the_level(
    make_settings: Callable[..., Settings], tmp_path: Path
) -> None:
    # the engine off, so nothing else writes the site state meanwhile
    settings = make_settings(geoip={"enabled": True, "base_url": BASE}, engine={"enabled": False})
    with TestClient(create_app(settings)) as c:
        rt = runtime_of(c)
        geo = rt.geoip
        assert geo is not None

        async def fail_and_read() -> list[tuple[int, str]]:
            async with rt.sessionmaker() as s:
                before = [(x.level, x.confidence) for x in await s.scalars(select(SiteState))]
            await _update(geo, Server({}), NOV)
            async with rt.sessionmaker() as s:
                after = [(x.level, x.confidence) for x in await s.scalars(select(SiteState))]
            assert before == after
            return after

        call(c, fail_and_read)
        assert geo.status()["last_error"] == "not_published"


def test_turned_off(make_settings: Callable[..., Settings]) -> None:
    with TestClient(create_app(make_settings(geoip={"enabled": False}))) as c:
        assert runtime_of(c).geoip is None
        login(c)
        assert "Geolocation is off" in c.get("/settings/displays").text


def test_cli_status(
    client: TestClient,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    rt = runtime_of(client)
    for var in list(os.environ):
        if var.startswith("TEUFELSBERG_"):
            monkeypatch.delenv(var)
    cfg = tmp_path / "cli.yaml"
    cfg.write_text(
        f"sites:\n  - name: default\ngeoip:\n  file: {tmp_path / 'geo.mmdb'}\n"
        f"  asn_file: {tmp_path / 'asn.mmdb'}\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("TEUFELSBERG_CONFIG", str(cfg))
    monkeypatch.setenv("TEUFELSBERG_DATA_DIR", str(rt.settings.data_dir))
    monkeypatch.setenv("TEUFELSBERG_DATABASE__URL", rt.settings.database_url)
    monkeypatch.setenv("TEUFELSBERG_SECRETS__VAULT_KEY", VAULT_KEY)
    assert main(["geoip", "status"]) == 0
    out = capsys.readouterr().out
    assert "file" in out
    assert "[organisations]" in out  # ADR 0070: both databases
    assert main(["geoip", "update"]) == 0
    assert capsys.readouterr().out.count("local file") == 2
