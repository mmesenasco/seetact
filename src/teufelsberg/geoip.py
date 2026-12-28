# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""IP geolocation for the live display (ADR 0041, amended: a core service, not a source)
and the organisation that announces an address (ADR 0070).

DB-IP Lite (CC BY 4.0, https://db-ip.com) is downloaded once a month into
``data_dir/geoip``: the city or country edition for locations, IP to ASN Lite for
organisations, each a ``GeoIP`` of its own kind. A file of the user's own (an offline
copy, or MaxMind GeoLite2 under their licence) is read instead and never replaced.
Addresses are looked up when a page shows them and cached in memory only: a location or
an organisation is never stored. Whatever happens to the download, the level and the
confidence do not depend on it.
"""

from __future__ import annotations

import asyncio
import contextlib
import gzip
import ipaddress
import json
import os
import time
import zlib
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

import httpx2 as httpx
import maxminddb

from teufelsberg.config import GeoIPSettings
from teufelsberg.feeds.http import FeedError
from teufelsberg.logging import get_logger

log = get_logger(__name__)

MAX_DOWNLOAD = 200 * 1024 * 1024  # compressed; the city edition is about 70 MB
MAX_FILE = 600 * 1024 * 1024  # uncompressed; the city edition is about 125 MB
CACHE_SIZE = 10_000
RECHECK_S = 60.0  # how often a lookup looks whether another process replaced the file
TIMEOUT_S = 120.0
PREFIX = {"city": "dbip-city-lite", "country": "dbip-country-lite", "asn": "dbip-asn-lite"}
KIND = {"city": "City", "country": "Country", "asn": "ASN"}
CREDIT_URL = "https://db-ip.com"


@dataclass(frozen=True)
class Location:
    country: str  # ISO 3166-1 alpha-2
    country_name: str
    city: str | None
    latitude: float | None  # rounded to 0.1 degree: enough for a map, no more
    longitude: float | None


@dataclass(frozen=True)
class Organisation:
    """The autonomous system that announces an address (ADR 0070)."""

    asn: int
    name: str | None  # as DB-IP names it; third-party text, cut short

    @property
    def label(self) -> str:
        return f"{self.name} (AS{self.asn})" if self.name else f"AS{self.asn}"


def _organisation(record: Any) -> Organisation | None:
    if not isinstance(record, dict):
        return None
    number = record.get("autonomous_system_number")
    if not isinstance(number, int) or isinstance(number, bool) or not 0 < number < 2**32:
        return None
    name = record.get("autonomous_system_organization")
    clean = " ".join(name.split())[:100] if isinstance(name, str) else ""
    return Organisation(number, clean or None)


def _month(at: datetime) -> str:
    return f"{at.year:04d}-{at.month:02d}"


def _previous_month(at: datetime) -> str:
    return _month(at.replace(day=1) - timedelta(days=1))


def _name(names: Any) -> str | None:
    if isinstance(names, dict):
        value = names.get("en")
        if isinstance(value, str) and value:
            return value[:100]
    return None


def _location(record: Any) -> Location | None:
    if not isinstance(record, dict):
        return None
    country = record.get("country")
    if not isinstance(country, dict) or not isinstance(country.get("iso_code"), str):
        return None
    code = str(country["iso_code"])[:2].upper()
    city = record.get("city")
    loc = record.get("location")
    lat = lon = None
    if isinstance(loc, dict):
        la, lo = loc.get("latitude"), loc.get("longitude")
        if isinstance(la, int | float) and isinstance(lo, int | float):
            lat, lon = round(float(la), 1), round(float(lo), 1)
    return Location(
        code,
        _name(country.get("names")) or code,
        _name(city.get("names")) if isinstance(city, dict) else None,
        lat,
        lon,
    )


def _verify(path: Path, kind: str | None) -> str:
    """Open the file as a database of the expected kind; return its type."""
    try:
        with maxminddb.open_database(str(path), maxminddb.MODE_FILE) as reader:
            dtype = str(reader.metadata().database_type)
            reader.get("192.0.2.1")
    except (maxminddb.InvalidDatabaseError, OSError, ValueError) as exc:
        raise FeedError("the file is not a geolocation database", code="invalid_database") from exc
    wanted = (kind,) if kind else ("City", "Country")
    if not any(w in dtype for w in wanted):
        raise FeedError(f"the database is of type {dtype[:60]}", code="invalid_database")
    return dtype


def _gunzip(source: Path, target: Path, kind: str) -> None:
    size = 0
    try:
        with gzip.open(source, "rb") as src, target.open("wb") as out:
            while chunk := src.read(1024 * 1024):
                size += len(chunk)
                if size > MAX_FILE:
                    raise FeedError("the database is larger than the limit", code="too_large")
                out.write(chunk)
    except (OSError, EOFError, zlib.error) as exc:
        raise FeedError("the download is not a gzip file", code="invalid_database") from exc
    _verify(target, kind)


class GeoIP:
    """One database: locations (``kind="location"``, the configured edition) or
    organisations (``kind="organisation"``, ADR 0070)."""

    def __init__(
        self,
        settings: GeoIPSettings,
        data_dir: Path,
        *,
        only_global: bool = True,
        kind: Literal["location", "organisation"] = "location",
    ):
        self.settings = settings
        self.kind = kind
        self.edition = settings.edition if kind == "location" else "asn"
        self.file = settings.file if kind == "location" else settings.asn_file
        self.dir = data_dir / "geoip"
        self.only_global = only_global  # tests use documentation ranges
        self._reader: maxminddb.Reader | None = None
        self._stamp: tuple[int, int, int] | None = None
        self._checked = 0.0
        self._cache: dict[str, Location | Organisation | None] = {}
        self._state: dict[str, Any] = {}

    # --- files -------------------------------------------------------------------------

    @property
    def path(self) -> Path:
        if self.file is not None:
            return self.file
        return self.dir / f"{PREFIX[self.edition]}.mmdb"

    @property
    def _state_path(self) -> Path:
        return self.dir / ("state.json" if self.kind == "location" else "state-asn.json")

    def _fits(self, dtype: str) -> bool:
        if self.kind == "organisation":
            return "ASN" in dtype
        return "City" in dtype or "Country" in dtype

    def _read_state(self) -> None:
        try:
            loaded = json.loads(self._state_path.read_text(encoding="utf-8"))
            self._state = loaded if isinstance(loaded, dict) else {}
        except (OSError, ValueError):
            self._state = {}

    def _write_state(self) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        tmp = self._state_path.with_suffix(".part")
        tmp.write_text(json.dumps(self._state, sort_keys=True), encoding="utf-8")
        os.replace(tmp, self._state_path)

    def load(self) -> None:
        """Open the current file, if any; a bad one is reported, never fatal."""
        self._read_state()
        self._open()

    def _open(self) -> None:
        self._checked = time.monotonic()
        try:
            st = self.path.stat()
        except OSError:
            self._close()
            return
        # The inode tells a file replaced by another process (os.replace, a new
        # download) from the one already open, even within the same mtime tick: coarse
        # file system timestamps can give both the same mtime.
        stamp = (st.st_ino, st.st_size, st.st_mtime_ns)
        if stamp == self._stamp and self._reader is not None:
            return
        try:
            reader = maxminddb.open_database(str(self.path), maxminddb.MODE_MMAP)
            dtype = str(reader.metadata().database_type)
        except (maxminddb.InvalidDatabaseError, OSError, ValueError):
            log.warning("geoip_file_unreadable")
            self._close()
            return
        if not self._fits(dtype):
            reader.close()
            log.warning("geoip_file_wrong_type")
            self._close()
            return
        self._close()
        self._reader, self._stamp = reader, stamp

    def _close(self) -> None:
        if self._reader is not None:
            with contextlib.suppress(Exception):
                self._reader.close()
        self._reader, self._stamp = None, None
        self._cache.clear()

    def recheck_now(self) -> None:
        self._open()

    # --- lookups -----------------------------------------------------------------------

    def lookup(self, ip: str) -> Location | None:
        found = self._lookup(ip)
        return found if isinstance(found, Location) else None

    def organisation(self, ip: str) -> Organisation | None:
        found = self._lookup(ip)
        return found if isinstance(found, Organisation) else None

    def _lookup(self, ip: str) -> Location | Organisation | None:
        if time.monotonic() - self._checked > RECHECK_S:
            self._open()
        if self._reader is None:
            return None
        if ip in self._cache:
            return self._cache[ip]
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        if self.only_global and not addr.is_global:
            return None
        try:
            record = self._reader.get(str(addr))
            found = _organisation(record) if self.kind == "organisation" else _location(record)
        except (ValueError, maxminddb.InvalidDatabaseError):
            found = None
        if len(self._cache) >= CACHE_SIZE:
            self._cache.clear()
        self._cache[ip] = found
        return found

    def cached(self) -> int:
        return len(self._cache)

    def status(self) -> dict[str, Any]:
        month = self._state.get("month")
        if self.file is not None:
            month = None
            if self._reader is not None:
                built = datetime.fromtimestamp(self._reader.metadata().build_epoch, UTC)
                month = _month(built)
        return {
            "origin": "file" if self.file is not None else "download",
            "edition": self.edition,
            "available": self._reader is not None,
            "month": month if self._reader is not None else None,
            "last_check_at": self._state.get("last_check_at"),
            "last_success_at": self._state.get("last_success_at"),
            "last_error": self._state.get("last_error"),
            "credit_url": CREDIT_URL,
        }

    # --- monthly download --------------------------------------------------------------

    async def update(self, http: httpx.AsyncClient, now: datetime, force: bool = False) -> None:
        """Fetch this month's file when the one we hold is older. A month DB-IP has not
        published yet is not an error while last month's file is in place."""
        if self.file is not None:
            self._open()
            return
        current, previous = _month(now), _previous_month(now)
        held = self._state.get("month") if self._reader is not None else None
        if held == current and not force:
            return
        months = [current] if held == previous else [current, previous]
        self._state["last_check_at"] = now.isoformat()
        error: str | None = None
        for month in months:
            try:
                if await self._fetch(http, month):
                    self._state["month"] = month
                    self._state["last_success_at"] = now.isoformat()
                    break
            except FeedError as exc:
                error = exc.code
                log.warning("geoip_update_failed", code=exc.code)
                break
        else:
            if held not in (current, previous):
                error = "not_published"
        self._state["last_error"] = error
        self._write_state()

    async def _fetch(self, http: httpx.AsyncClient, month: str) -> bool:
        """Download, check and install one month's file; False when it does not exist."""
        url = f"{self.settings.base_url}{PREFIX[self.edition]}-{month}.mmdb.gz"
        self.dir.mkdir(parents=True, exist_ok=True)
        gz_part = self.dir / f"download-{self.edition}.gz.part"
        db_part = self.dir / f"download-{self.edition}.mmdb.part"
        try:
            try:
                async with http.stream("GET", url) as response:
                    if response.status_code == 404:
                        return False
                    if response.status_code != 200:
                        raise FeedError(
                            f"HTTP {response.status_code} from DB-IP", code="http_error"
                        )
                    size = 0
                    with gz_part.open("wb") as out:
                        async for chunk in response.aiter_bytes():
                            size += len(chunk)
                            if size > MAX_DOWNLOAD:
                                raise FeedError("the download is too large", code="too_large")
                            out.write(chunk)
            except httpx.HTTPError as exc:
                raise FeedError(
                    f"DB-IP could not be reached: {type(exc).__name__}", code="fetch_failed"
                ) from exc
            await asyncio.to_thread(_gunzip, gz_part, db_part, KIND[self.edition])
            os.replace(db_part, self.path)
            self._open()
            log.info("geoip_updated", month=month, edition=self.edition)
            return True
        finally:
            for part in (gz_part, db_part):
                with contextlib.suppress(OSError):
                    part.unlink()


def client() -> httpx.AsyncClient:
    return httpx.AsyncClient(
        timeout=TIMEOUT_S,
        follow_redirects=True,
        max_redirects=3,
        headers={"User-Agent": "teufelsberg-geoip"},
    )


async def run_loop(geo: GeoIP, pause: Any, first_delay_s: float = 30.0) -> None:
    """Check once a day; the first check waits a little after start (restart loops)."""
    if await pause(first_delay_s):
        return
    async with client() as http:
        while True:
            try:
                await geo.update(http, datetime.now(UTC))
            except Exception:
                log.exception("geoip_update_crashed")
            if await pause(geo.settings.check_interval_h * 3600):
                return
