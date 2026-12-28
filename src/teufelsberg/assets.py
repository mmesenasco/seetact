# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Assets (ADR 0027 layer 0, ADR 0035, ADR 0053): the internal devices events and DHCP
name, and the ones a person declares.

Writing: :class:`AssetBook` records internal addresses seen in events and the
observations plugins return (DHCP leases, ARP). One asset per MAC address; an
asset known only by address is merged into the MAC asset that takes it.

Reading: zone, precision and criticality are computed here from the site settings
and the declared products, never stored, so a change of the YAML applies at once.
None of it enters the alert level (ADR 0035).

Declaring (ADR 0053): :func:`declare`, :func:`change` and :func:`remove` keep one
device per address or MAC. A declared device has a name, may be reachable from the
internet, and stays until a person removes it; retention leaves it alone.
"""

from __future__ import annotations

import asyncio
import csv
import ipaddress
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from teufelsberg.config import ConfigError, IPNetwork, Settings, SiteSettings
from teufelsberg.config import DeviceIn as DeviceIn
from teufelsberg.config import DevicePatch as DevicePatch
from teufelsberg.db.models import Asset, InventoryItem
from teufelsberg.evidence.writer import EvidenceWriter
from teufelsberg.logging import get_logger
from teufelsberg.plugins.api import ObservationIn
from teufelsberg.vault import PII

log = get_logger(__name__)

# One write per address in this window: a busy source does not write on every event.
WRITE_EVERY = timedelta(minutes=5)
MAX_REMEMBERED = 50_000
CRITICALITIES = ("low", "normal", "high", "critical")
Criticality = Literal["low", "normal", "high", "critical"]
ZONES = ("internal", "exposed", "ot")
MAX_OUI_BYTES = 16 * 1024 * 1024


def _address(value: str | None) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    if not value:
        return None
    try:
        return ipaddress.ip_address(value.strip())
    except ValueError:
        return None


class AssetBook:
    """Records assets; one instance per process (the instance lock makes it the only one)."""

    def __init__(self, sessionmaker: async_sessionmaker[AsyncSession]) -> None:
        self.sessionmaker = sessionmaker
        self._lock = asyncio.Lock()
        self._written: dict[tuple[str, str], datetime] = {}

    async def record(
        self,
        site_id: str,
        networks: Sequence[IPNetwork],
        at: datetime,
        *,
        sightings: Iterable[str | None] = (),
        observations: Sequence[ObservationIn] = (),
    ) -> None:
        """``sightings``: addresses events named; ``at``: when they were received."""

        def internal(value: str | None) -> str | None:
            ip = _address(value)
            if ip is None or not any(ip in net for net in networks):
                return None
            return ip.compressed

        due: list[str] = []
        for ip in sorted({a for a in (internal(v) for v in sightings) if a is not None}):
            last = self._written.get((site_id, ip))
            if last is None or at - last >= WRITE_EVERY:
                due.append(ip)
        observed = [o for o in observations if internal(o.ip) is not None]
        if not due and not observed:
            return
        async with self._lock, self.sessionmaker.begin() as s:
            for o in sorted(observed, key=lambda o: o.observed_at):
                await _observe(s, site_id, o, at)
            for ip in due:
                await _sight(s, site_id, ip, at)
        if len(self._written) > MAX_REMEMBERED:
            self._written.clear()
        for ip in due:
            self._written[(site_id, ip)] = at

    def forget(self) -> None:
        """After retention deleted assets: the next sighting writes again."""
        self._written.clear()


def _via(asset: Asset, how: str) -> None:
    if how not in (asset.seen_via or []):
        asset.seen_via = sorted({*(asset.seen_via or []), how})


async def _by_ip(s: AsyncSession, site_id: str, ip: str) -> list[Asset]:
    rows = await s.scalars(
        select(Asset).where(Asset.site_id == site_id, Asset.ip == ip).order_by(Asset.first_seen_at)
    )
    return list(rows.all())


async def _sight(s: AsyncSession, site_id: str, ip: str, at: datetime) -> None:
    found = await _by_ip(s, site_id, ip)
    if not found:
        s.add(Asset(site_id=site_id, ip=ip, seen_via=["events"], first_seen_at=at, last_seen_at=at))
        return
    asset = found[0]
    asset.last_seen_at = max(asset.last_seen_at, at)
    _via(asset, "events")


async def _observe(s: AsyncSession, site_id: str, o: ObservationIn, at: datetime) -> None:
    how = "dhcp" if o.kind == "dhcp_lease" else "arp"
    asset: Asset | None = None
    if o.mac is not None:
        asset = (
            await s.execute(select(Asset).where(Asset.site_id == site_id, Asset.mac == o.mac))
        ).scalar_one_or_none()
    holders = [a for a in await _by_ip(s, site_id, o.ip) if a is not asset]
    if asset is None:
        # An asset known only by this address (from events) is this device.
        adopt = next((a for a in holders if a.mac is None or o.mac is None), None)
        if adopt is not None:
            asset = adopt
            holders.remove(adopt)
            if o.mac is not None:
                asset.mac = o.mac
        else:
            asset = Asset(
                site_id=site_id, mac=o.mac, seen_via=[], first_seen_at=at, last_seen_at=at
            )
            s.add(asset)
    for other in holders:
        if other.mac is None:  # the same device, seen before its MAC was known: merge
            asset.first_seen_at = min(asset.first_seen_at, other.first_seen_at)
            asset.seen_via = sorted({*(asset.seen_via or []), *(other.seen_via or [])})
            asset.criticality_override = asset.criticality_override or other.criticality_override
            asset.hostname = asset.hostname or other.hostname
            await s.delete(other)
        else:  # the address moved to another device
            other.ip = None
    asset.ip = o.ip
    if o.hostname is not None:
        asset.hostname = o.hostname
    asset.last_seen_at = max(asset.last_seen_at, at)
    _via(asset, how)
    await s.flush()


# --- MAC vendors (BYO IEEE registry) ---------------------------------------------------------

_TXT_LINE = re.compile(r"^([0-9A-Fa-f]{2})-([0-9A-Fa-f]{2})-([0-9A-Fa-f]{2})\s+\(hex\)\s+(.+)$")


@dataclass(frozen=True)
class OuiTable:
    vendors: dict[str, str]

    @classmethod
    def load(cls, path: Path) -> OuiTable:
        """The IEEE MA-L registry as ``oui.csv`` or ``oui.txt``; raises ConfigError."""
        try:
            if path.stat().st_size > MAX_OUI_BYTES:
                raise ConfigError(f"inventory.oui_file: {path} is larger than 16 MiB")
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise ConfigError(f"inventory.oui_file: cannot read {path}: {exc}") from None
        vendors: dict[str, str] = {}
        if text.lstrip().lower().startswith("registry,"):
            for row in csv.reader(text.splitlines()[1:]):
                if len(row) >= 3 and re.fullmatch(r"[0-9A-Fa-f]{6}", row[1].strip()):
                    vendors[row[1].strip().lower()] = row[2].strip()[:100]
        else:
            for line in text.splitlines():
                found = _TXT_LINE.match(line.strip())
                if found:
                    vendors["".join(found.group(1, 2, 3)).lower()] = found.group(4).strip()[:100]
        if not vendors:
            raise ConfigError(f"inventory.oui_file: {path} has no MA-L entries")
        return cls(vendors)

    def vendor(self, mac: str | None) -> str | None:
        if not mac:
            return None
        digits = mac.replace(":", "")
        if int(digits[:2], 16) & 2:  # locally administered (randomised): no vendor
            return None
        return self.vendors.get(digits[:6])


# --- reading ---------------------------------------------------------------------------------


def bound_items(asset: Asset, items: Sequence[InventoryItem]) -> list[InventoryItem]:
    host = (asset.hostname or "").lower()
    return [
        i
        for i in items
        if (asset.ip and asset.ip in (i.addresses or [])) or (host and host in (i.hostnames or []))
    ]


def view(
    asset: Asset,
    items: Sequence[InventoryItem],
    site: SiteSettings | None,
    site_name: str | None,
    oui: OuiTable | None,
) -> dict[str, Any]:
    products = bound_items(asset, items)
    ip = _address(asset.ip)
    ot = ip is not None and site is not None and any(ip in n for n in site.ot_networks)
    exposed = asset.exposed or any(i.exposed for i in products)
    zone = "ot" if ot else "exposed" if exposed else "internal"
    precision = max((1.0 if i.version else 0.7 for i in products), default=0.5)
    if asset.criticality_override:
        criticality, basis = asset.criticality_override, "override"
    elif ot:
        criticality, basis = "critical", "ot"
    elif exposed:
        criticality, basis = "high", "exposed"
    elif products:
        criticality, basis = "normal", "product"
    else:  # counts as normal; the page asks for a decision (ADR 0027)
        criticality, basis = "normal", "unclassified"
    return {
        "id": asset.id,
        "site": site_name,
        "name": asset.name,
        # declared by a person (ADR 0053), or only named by sources
        "origin": "declared" if asset.declared_at is not None else "discovered",
        # who declared it: "config" (the configuration file, read-only here) or "person"
        "managed_by": asset.declared_by if asset.declared_at is not None else None,
        "declared_at": asset.declared_at.isoformat() if asset.declared_at else None,
        "seen": bool(asset.seen_via),  # a source has named it
        "exposed_declared": asset.exposed,
        "other_names": list(asset.other_names or []),
        "serves": list(asset.serves or []),
        "ip": asset.ip,
        "mac": asset.mac,
        "vendor": oui.vendor(asset.mac) if oui else None,
        "hostname": asset.hostname,
        "zone": zone,
        "precision": precision,
        "criticality": criticality,
        "criticality_basis": basis,
        "unclassified": basis == "unclassified",
        "products": [
            {"id": i.id, "vendor": i.vendor, "product": i.product, "version": i.version}
            for i in products
        ],
        "seen_via": list(asset.seen_via or []),
        "first_seen_at": asset.first_seen_at.isoformat(),
        "last_seen_at": asset.last_seen_at.isoformat(),
    }


# --- declaring (ADR 0053) --------------------------------------------------------------------


class DeviceError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


AUDITED = (
    "name",
    "ip",
    "hostname",
    "mac",
    "exposed",
    "criticality_override",
    "other_names",
    "serves",
)
CONFIG = "config"  # declared in the configuration file: read-only in the UI and the API
PERSON = "person"


def _from_file(asset: Asset) -> None:
    if asset.declared_by == CONFIG:
        raise DeviceError(409, "this device is managed in the configuration file")


def state(asset: Asset) -> dict[str, Any]:
    found = {k: getattr(asset, k) for k in AUDITED}
    return {k: list(v) if isinstance(v, list) else v for k, v in found.items()}


async def _set_names(
    s: AsyncSession, asset: Asset, other_names: Sequence[str], serves: Sequence[str]
) -> None:
    """The names a person gave a device (:mod:`teufelsberg.machines`). A name is one
    device's: a second one that claims it is a conflict."""
    own = {n for n in (asset.ip, asset.hostname) if n}
    names = [n for n in other_names if n not in own]
    if names:
        rows = await s.scalars(
            select(Asset).where(Asset.site_id == asset.site_id, Asset.declared_at.is_not(None))
        )
        for other in rows:
            if other is not asset and {other.ip, *(other.other_names or [])} & set(names):
                raise DeviceError(409, "another device has one of these other_names")
    asset.other_names = names
    asset.serves = list(serves)


def _internal(site: SiteSettings | None, ip: str | None) -> None:
    if ip is None:
        return
    address = ipaddress.ip_address(ip)
    if site is None or not any(address in n for n in site.internal_networks):
        raise DeviceError(422, "ip: the address must be inside your internal networks")


async def _holder(s: AsyncSession, site_id: str, column: Any, value: str | None) -> Asset | None:
    if value is None:
        return None
    rows = await s.scalars(
        select(Asset).where(Asset.site_id == site_id, column == value).order_by(Asset.first_seen_at)
    )
    return rows.first()


async def _take_address(s: AsyncSession, asset: Asset, ip: str | None) -> None:
    """Give ``ip`` to ``asset``. A device known only by that address (discovered, no MAC)
    is the same device and merges into it; any other device holding it is a conflict."""
    if ip is None or asset.ip == ip:
        asset.ip = ip
        return
    for other in await _by_ip(s, asset.site_id, ip):
        if other is asset:
            continue
        if other.mac is None and other.declared_at is None:
            asset.first_seen_at = min(asset.first_seen_at, other.first_seen_at)
            asset.last_seen_at = max(asset.last_seen_at, other.last_seen_at)
            asset.seen_via = sorted({*(asset.seen_via or []), *(other.seen_via or [])})
            asset.criticality_override = asset.criticality_override or other.criticality_override
            asset.hostname = asset.hostname or other.hostname
            await s.delete(other)
        else:
            raise DeviceError(409, "another device has this address")
    asset.ip = ip


async def declare(
    s: AsyncSession,
    site_id: str,
    site: SiteSettings | None,
    device: DeviceIn,
    now: datetime,
    by: str = PERSON,
) -> tuple[Asset, dict[str, Any] | None]:
    """Declare a device; one already known by its MAC or address becomes the declared
    one (same id, same history). Returns the device and its state before, if any. The
    configuration file takes over what a person declared; a person cannot take over
    what the file declares."""
    _internal(site, device.ip)
    asset = await _holder(s, site_id, Asset.mac, device.mac)
    if asset is None:
        candidate = await _holder(s, site_id, Asset.ip, device.ip)
        if candidate is not None and (candidate.mac is None or device.mac is None):
            asset = candidate
    if asset is not None and by == PERSON:
        _from_file(asset)
    before = state(asset) if asset is not None else None
    if asset is None:
        asset = Asset(site_id=site_id, seen_via=[], first_seen_at=now, last_seen_at=now)
        s.add(asset)
    if device.mac is not None:
        asset.mac = device.mac
    await _take_address(s, asset, device.ip if device.ip is not None else asset.ip)
    asset.hostname = device.hostname if device.hostname is not None else asset.hostname
    asset.name = device.name
    asset.exposed = device.exposed
    if device.criticality is not None or by == CONFIG:
        asset.criticality_override = device.criticality  # the file decides, None included
    await _set_names(s, asset, device.other_names, device.serves)
    asset.declared_at = asset.declared_at or now
    asset.declared_by = by
    await s.flush()
    return asset, before


async def change(
    s: AsyncSession, asset: Asset, site: SiteSettings | None, patch: DevicePatch, now: datetime
) -> dict[str, Any]:
    """Change what a person said about a device; naming a discovered one declares it."""
    _from_file(asset)
    sent = patch.model_fields_set
    before = state(asset)
    if "name" in sent and patch.name is None:
        raise DeviceError(422, "name: a declared device needs a name")
    if "ip" in sent:
        _internal(site, patch.ip)
    ip = patch.ip if "ip" in sent else asset.ip
    mac = patch.mac if "mac" in sent else asset.mac
    hostname = patch.hostname if "hostname" in sent else asset.hostname
    if ip is None and mac is None and hostname is None:
        raise DeviceError(422, "give an address, a host name or a MAC")
    if "mac" in sent and mac is not None and mac != asset.mac:
        other = await _holder(s, asset.site_id, Asset.mac, mac)
        if other is not None and other is not asset:
            raise DeviceError(409, "another device has this MAC address")
    if (
        "name" in sent
        or asset.declared_at is not None
        or {"ip", "mac", "hostname", "exposed", "other_names", "serves"} & sent
    ):
        if patch.name is None and asset.name is None:
            raise DeviceError(422, "name: a declared device needs a name")
        asset.declared_at = asset.declared_at or now
        asset.declared_by = PERSON
    if "name" in sent:
        asset.name = patch.name
    if "exposed" in sent and patch.exposed is not None:
        asset.exposed = patch.exposed
    asset.mac = mac
    asset.hostname = hostname
    await _take_address(s, asset, ip)
    if {"other_names", "serves"} & sent:
        await _set_names(
            s,
            asset,
            patch.other_names or [] if "other_names" in sent else asset.other_names or [],
            patch.serves or [] if "serves" in sent else asset.serves or [],
        )
    await s.flush()
    return before


async def remove(
    s: AsyncSession, asset: Asset, seen_since: datetime, by: str = PERSON
) -> str | None:
    """Take back a declaration. A device a source named since ``seen_since`` stays as
    discovered (returns ``"discovered"``); otherwise it is deleted (returns None)."""
    if asset.declared_at is None:
        raise DeviceError(409, "only a device you declared can be removed")
    if by == PERSON:
        _from_file(asset)
    if asset.seen_via and asset.last_seen_at >= seen_since:
        asset.declared_at = None
        asset.declared_by = None
        asset.name = None
        asset.exposed = False
        asset.other_names, asset.serves = [], []
        await s.flush()
        return "discovered"
    await s.delete(asset)
    await s.flush()
    return None


async def sync_devices(
    sessionmaker: async_sessionmaker[AsyncSession],
    writer: EvidenceWriter,
    settings: Settings,
    site_ids: dict[str, str],
    seen_since: datetime,
    now: datetime | None = None,
) -> dict[str, list[str]]:
    """Make the devices the configuration file declares (``sites[].devices``) match it:
    declare the new ones, change the ones it changed, take back the ones it no longer
    names. A device the database cannot give its address or MAC (another device holds
    them) is left out and named in the result, by site name: the start goes on.
    Audited as the configuration (ADR 0053)."""
    now = now or datetime.now(UTC)
    conflicts: dict[str, list[str]] = {}
    changes: list[tuple[str, str, str, dict[str, Any]]] = []  # site, action, asset, details
    async with sessionmaker.begin() as s:
        for site in settings.sites:
            site_id = site_ids[site.name]
            rows = await s.scalars(
                select(Asset).where(Asset.site_id == site_id, Asset.declared_by == CONFIG)
            )
            existing = {(r.name or "").casefold(): r for r in rows}
            for device in site.devices:
                row = existing.pop(device.name.casefold(), None)
                known = row is not None  # the file declared it already
                try:
                    async with s.begin_nested():
                        if row is None:
                            row, before = await declare(s, site_id, site, device, now, by=CONFIG)
                        else:
                            before = state(row)
                            if device.mac is not None and device.mac != row.mac:
                                other = await _holder(s, site_id, Asset.mac, device.mac)
                                if other is not None and other is not row:
                                    raise DeviceError(409, "another device has this MAC")
                                row.mac = device.mac
                            await _take_address(s, row, device.ip or row.ip)
                            row.hostname = device.hostname or row.hostname
                            row.name = device.name
                            row.exposed = device.exposed
                            row.criticality_override = device.criticality
                            await _set_names(s, row, device.other_names, device.serves)
                            await s.flush()
                except DeviceError:
                    conflicts.setdefault(site.name, []).append(device.name)
                    continue
                after = state(row)
                if not known:
                    changes.append((site_id, "asset.declared", row.id, {"to": after}))
                elif before is not None and before != after:
                    changed = {k: v for k, v in after.items() if before.get(k) != v}
                    changes.append((site_id, "asset.changed", row.id, {"to": changed}))
            for row in existing.values():
                asset_id = row.id
                now_is = await remove(s, row, seen_since, by=CONFIG)
                changes.append((site_id, "asset.removed", asset_id, {"now": now_is or "deleted"}))
    for site_id, action, asset_id, details in changes:
        if "to" in details:
            details = {"to": evidence(details["to"])}
        await writer.append_audit(
            chain_id=site_id,
            site_id=site_id,
            actor_type="system",
            actor_id="config",
            action=action,
            subject=f"asset:{asset_id}",
            details=details,
        )
    for site_name, names in conflicts.items():
        log.warning("devices_not_declared", site=site_name, devices=len(names))
    return conflicts


def evidence(values: dict[str, Any]) -> dict[str, Any]:
    """A device's state for the audit: names, addresses, host names and MACs as tokens."""
    kinds = {"name": "note", "ip": "ip", "hostname": "hostname", "mac": "note"}
    out: dict[str, Any] = {
        k: PII(kinds[k], v) if k in kinds and isinstance(v, str) else v  # type: ignore[arg-type]
        for k, v in values.items()
    }
    for k in ("other_names", "serves"):
        if values.get(k):
            out[k] = [PII("hostname" if _address(n) is None else "ip", n) for n in values[k]]
    return out


def sort_key(item: dict[str, Any]) -> tuple[Any, ...]:
    ip = _address(item["ip"])
    return (item["site"] or "", ip is None, ip.version if ip else 0, int(ip) if ip else 0)
