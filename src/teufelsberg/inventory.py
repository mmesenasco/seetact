# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Inventory: products declared per site in the YAML, synced at
startup like sources, for KEV matching.

The YAML is authoritative for its own items (origin ``config``); a CSV import adds
items of origin ``import`` next to them and never overrides them (ADR 0035). Each
change is audited on the site's chain; an item removed from the file is deleted
together with its KEV, CSAF and EUVD matches and EPSS scores (data-model.md: matches
live while the item exists). Declared addresses and hostnames are personal data:
in the evidence they are vault tokens.
"""

from __future__ import annotations

import csv
import io
import re
from dataclasses import dataclass, field
from typing import Any

from pydantic import ValidationError
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from teufelsberg.config import InventoryItemSettings, Settings
from teufelsberg.db.models import CsafMatch, EpssScore, EuvdMatch, InventoryItem, KevMatch
from teufelsberg.evidence.writer import EvidenceWriter
from teufelsberg.i18n import _
from teufelsberg.vault import PII


def _aliases(cfg: InventoryItemSettings) -> list[dict[str, str]]:
    return [{"vendor": a.vendor, "product": a.product} for a in cfg.aliases]


def describe(item: InventoryItem) -> dict[str, Any]:
    return {
        "vendor": item.vendor,
        "product": item.product,
        "version": item.version,
        "aliases": list(item.aliases or []),
        "exposed": item.exposed,
        "addresses": list(item.addresses or []),
        "hostnames": list(item.hostnames or []),
        "cpes": list(item.cpes or []),
        "purls": list(item.purls or []),
        "origin": item.origin,
        "source_id": item.source_id,
    }


def audited(item: InventoryItem) -> dict[str, Any]:
    """``describe`` for the evidence: addresses and hostnames become vault tokens."""
    return {
        **describe(item),
        "addresses": [PII("ip", a) for a in item.addresses or []],
        "hostnames": [PII("hostname", h) for h in item.hostnames or []],
    }


def _state(item: InventoryItem) -> tuple[Any, ...]:
    return (
        item.version,
        list(item.aliases or []),
        item.exposed,
        list(item.addresses or []),
        list(item.hostnames or []),
        list(item.cpes or []),
        list(item.purls or []),
    )


def _wanted(cfg: InventoryItemSettings) -> tuple[Any, ...]:
    addresses, hostnames = cfg.bindings()
    return (
        cfg.version,
        _aliases(cfg),
        cfg.exposed,
        addresses,
        hostnames,
        list(cfg.cpes),
        list(cfg.purls),
    )


def apply(row: InventoryItem, cfg: InventoryItemSettings) -> None:
    row.version = cfg.version
    row.aliases = _aliases(cfg)
    row.exposed = cfg.exposed
    row.addresses, row.hostnames = cfg.bindings()
    row.cpes = list(cfg.cpes)
    row.purls = list(cfg.purls)


async def _forget_matches(s: AsyncSession, row: InventoryItem) -> None:
    await s.execute(delete(KevMatch).where(KevMatch.inventory_item_id == row.id))
    await s.execute(delete(CsafMatch).where(CsafMatch.inventory_item_id == row.id))
    await s.execute(delete(EpssScore).where(EpssScore.inventory_item_id == row.id))
    await s.execute(delete(EuvdMatch).where(EuvdMatch.inventory_item_id == row.id))


async def remove_item(s: AsyncSession, row: InventoryItem) -> None:
    """Delete an item with what hangs on it (matches and scores)."""
    await _forget_matches(s, row)
    await s.delete(row)


# --- products added and changed by a person (inventory in the GUI) --------------------------

# a person may change a product reported by a source (ADR 0061): it becomes theirs
EDITABLE_ORIGINS = frozenset({"manual", "import", "source"})
REMOVABLE_ORIGINS = frozenset({"manual", "import"})


class InventoryError(Exception):
    def __init__(self, status: int, message: str, **extra: Any) -> None:
        super().__init__(message)
        self.status = status
        self.extra = extra


def _identity(item: InventoryItem) -> tuple[Any, ...]:
    return (
        item.vendor,
        item.product,
        item.version,
        list(item.aliases or []),
        list(item.cpes or []),
        list(item.purls or []),
    )


async def _taken(
    s: AsyncSession, site_id: str, cfg: InventoryItemSettings, own: str | None
) -> bool:
    """Whether another product of the site has this name. One a source reports about
    itself does not count: a person declaring it takes its place (ADR 0061)."""
    rows = (
        await s.scalars(
            select(InventoryItem).where(
                InventoryItem.site_id == site_id,
                InventoryItem.vendor == cfg.vendor,
                InventoryItem.product == cfg.product,
            )
        )
    ).all()
    for row in rows:
        if row.id == own:
            continue
        if row.origin == "source":
            await remove_item(s, row)
            continue
        return True
    return False


async def create_item(
    sessionmaker: async_sessionmaker[AsyncSession],
    writer: EvidenceWriter,
    site_id: str,
    cfg: InventoryItemSettings,
    user_id: str,
) -> InventoryItem:
    """A product declared by a person (origin ``manual``)."""
    async with sessionmaker.begin() as s:
        if await _taken(s, site_id, cfg, None):
            raise InventoryError(409, "this product is already in the inventory of the site")
        row = InventoryItem(
            site_id=site_id, vendor=cfg.vendor, product=cfg.product, origin="manual"
        )
        apply(row, cfg)
        s.add(row)
        await s.flush()
        details = {"id": row.id, **audited(row)}
    await writer.append_audit(
        chain_id=site_id,
        site_id=site_id,
        actor_type="user",
        actor_id=user_id,
        action="inventory.added",
        subject=f"inventory:{row.id}",
        details=details,
    )
    return row


async def update_item(
    sessionmaker: async_sessionmaker[AsyncSession],
    writer: EvidenceWriter,
    item_id: str,
    patch: dict[str, Any],
    user_id: str,
    if_match: str | None = None,
) -> InventoryItem:
    """Change a product added here or imported. A new name, alias or version starts
    the matching again: the old matches go and the next evaluation is a baseline (one
    summary event), as for a new product."""
    async with sessionmaker.begin() as s:
        row = await s.get(InventoryItem, item_id)
        if row is None:
            raise InventoryError(404, "inventory item not found")
        if row.origin not in EDITABLE_ORIGINS:
            raise InventoryError(409, "this product is declared in the configuration file")
        if if_match is not None:
            wanted = if_match.strip().removeprefix("W/").strip('"')
            if wanted != str(row.revision):
                raise InventoryError(
                    412, "the product changed since it was read", revision=row.revision
                )
        current = {k: v for k, v in describe(row).items() if k not in ("origin", "source_id")}
        try:
            cfg = InventoryItemSettings.model_validate({**current, **patch})
        except ValidationError as exc:
            raise InventoryError(422, first_error(exc)) from None
        if await _taken(s, row.site_id, cfg, row.id):
            raise InventoryError(409, "another product of the site has this name")
        before = audited(row)
        identity = _identity(row)
        old_state = (row.vendor, row.product, *_state(row))
        row.vendor, row.product = cfg.vendor, cfg.product
        apply(row, cfg)
        if row.origin == "source":  # a person changed it: theirs from now on (ADR 0061)
            row.origin, row.source_id = "manual", None
        elif (row.vendor, row.product, *_state(row)) == old_state:
            return row
        rebaselined = _identity(row) != identity
        if rebaselined:
            await _forget_matches(s, row)
            row.kev_evaluated_at = row.csaf_evaluated_at = row.euvd_evaluated_at = None
        row.revision += 1
        site_id = row.site_id
        details = {"id": row.id, "from": before, "to": audited(row), "rebaselined": rebaselined}
    await writer.append_audit(
        chain_id=site_id,
        site_id=site_id,
        actor_type="user",
        actor_id=user_id,
        action="inventory.updated",
        subject=f"inventory:{item_id}",
        details=details,
    )
    return row


def first_error(exc: ValidationError) -> str:
    err = exc.errors(include_input=False, include_url=False)[0]
    where = ".".join(str(p) for p in err["loc"])
    msg = str(err["msg"]).removeprefix("Value error, ")
    return f"{where}: {msg}" if where else msg


async def sync_inventory(
    sessionmaker: async_sessionmaker[AsyncSession],
    writer: EvidenceWriter,
    settings: Settings,
    site_ids: dict[str, str],
) -> None:
    changes: list[tuple[str, str, dict[str, Any]]] = []  # (site_id, action, details)
    async with sessionmaker.begin() as s:
        for site in settings.sites:
            site_id = site_ids[site.name]
            rows = (
                (
                    await s.execute(
                        select(InventoryItem).where(
                            InventoryItem.site_id == site_id, InventoryItem.origin == "config"
                        )
                    )
                )
                .scalars()
                .all()
            )
            existing = {(r.vendor, r.product): r for r in rows}
            wanted = {(c.vendor, c.product): c for c in site.inventory}
            for key, cfg in wanted.items():
                row = existing.get(key)
                if row is None:
                    # The YAML wins over an imported item of the same name.
                    imported = (
                        await s.execute(
                            select(InventoryItem).where(
                                InventoryItem.site_id == site_id,
                                InventoryItem.vendor == cfg.vendor,
                                InventoryItem.product == cfg.product,
                            )
                        )
                    ).scalar_one_or_none()
                    if imported is not None:
                        before = audited(imported)
                        imported.origin = "config"
                        apply(imported, cfg)
                        changes.append(
                            (
                                site_id,
                                "inventory.updated",
                                {"id": imported.id, "from": before, "to": audited(imported)},
                            )
                        )
                        continue
                    row = InventoryItem(
                        site_id=site_id, vendor=cfg.vendor, product=cfg.product, origin="config"
                    )
                    apply(row, cfg)
                    s.add(row)
                    await s.flush()
                    changes.append((site_id, "inventory.added", {"id": row.id, **audited(row)}))
                elif _state(row) != _wanted(cfg):
                    before = audited(row)
                    apply(row, cfg)
                    changes.append(
                        (
                            site_id,
                            "inventory.updated",
                            {"id": row.id, "from": before, "to": audited(row)},
                        )
                    )
            for key, row in existing.items():
                if key not in wanted:
                    details = {"id": row.id, **audited(row)}
                    await remove_item(s, row)
                    changes.append((site_id, "inventory.removed", details))
    for site_id, action, details in changes:
        await writer.append_audit(
            chain_id=site_id,
            site_id=site_id,
            actor_type="system",
            actor_id="config",
            action=action,
            subject=f"inventory:{details['id']}",
            details=details,
        )


# --- CSV import (ADR 0035) ------------------------------------------------------------------

MAX_CSV_BYTES = 256 * 1024
MAX_CSV_ROWS = 1000
CSV_COLUMNS = (
    "vendor",
    "product",
    "version",
    "exposed",
    "addresses",
    "hostnames",
    "cpes",
    "purls",
)
_TRUE = frozenset({"true", "yes", "y", "1", "x"})
_FALSE = frozenset({"false", "no", "n", "0", ""})
_LIST_SPLIT = re.compile(r"[;\s]+")


class CsvImportError(ValueError):
    """The file is refused as a whole; ``problems`` are sentences for the person."""

    def __init__(self, problems: list[str]) -> None:
        super().__init__("; ".join(problems))
        self.problems = problems


@dataclass
class ImportResult:
    added: int = 0
    updated: int = 0
    unchanged: int = 0
    # Products the YAML declares: the file never overrides them.
    skipped: list[dict[str, Any]] = field(default_factory=list)

    def public(self) -> dict[str, Any]:
        return dict(self.__dict__)


def _row(line: int, raw: dict[str, str | None]) -> InventoryItemSettings:
    values = {k: (v or "").strip() for k, v in raw.items() if k in CSV_COLUMNS}
    exposed = values.get("exposed", "").lower()
    if exposed not in _TRUE | _FALSE:
        raise CsvImportError([_("Line {line}: exposed must be yes or no.").format(line=line)])
    doc: dict[str, Any] = {
        "vendor": values.get("vendor", ""),
        "product": values.get("product", ""),
        "exposed": exposed in _TRUE,
        "addresses": [a for a in _LIST_SPLIT.split(values.get("addresses", "")) if a],
        "hostnames": [h for h in _LIST_SPLIT.split(values.get("hostnames", "")) if h],
        "cpes": [c for c in _LIST_SPLIT.split(values.get("cpes", "")) if c],
        "purls": [c for c in _LIST_SPLIT.split(values.get("purls", "")) if c],
    }
    if values.get("version"):
        doc["version"] = values["version"]
    try:
        return InventoryItemSettings.model_validate(doc)
    except ValidationError as exc:
        column = str(exc.errors()[0]["loc"][0]) if exc.errors() else "?"
        raise CsvImportError(
            [_("Line {line}: the {column} value is not valid.").format(line=line, column=column)]
        ) from None


def parse_csv(data: bytes) -> list[InventoryItemSettings]:
    """Products from a CSV file with a header row (vendor and product required).

    Lists (addresses, hostnames) are separated by spaces or semicolons. The file is
    accepted whole or refused with every problem found."""
    if len(data) > MAX_CSV_BYTES:
        raise CsvImportError([_("The file is larger than 256 KiB.")])
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise CsvImportError([_("The file is not UTF-8 text.")]) from None
    reader = csv.DictReader(io.StringIO(text, newline=""))
    header = [(h or "").strip().lower() for h in reader.fieldnames or []]
    if "vendor" not in header or "product" not in header:
        raise CsvImportError([_("The first row must name the columns, with vendor and product.")])
    unknown = sorted(set(header) - set(CSV_COLUMNS))
    if unknown:
        raise CsvImportError(
            [_("Unknown columns: {columns}.").format(columns=", ".join(unknown)[:200])]
        )
    reader.fieldnames = header
    items: list[InventoryItemSettings] = []
    problems: list[str] = []
    seen: set[tuple[str, str]] = set()
    try:
        for raw in reader:
            if not any((v or "").strip() for k, v in raw.items() if k is not None):
                continue
            if None in raw:
                problems.append(
                    _("Line {line}: more values than columns.").format(line=reader.line_num)
                )
                continue
            if len(items) >= MAX_CSV_ROWS:
                raise CsvImportError([_("The file has more than 1000 products.")])
            try:
                item = _row(reader.line_num, raw)
            except CsvImportError as exc:
                problems.extend(exc.problems)
                continue
            key = (item.vendor, item.product)
            if key in seen:
                problems.append(
                    _("Line {line}: this product is listed twice.").format(line=reader.line_num)
                )
                continue
            seen.add(key)
            items.append(item)
    except csv.Error:
        problems.append(_("The file is not valid CSV."))
    if problems:
        raise CsvImportError(problems[:20])
    return items


async def import_items(
    sessionmaker: async_sessionmaker[AsyncSession],
    writer: EvidenceWriter,
    site_id: str,
    items: list[InventoryItemSettings],
    user_id: str,
) -> ImportResult:
    """Add or update imported products; never touch the YAML ones."""
    result = ImportResult()
    changes: list[tuple[str, dict[str, Any]]] = []
    async with sessionmaker.begin() as s:
        rows = (
            (await s.execute(select(InventoryItem).where(InventoryItem.site_id == site_id)))
            .scalars()
            .all()
        )
        existing = {(r.vendor, r.product): r for r in rows}
        for cfg in items:
            row = existing.get((cfg.vendor, cfg.product))
            if row is not None and row.origin == "config":
                result.skipped.append({"vendor": cfg.vendor, "product": cfg.product})
            elif row is None:
                row = InventoryItem(
                    site_id=site_id, vendor=cfg.vendor, product=cfg.product, origin="import"
                )
                apply(row, cfg)
                s.add(row)
                await s.flush()
                result.added += 1
                changes.append(("inventory.added", {"id": row.id, **audited(row)}))
            elif _state(row) != _wanted(cfg):
                before = audited(row)
                apply(row, cfg)
                result.updated += 1
                changes.append(
                    ("inventory.updated", {"id": row.id, "from": before, "to": audited(row)})
                )
            else:
                result.unchanged += 1
    for action, details in changes:
        await writer.append_audit(
            chain_id=site_id,
            site_id=site_id,
            actor_type="user",
            actor_id=user_id,
            action=action,
            subject=f"inventory:{details['id']}",
            details=details,
        )
    return result
