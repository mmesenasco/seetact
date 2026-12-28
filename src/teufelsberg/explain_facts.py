# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""What seetact already knows about the CVE an event names (ADR 0055, step 2).

Read from data seetact keeps anyway: the KEV catalogue the ``kev`` feed holds in
memory, the KEV and EUVD matches of the site's inventory, and EPSS scores. Each piece
is gathered on its own and may be missing: a feed that is not configured or has not
read its catalogue yet, a query that fails. A missing piece is "unknown", never "no":
the explanation then claims nothing about it. Nothing here raises.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from typing import Any, Literal

from sqlalchemy import func, select

from teufelsberg.db.models import EpssScore, EuvdMatch, InventoryItem, KevMatch

log = logging.getLogger(__name__)

CVE_ID = re.compile(r"CVE-\d{4}-\d{4,7}")
MAX_AFFECTED = 5


@dataclass(frozen=True)
class CveFacts:
    cve: str
    # "listed": in the KEV catalogue; "absent": the catalogue is loaded and does not
    # list it; "unknown": no catalogue to ask (no kev source, or not read yet)
    kev: Literal["listed", "absent", "unknown"]
    kev_name: str | None
    kev_product: str | None
    ransomware: bool
    affected: list[str]  # inventory items matched to this CVE: "vendor product version"
    inventory_size: int | None  # None: could not be counted
    epss: float | None  # 0..1, the highest score seen for it on this site


def _kev(runtime: Any, site_id: str, cve: str) -> tuple[str, str | None, str | None, bool]:
    from teufelsberg.feeds.kev import KevFeed

    for src in getattr(runtime, "sources", {}).values():
        plugin = getattr(src, "plugin", None)
        if getattr(src, "site_id", None) != site_id or not isinstance(plugin, KevFeed):
            continue
        catalogue = plugin.loaded_catalogue()
        if catalogue is None:
            continue
        for entry in catalogue.entries:
            if entry.cve == cve:
                return "listed", entry.name, f"{entry.vendor} {entry.product}", entry.ransomware
        return "absent", None, None, False
    return "unknown", None, None, False


def kev_status(runtime: Any, site_id: str, cve: str) -> str:
    """``listed``, ``absent`` or ``unknown`` (no KEV feed, or no catalogue read yet)."""
    return _kev(runtime, site_id, cve)[0]


async def _inventory(runtime: Any, site_id: str, cve: str) -> tuple[list[str], int]:
    async with runtime.sessionmaker() as s:
        size = int(
            await s.scalar(
                select(func.count())
                .select_from(InventoryItem)
                .where(InventoryItem.site_id == site_id)
            )
            or 0
        )
        items: dict[str, str] = {}
        for match in (KevMatch, EuvdMatch):
            rows = (
                await s.execute(
                    select(InventoryItem)
                    .join(match, match.inventory_item_id == InventoryItem.id)
                    .where(match.site_id == site_id, match.cve_id == cve)
                    .limit(MAX_AFFECTED)
                )
            ).scalars()
            for item in rows:
                label = " ".join(p for p in (item.vendor, item.product, item.version or "") if p)
                items[item.id] = label
    return sorted(items.values())[:MAX_AFFECTED], size


async def _epss(runtime: Any, site_id: str, cve: str) -> float | None:
    async with runtime.sessionmaker() as s:
        value = await s.scalar(
            select(func.max(EpssScore.epss)).where(
                EpssScore.site_id == site_id, EpssScore.cve_id == cve
            )
        )
    return float(value) if value is not None else None


async def cve_facts(runtime: Any, site_id: str, cve: Any) -> CveFacts | None:
    """What seetact knows about ``cve`` for this site; None for a malformed CVE."""
    if not isinstance(cve, str) or not CVE_ID.fullmatch(cve):
        return None
    try:
        kev, name, product, ransomware = _kev(runtime, site_id, cve)
    except Exception:
        log.warning("explain_facts_failed", extra={"part": "kev"})
        kev, name, product, ransomware = "unknown", None, None, False
    affected: list[str] = []
    size: int | None = None
    try:
        affected, size = await _inventory(runtime, site_id, cve)
    except Exception:
        log.warning("explain_facts_failed", extra={"part": "inventory"})
    epss: float | None = None
    try:
        epss = await _epss(runtime, site_id, cve)
    except Exception:
        log.warning("explain_facts_failed", extra={"part": "epss"})
    return CveFacts(
        cve=cve,
        kev=kev,  # type: ignore[arg-type]
        kev_name=name,
        kev_product=product,
        ransomware=ransomware,
        affected=affected,
        inventory_size=size,
        epss=epss,
    )
