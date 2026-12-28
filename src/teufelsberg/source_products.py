# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Products a source reports about itself (ADR 0061).

A device plugin (a firewall, a hypervisor, a backup server) declares the product its
senders run, as the vulnerability catalogues name it. For each active source of such a
plugin whose senders include single addresses, the inventory keeps one item with origin
``source``. The item has that product, no version, and those addresses, so KEV, EUVD
and CSAF are matched to the device without anyone declaring it. The item follows the
source: new senders are added, removed ones dropped, and a retired or disabled source
takes its item with it.

A person always wins. When the site already has the same product from a person, the
configuration file or an import, no item is kept for the source. A person who changes
the item takes it over (it becomes ``manual``).
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

import structlog
from sqlalchemy import select

from teufelsberg.db.models import InventoryItem
from teufelsberg.inventory import audited, remove_item

if TYPE_CHECKING:
    from teufelsberg.ingest.sources import SourceRuntime
    from teufelsberg.runtime import Runtime

log = structlog.get_logger(__name__)

ORIGIN = "source"
MAX_ADDRESSES = 16


@dataclass(frozen=True)
class Wanted:
    site_id: str
    source_id: str
    source: str
    vendor: str
    product: str
    addresses: tuple[str, ...]


def single_addresses(networks: Iterable[Any]) -> tuple[str, ...]:
    """The senders that are one host (/32 or /128): a range names no device, nor does a
    loopback, unspecified or multicast address (as for observations, ADR 0035)."""
    out = []
    for net in networks:
        n = ipaddress.ip_network(str(net), strict=False)
        ip = n.network_address
        if n.num_addresses == 1 and not (ip.is_loopback or ip.is_unspecified or ip.is_multicast):
            out.append(ip.compressed)
    return tuple(sorted(set(out)))[:MAX_ADDRESSES]


def wanted(sources: Iterable[SourceRuntime]) -> dict[str, Wanted]:
    """By source id: what each active device source reports."""
    out: dict[str, Wanted] = {}
    for src in sources:
        product = src.plugin.device_product
        senders = getattr(src.cfg, "senders", None)
        if product is None or senders is None:
            continue
        addresses = single_addresses(senders.addresses)
        if not addresses:
            continue
        out[src.id] = Wanted(src.site_id, src.id, src.name, product[0], product[1], addresses)
    return out


def _same(a: str, b: str) -> bool:
    return a.strip().casefold() == b.strip().casefold()


async def sync(runtime: Runtime) -> int:
    """Bring the ``source`` items in step with the active sources; the number of items
    added, changed or removed. Run at start and then periodically."""
    async with runtime.source_products_lock:
        return await _sync(runtime)


async def _sync(runtime: Runtime) -> int:
    want = wanted(runtime.registry.sources.values())
    changes: list[tuple[str, str, dict[str, Any]]] = []  # (site_id, action, details)
    touched: set[str] = set()
    async with runtime.sessionmaker.begin() as s:
        rows = list(await s.scalars(select(InventoryItem)))
        mine = {r.source_id: r for r in rows if r.origin == ORIGIN and r.source_id}
        others = [r for r in rows if r.origin != ORIGIN]
        for source_id, row in list(mine.items()):
            w = want.get(source_id)
            person = w is not None and any(
                o.site_id == w.site_id and _same(o.vendor, w.vendor) and _same(o.product, w.product)
                for o in others
            )
            if w is None or person:
                details = {"id": row.id, **audited(row), "reason": "person" if person else "source"}
                await remove_item(s, row)
                changes.append((row.site_id, "inventory.removed", details))
                touched.add(row.site_id)
                del mine[source_id]
            elif list(row.addresses or []) != list(w.addresses):
                before = audited(row)
                row.addresses = list(w.addresses)
                row.revision += 1
                changes.append(
                    (
                        row.site_id,
                        "inventory.updated",
                        {"id": row.id, "from": before, "to": audited(row)},
                    )
                )
                touched.add(row.site_id)
        for source_id, w in want.items():
            if source_id in mine:
                continue
            if any(
                o.site_id == w.site_id and _same(o.vendor, w.vendor) and _same(o.product, w.product)
                for o in others
            ):
                continue  # a person, the configuration file or an import has it
            row = InventoryItem(
                site_id=w.site_id,
                vendor=w.vendor,
                product=w.product,
                version=None,
                origin=ORIGIN,
                source_id=source_id,
                addresses=list(w.addresses),
                exposed=False,
            )
            s.add(row)
            await s.flush()
            changes.append(
                (w.site_id, "inventory.added", {"id": row.id, **audited(row), "source": w.source})
            )
            touched.add(w.site_id)
    for site_id, action, details in changes:
        await runtime.writer.append_audit(
            chain_id=site_id,
            site_id=site_id,
            actor_type="system",
            actor_id="source_products",
            action=action,
            subject=f"inventory:{details['id']}",
            details=details,
        )
    for site_id in touched:
        runtime.plugin_host.inventory_changed(site_id)
    if changes:
        log.info("source_products", changes=len(changes))
    return len(changes)
