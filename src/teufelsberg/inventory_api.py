# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Inventory API (ADR 0035, ADR 0053): assets, declared devices, criticality
overrides and the CSV import.

``GET /api/v1/assets`` and ``GET /api/v1/assets/{id}`` need ``read``; declaring,
changing or removing a device, changing a criticality, importing products and
removing an imported one need ``admin``
(ADR 0015) and are audited on the site's chain. Addresses, MAC addresses and
hostnames are returned in clear while retention keeps them, like event actors;
the evidence holds the asset id and vault tokens only (ADR 0012).
"""

from __future__ import annotations

import ipaddress
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import or_, select

from teufelsberg import machines
from teufelsberg.assets import (
    CONFIG,
    CRITICALITIES,
    ZONES,
    Criticality,
    DeviceError,
    DeviceIn,
    DevicePatch,
    declare,
    evidence,
    remove,
    sort_key,
    state,
    view,
)
from teufelsberg.assets import change as change_device
from teufelsberg.auth.scopes import Principal, require_scope
from teufelsberg.auth.sites import ensure_site, site_id_for, visible_site_ids
from teufelsberg.config import InventoryItemSettings, ProductName, normalise_name
from teufelsberg.db.models import (
    Asset,
    CsafAdvisory,
    CsafMatch,
    EuvdMatch,
    Event,
    InventoryItem,
    KevMatch,
    NamePairRefused,
    Source,
)
from teufelsberg.feeds import names as catalogue_names
from teufelsberg.feeds import nvd as nvd_lookup
from teufelsberg.feeds.http import FeedError
from teufelsberg.inventory import (
    MAX_CSV_BYTES,
    REMOVABLE_ORIGINS,
    CsvImportError,
    InventoryError,
    audited,
    create_item,
    describe,
    import_items,
    parse_csv,
    remove_item,
    update_item,
)
from teufelsberg.retention import Cutoffs
from teufelsberg.runtime import Runtime, get_runtime
from teufelsberg.vault import PII

router = APIRouter(prefix="/api/v1")
ReadP = Annotated[Principal, Depends(require_scope("read"))]
# an admin of the record's site; each handler checks it (ADR 0062, point 3)
AdminP = Annotated[Principal, Depends(require_scope("admin", any_site=True))]
OperateP = Annotated[Principal, Depends(require_scope("operate"))]

MAX_ASSETS = 5000
ASSET_EVENTS = 20


def _site_names(runtime: Runtime) -> dict[str, str]:
    return {v: k for k, v in runtime.site_ids.items()}


def _site_id(runtime: Runtime, site: str | None) -> str | None:
    if site is None:
        return None
    if site not in runtime.site_ids:
        raise HTTPException(404, "site not found")
    return runtime.site_ids[site]


async def asset_views(
    runtime: Runtime, site: str | None = None, *, within: set[str] | None = None
) -> list[dict[str, Any]]:
    """The assets of one site, or of the sites ``within`` (ADR 0062), or of all."""
    names = _site_names(runtime)
    settings = {s.name: s for s in runtime.settings.sites}
    site_id = _site_id(runtime, site)
    q = select(Asset).order_by(Asset.last_seen_at.desc()).limit(MAX_ASSETS)
    iq = select(InventoryItem)
    if site_id is not None:
        q = q.where(Asset.site_id == site_id)
        iq = iq.where(InventoryItem.site_id == site_id)
    elif within is not None:
        q = q.where(Asset.site_id.in_(within))
        iq = iq.where(InventoryItem.site_id.in_(within))
    async with runtime.sessionmaker() as s:
        assets = (await s.scalars(q)).all()
        items = (await s.scalars(iq)).all()
    by_site: dict[str, list[InventoryItem]] = {}
    for item in items:
        by_site.setdefault(item.site_id, []).append(item)
    out = []
    for a in assets:
        name = names.get(a.site_id)
        out.append(view(a, by_site.get(a.site_id, []), settings.get(name or ""), name, runtime.oui))
    return sorted(out, key=sort_key)


@router.get("/assets")
async def list_assets(
    request: Request,
    p: ReadP,
    site: str | None = None,
    zone: str | None = Query(default=None, max_length=20),
    criticality: str | None = Query(default=None, max_length=20),
    unclassified: bool | None = None,
    q: str | None = Query(default=None, max_length=100),
) -> dict[str, Any]:
    """Devices on internal networks (ADR 0035), with zone, precision and criticality."""
    runtime = get_runtime(request)
    if zone is not None and zone not in ZONES:
        raise HTTPException(422, f"zone must be one of {', '.join(ZONES)}")
    if criticality is not None and criticality not in CRITICALITIES:
        raise HTTPException(422, f"criticality must be one of {', '.join(CRITICALITIES)}")
    if site is not None:
        site_id_for(runtime, p, site)
    rows = await asset_views(runtime, site, within=visible_site_ids(runtime, p))
    needle = (q or "").strip().lower()
    items = [
        r
        for r in rows
        if (zone is None or r["zone"] == zone)
        and (criticality is None or r["criticality"] == criticality)
        and (unclassified is None or r["unclassified"] == unclassified)
        and (
            not needle
            or any(needle in str(r[k] or "").lower() for k in ("ip", "mac", "hostname", "vendor"))
            or any(needle in n for n in (*r["other_names"], *r["serves"]))
            or needle in str(r["name"] or "").lower()
            or any(needle in f"{p['vendor']} {p['product']}" for p in r["products"])
        )
    ]
    return {"items": items, "truncated": len(rows) >= MAX_ASSETS}


async def _asset(runtime: Runtime, asset_id: str, p: Principal) -> Asset:
    async with runtime.sessionmaker() as s:
        asset = await s.get(Asset, asset_id)
    if asset is None:
        raise HTTPException(404, "asset not found")
    ensure_site(p, asset.site_id, missing="asset not found")
    return asset


@router.get("/assets/{asset_id}")
async def get_asset(request: Request, p: ReadP, asset_id: str) -> dict[str, Any]:
    """One asset and the latest events that name its address (as actor or target)."""
    runtime = get_runtime(request)
    asset = await _asset(runtime, asset_id, p)
    names = _site_names(runtime)
    name = names.get(asset.site_id)
    settings = {s.name: s for s in runtime.settings.sites}
    async with runtime.sessionmaker() as s:
        items = (
            await s.scalars(select(InventoryItem).where(InventoryItem.site_id == asset.site_id))
        ).all()
        events: list[Event] = []
        known_as = [n for n in (asset.ip, *(asset.other_names or [])) if n]
        if known_as:
            events = list(
                (
                    await s.scalars(
                        select(Event)
                        .where(
                            Event.site_id == asset.site_id,
                            or_(Event.actor.in_(known_as), Event.target.in_(known_as)),
                        )
                        .order_by(Event.received_at.desc())
                        .limit(ASSET_EVENTS)
                    )
                ).all()
            )
        sources = {r.id: r.config_ref for r in (await s.scalars(select(Source))).all()}
        shown = view(asset, items, settings.get(name or ""), name, runtime.oui)
        # a product to propose, for a device with none (ADR 0064, point 7): a person adds it
        proposal = (
            None
            if shown["products"]
            else await catalogue_names.device_proposal(
                s, asset.site_id, feed_ids(runtime, asset.site_id), shown["vendor"], asset.hostname
            )
        )
    return {
        **shown,
        "suggested_product": proposal,
        "events": [
            {
                "id": e.id,
                "received_at": e.received_at.isoformat(),
                "source": sources.get(e.source_id, e.source_id),
                "category": e.category,
                "type": e.type,
                "severity": e.severity,
                "actor": e.actor,
                "target": e.target,
                "dismissed": e.dismissed_at is not None,
            }
            for e in events
        ],
    }


def _site_of(runtime: Runtime, site_id: str) -> Any:
    name = _site_names(runtime).get(site_id)
    return next((x for x in runtime.settings.sites if x.name == name), None)


async def declare_device(runtime: Runtime, p: Principal, site_id: str, device: DeviceIn) -> str:
    now = datetime.now(UTC)
    try:
        async with runtime.sessionmaker.begin() as s:
            asset, before = await declare(s, site_id, _site_of(runtime, site_id), device, now)
            asset_id, after = asset.id, state(asset)
    except DeviceError as exc:
        raise HTTPException(exc.status, exc.message) from None
    runtime.campaigns.forget()  # a machine may have other names now
    await runtime.writer.append_audit(
        chain_id=site_id,
        site_id=site_id,
        actor_type="user",
        actor_id=p.user_id,
        action="asset.declared",
        subject=f"asset:{asset_id}",
        details={"to": evidence(after), "was_known": before is not None},
    )
    return asset_id


async def change_declared(
    runtime: Runtime, p: Principal, asset_id: str, patch: DevicePatch
) -> None:
    now = datetime.now(UTC)
    try:
        async with runtime.sessionmaker.begin() as s:
            asset = await s.get(Asset, asset_id)
            if asset is None:
                raise HTTPException(404, "asset not found")
            ensure_site(p, asset.site_id, "admin", "asset not found")
            before = await change_device(s, asset, _site_of(runtime, asset.site_id), patch, now)
            site_id, after = asset.site_id, state(asset)
    except DeviceError as exc:
        raise HTTPException(exc.status, exc.message) from None
    runtime.campaigns.forget()  # a machine may have other names now
    changed = {k: v for k, v in after.items() if before.get(k) != v}
    if changed:
        await runtime.writer.append_audit(
            chain_id=site_id,
            site_id=site_id,
            actor_type="user",
            actor_id=p.user_id,
            action="asset.changed",
            subject=f"asset:{asset_id}",
            details={"to": evidence(changed)},
        )


async def remove_declared(runtime: Runtime, p: Principal, asset_id: str) -> dict[str, Any]:
    cutoff = Cutoffs.at(runtime.settings_store.retention(), datetime.now(UTC)).events
    try:
        async with runtime.sessionmaker.begin() as s:
            asset = await s.get(Asset, asset_id)
            if asset is None:
                raise HTTPException(404, "asset not found")
            ensure_site(p, asset.site_id, "admin", "asset not found")
            site_id = asset.site_id
            now = await remove(s, asset, cutoff)
    except DeviceError as exc:
        raise HTTPException(exc.status, exc.message) from None
    runtime.campaigns.forget()  # a machine may have other names now
    await runtime.writer.append_audit(
        chain_id=site_id,
        site_id=site_id,
        actor_type="user",
        actor_id=p.user_id,
        action="asset.removed",
        subject=f"asset:{asset_id}",
        details={"now": now or "deleted"},
    )
    return {"removed": now is None, "now": now}


@router.post("/assets", status_code=201)
async def post_asset(request: Request, p: AdminP, site: str, body: DeviceIn) -> dict[str, Any]:
    """Declare a device (ADR 0053): a name and an address, host name or MAC. A device
    already known by that MAC or address becomes the declared one. Audited."""
    runtime = get_runtime(request)
    site_id = site_id_for(runtime, p, site, "admin")
    asset_id = await declare_device(runtime, p, site_id, body)
    return await get_asset(request, p, asset_id)


@router.patch("/assets/{asset_id}")
async def patch_asset(
    request: Request, p: AdminP, asset_id: str, body: DevicePatch
) -> dict[str, Any]:
    """Change a device's name, addresses or exposure; naming a discovered device
    declares it. Audited."""
    runtime = get_runtime(request)
    await change_declared(runtime, p, asset_id, body)
    return await get_asset(request, p, asset_id)


@router.delete("/assets/{asset_id}")
async def delete_asset(request: Request, p: AdminP, asset_id: str) -> dict[str, Any]:
    """Take back a declaration: the device stays as discovered if a source named it
    within the retention window, and is deleted otherwise. Audited."""
    return await remove_declared(get_runtime(request), p, asset_id)


# --- one machine, one name (ADR 0053, amended) -------------------------------------------


async def name_proposals(runtime: Runtime, site_id: str) -> list[dict[str, Any]]:
    """Names that look like another name of a device (:mod:`teufelsberg.machines`)."""
    site = _site_of(runtime, site_id)
    networks = [*site.internal_networks, *site.ot_networks] if site is not None else []

    def internal(value: str) -> bool:
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            return False
        return any(ip in n for n in networks)

    async with runtime.sessionmaker() as s:
        found = await machines.read_proposals(
            s,
            site_id,
            datetime.now(UTC),
            internal=internal,
            own=lambda a: runtime.ingest.indicators.is_own(site_id, a),
        )
    names = {src.id: src.name for src in runtime.registry.sources.values()}
    return [{**p, "sources": sorted(names.get(i, i) for i in p["sources"])} for p in found]


@router.get("/asset-names/proposals")
async def get_name_proposals(request: Request, p: ReadP, site: str) -> dict[str, Any]:
    """Names several outside addresses reached within a minute or two of a device, as another
    source saw it, in the last seven days. Proposed only: ``PATCH /assets/{id}`` with
    ``other_names`` accepts one."""
    runtime = get_runtime(request)
    return {"items": await name_proposals(runtime, site_id_for(runtime, p, site))}


class NamePair(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # as a proposal gives them: ``name`` and ``with``
    name: str = Field(min_length=1, max_length=253)
    other: str = Field(min_length=1, max_length=64)


async def refuse_name(runtime: Runtime, p: Principal, site_id: str, pair: NamePair) -> None:
    proposed = await name_proposals(runtime, site_id)
    if not any(x["name"] == pair.name and x["with"] == pair.other for x in proposed):
        raise HTTPException(404, "not proposed")
    async with runtime.sessionmaker.begin() as s:
        s.add(NamePairRefused(site_id=site_id, name=pair.name, other=pair.other))
    await runtime.writer.append_audit(
        chain_id=site_id,
        site_id=site_id,
        actor_type="user",
        actor_id=p.user_id,
        action="asset.name_refused",
        subject="asset:names",
        details={
            "name": PII("hostname", pair.name),
            "with": pair.other if "-" in pair.other else PII("ip", pair.other),
        },
    )


@router.post("/asset-names/refused", status_code=204)
async def post_name_refused(request: Request, p: AdminP, site: str, body: NamePair) -> None:
    """Not the same machine: the pair is not proposed again. Audited."""
    runtime = get_runtime(request)
    await refuse_name(runtime, p, site_id_for(runtime, p, site, "admin"), body)


class CriticalityRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # None clears the override: the rules decide again.
    criticality: Criticality | None


@router.put("/assets/{asset_id}/criticality")
async def set_criticality(
    request: Request, p: OperateP, asset_id: str, body: CriticalityRequest
) -> dict[str, Any]:
    """Set or clear a person's decision on how much a device matters. Audited."""
    runtime = get_runtime(request)
    async with runtime.sessionmaker.begin() as s:
        asset = await s.get(Asset, asset_id)
        if asset is None:
            raise HTTPException(404, "asset not found")
        ensure_site(p, asset.site_id, "operate", "asset not found")
        if asset.declared_by == CONFIG:
            raise HTTPException(409, "this device is managed in the configuration file")
        before = asset.criticality_override
        asset.criticality_override = body.criticality
        site_id = asset.site_id
    if before != body.criticality:
        await runtime.writer.append_audit(
            chain_id=site_id,
            site_id=site_id,
            actor_type="user",
            actor_id=p.user_id,
            action="asset.criticality_set" if body.criticality else "asset.criticality_cleared",
            subject=f"asset:{asset_id}",
            details={"from": before, "to": body.criticality},
        )
    return await get_asset(request, p, asset_id)


@router.post("/inventory/import")
async def import_inventory(request: Request, p: AdminP, site: str) -> dict[str, Any]:
    """Add or update products from a CSV body (``text/csv``, header row, at most
    256 KiB). Products the YAML declares are skipped, never overridden."""
    runtime = get_runtime(request)
    site_id = site_id_for(runtime, p, site, "admin")
    body = b""
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_CSV_BYTES:
            raise HTTPException(413, "the file is larger than 256 KiB")
    return await run_import(runtime, p, site_id, body)


async def run_import(runtime: Runtime, p: Principal, site_id: str, body: bytes) -> dict[str, Any]:
    try:
        items = parse_csv(body)
    except CsvImportError as exc:
        raise HTTPException(422, exc.problems) from None
    result = await import_items(runtime.sessionmaker, runtime.writer, site_id, items, p.user_id)
    if result.added or result.updated:
        runtime.plugin_host.inventory_changed(site_id)
    return result.public()


@router.delete("/inventory/{item_id}")
async def delete_item(request: Request, p: AdminP, item_id: str) -> Response:
    """Remove a product added here or imported; the YAML ones are removed from the YAML."""
    runtime = get_runtime(request)
    async with runtime.sessionmaker.begin() as s:
        row = await s.get(InventoryItem, item_id)
        if row is None:
            raise HTTPException(404, "inventory item not found")
        ensure_site(p, row.site_id, "admin", "inventory item not found")
        if row.origin == "source":
            raise HTTPException(
                409,
                "this product is reported by a connected source: change it to make it "
                "yours, or retire the source",
            )
        if row.origin not in REMOVABLE_ORIGINS:
            raise HTTPException(409, "this product is declared in the configuration file")
        details = {"id": row.id, **audited(row)}
        site_id = row.site_id
        await remove_item(s, row)
    await runtime.writer.append_audit(
        chain_id=site_id,
        site_id=site_id,
        actor_type="user",
        actor_id=p.user_id,
        action="inventory.removed",
        subject=f"inventory:{item_id}",
        details=details,
    )
    return Response(status_code=204)


# --- products added and changed by a person (inventory in the GUI) --------------------------


class ItemBody(InventoryItemSettings):
    site: str = "default"


class ItemPatch(BaseModel):
    """Fields to change; the others keep their value. Validated with the whole product."""

    model_config = ConfigDict(extra="forbid")
    vendor: str | None = None
    product: str | None = None
    version: str | None = None
    aliases: list[ProductName] | None = None
    exposed: bool | None = None
    addresses: list[str] | None = None
    hostnames: list[str] | None = None
    cpes: list[str] | None = None
    purls: list[str] | None = None


def feed_ids(runtime: Runtime, site_id: str) -> set[str]:
    """The running sources of the site: only their names count."""
    return {src.id for src in runtime.sources.values() if src.site_id == site_id}


def _iso(value: Any) -> str | None:
    return value.isoformat() if value is not None else None


async def item_view(runtime: Runtime, item_id: str, p: Principal) -> dict[str, Any]:
    """A product with its matches, whether each catalogue has evaluated it, and how many
    catalogue entries carry its names (zero: why nothing matches)."""
    async with runtime.sessionmaker() as s:
        row = await s.get(InventoryItem, item_id)
        if row is None:
            raise HTTPException(404, "inventory item not found")
        ensure_site(p, row.site_id, missing="inventory item not found")
        kev = (
            await s.scalars(
                select(KevMatch)
                .where(KevMatch.inventory_item_id == row.id)
                .order_by(KevMatch.cve_id)
            )
        ).all()
        euvd = (
            await s.scalars(
                select(EuvdMatch)
                .where(EuvdMatch.inventory_item_id == row.id)
                .order_by(EuvdMatch.euvd_id)
            )
        ).all()
        csaf = (
            await s.execute(
                select(CsafMatch, CsafAdvisory.title, CsafAdvisory.url)
                .join(
                    CsafAdvisory,
                    (CsafAdvisory.tracking_id == CsafMatch.tracking_id)
                    & (CsafAdvisory.site_id == CsafMatch.site_id),
                    isouter=True,
                )
                .where(CsafMatch.inventory_item_id == row.id)
                .order_by(CsafMatch.tracking_id)
            )
        ).all()
        names = {(row.vendor, row.product)} | {
            (a["vendor"], a["product"]) for a in row.aliases or []
        }
        known = await catalogue_names.known(s, row.site_id, feed_ids(runtime, row.site_id), names)
        nvd_state = await nvd_lookup.status(s, row.site_id, list(row.cpes or []), datetime.now(UTC))
    seen: set[str] = set()
    advisories = []
    for m, title, url in csaf:
        if m.tracking_id in seen:  # one advisory from two providers
            continue
        seen.add(m.tracking_id)
        advisories.append(
            {
                "tracking_id": m.tracking_id,
                "revision": m.revision,
                "title": title,
                "url": url,
                "first_seen_at": _iso(m.first_seen_at),
                "baseline": m.baseline,
                "version_certain": m.version_certain,
                "basis": m.basis,
            }
        )
    return {
        "id": row.id,
        "site": _site_names(runtime).get(row.site_id),
        "revision": row.revision,
        **describe(row),
        "evaluated": {
            "kev": row.kev_evaluated_at is not None,
            "euvd": row.euvd_evaluated_at is not None,
            "csaf": row.csaf_evaluated_at is not None,
        },
        "names_known": known,
        "nvd": nvd_state,
        "matches": {
            "kev": [
                {
                    "cve": m.cve_id,
                    "first_seen_at": _iso(m.first_seen_at),
                    "baseline": m.baseline,
                    "version_certain": m.version_certain,
                    "basis": m.basis,
                }
                for m in kev
            ],
            "euvd": [
                {
                    "euvd_id": m.euvd_id,
                    "cve": m.cve_id,
                    "first_seen_at": _iso(m.first_seen_at),
                    "baseline": m.baseline,
                    "version_certain": m.version_certain,
                    "in_kev": m.in_kev,
                }
                for m in euvd
            ],
            "csaf": advisories,
        },
    }


def _item_response(view: dict[str, Any], status: int = 200) -> JSONResponse:
    return JSONResponse(view, status_code=status, headers={"ETag": f'"{view["revision"]}"'})


def _inventory_error(exc: InventoryError) -> HTTPException | JSONResponse:
    if exc.status == 412:
        revision = exc.extra["revision"]
        return JSONResponse(
            {"detail": str(exc), "revision": revision},
            status_code=412,
            headers={"ETag": f'"{revision}"'},
        )
    return HTTPException(exc.status, str(exc))


@router.post("/inventory/items", status_code=201)
async def create_inventory_item(request: Request, p: AdminP, body: ItemBody) -> Response:
    """Declare a product (origin ``manual``); the site's feeds evaluate it at once."""
    runtime = get_runtime(request)
    site_id = site_id_for(runtime, p, body.site, "admin")
    cfg = InventoryItemSettings.model_validate(body.model_dump(exclude={"site"}))
    try:
        row = await create_item(runtime.sessionmaker, runtime.writer, site_id, cfg, p.user_id)
    except InventoryError as exc:
        raise HTTPException(exc.status, str(exc)) from None
    runtime.plugin_host.inventory_changed(site_id)
    return _item_response(await item_view(runtime, row.id, p), 201)


@router.get("/inventory/items/{item_id}")
async def get_inventory_item(request: Request, p: ReadP, item_id: str) -> Response:
    return _item_response(await item_view(get_runtime(request), item_id, p))


async def _administered_item(runtime: Runtime, item_id: str, p: Principal) -> None:
    """A product of a site the person administers (ADR 0062, point 3)."""
    async with runtime.sessionmaker() as s:
        row = await s.get(InventoryItem, item_id)
    if row is None:
        raise HTTPException(404, "inventory item not found")
    ensure_site(p, row.site_id, "admin", "inventory item not found")


@router.patch("/inventory/items/{item_id}")
async def change_inventory_item(
    request: Request, p: AdminP, item_id: str, body: ItemPatch
) -> Response:
    """Change a product added here or imported (``If-Match``: its revision). A new
    name, alias or version drops its matches and starts a new baseline."""
    runtime = get_runtime(request)
    await _administered_item(runtime, item_id, p)
    patch = body.model_dump(exclude_unset=True)
    try:
        row = await update_item(
            runtime.sessionmaker,
            runtime.writer,
            item_id,
            patch,
            p.user_id,
            request.headers.get("if-match"),
        )
    except InventoryError as exc:
        error = _inventory_error(exc)
        if isinstance(error, JSONResponse):
            return error
        raise error from None
    runtime.plugin_host.inventory_changed(row.site_id)
    return _item_response(await item_view(runtime, item_id, p))


@router.get("/inventory/names")
async def inventory_names(
    request: Request,
    p: ReadP,
    q: Annotated[str | None, Query(max_length=100)] = None,
    site: str = "default",
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
    vendor: Annotated[str | None, Query(max_length=200)] = None,
) -> list[dict[str, Any]]:
    """Vendor and product names the site's vulnerability catalogues use, with how many
    of their entries carry each: suggestions for declaring a product. With ``vendor``
    (normalised like the inventory), only that vendor's products."""
    runtime = get_runtime(request)
    site_id = site_id_for(runtime, p, site)
    wanted = normalise_name(vendor) if vendor else None
    async with runtime.sessionmaker() as s:
        return await catalogue_names.search(
            s,
            site_id,
            feed_ids(runtime, site_id),
            (q or "").strip() or None,
            limit,
            wanted,
            local=runtime.local_model,
        )


FEED_CATALOGUES = ("kev", "euvd", "csaf")


def running_catalogues(runtime: Runtime, site_id: str) -> set[str]:
    """The catalogues whose feed runs on the site."""
    return {
        src.plugin.name
        for src in runtime.sources.values()
        if src.site_id == site_id and src.plugin.name in FEED_CATALOGUES
    }


def _nvd_key(runtime: Runtime, site_id: str) -> str | None:
    """The NVD key of the site's KEV feed, when one is set (ADR 0051)."""
    for src in runtime.sources.values():
        if src.site_id != site_id or src.plugin.name != "kev":
            continue
        if not src.cfg.options.get("nvd_key_file"):
            continue
        try:
            return runtime.plugin_host.context(src.name).secret("nvd_key_file").strip() or None
        except (KeyError, OSError):
            return None
    return None


async def search_cpes(runtime: Runtime, site_id: str, q: str) -> list[dict[str, Any]]:
    try:
        return await nvd_lookup.search_cpes(q, _nvd_key(runtime, site_id), datetime.now(UTC))
    except FeedError as exc:
        raise HTTPException(502, f"NVD could not be reached ({exc.code})") from None


@router.get("/inventory/cpes")
async def inventory_cpes(
    request: Request,
    p: AdminP,
    q: Annotated[str, Query(min_length=2, max_length=100)],
    site: str = "default",
) -> list[dict[str, Any]]:
    """CPEs from the NVD dictionary for a product name, grouped by part, vendor and
    product, most entries first (ADR 0051). Admins only: it asks NVD, at most once a day
    per search."""
    runtime = get_runtime(request)
    site_id = site_id_for(runtime, p, site, "admin")
    return await search_cpes(runtime, site_id, q)
