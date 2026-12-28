# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Response guides over the API (ADR 0043), and the guide a notification carries."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select

from teufelsberg.auth.scopes import Principal, require_scope
from teufelsberg.auth.sites import chosen_site
from teufelsberg.db.models import Asset, Event, InventoryItem
from teufelsberg.engine.correlation.zones import asset_of, zone_of
from teufelsberg.guides import Guide, event_facts, guide_view
from teufelsberg.runtime import Runtime, get_runtime
from teufelsberg.settings_store import SettingsError

router = APIRouter(prefix="/api/v1")
ReadP = Annotated[Principal, Depends(require_scope("read"))]
NOTIFY_STEPS = 3  # the first steps a notification carries


def site_contacts(runtime: Runtime, site: str) -> list[dict[str, Any]]:
    try:
        return [c.model_dump() for c in runtime.settings_store.contacts(site)]
    except SettingsError:
        return []


def default_site(runtime: Runtime, p: Principal, site: str | None) -> str:
    """The site asked for, else the person's first (ADR 0062)."""
    return chosen_site(runtime, p, site)[0]


async def facts_of(runtime: Runtime, site: str, event: Event) -> frozenset[str]:
    """The guide conditions an event meets (ADR 0043, point 9): its decoy credential, the
    side of its actor, and the zone and exposure of the site's own side, computed when
    read like the inventory's (ADR 0035)."""
    cfg = next((c for c in runtime.settings.sites if c.name == site), None)
    ot = list(cfg.ot_networks) if cfg else []
    internal = list(cfg.internal_networks) if cfg else []
    own = asset_of(event.actor, event.actor_internal, event.target)
    exposed = False
    if own:
        async with runtime.sessionmaker() as s:
            hosts = {
                h.lower()
                for h in await s.scalars(
                    select(Asset.hostname).where(
                        Asset.site_id == event.site_id, Asset.ip == own, Asset.hostname.is_not(None)
                    )
                )
                if h
            }
            items = await s.scalars(
                select(InventoryItem).where(
                    InventoryItem.site_id == event.site_id, InventoryItem.exposed.is_(True)
                )
            )
            exposed = any(
                own in (i.addresses or []) or hosts & {str(h).lower() for h in i.hostnames or []}
                for i in items
            )
    return event_facts(
        attributes=event.attributes or {},
        actor=event.actor,
        actor_internal=event.actor_internal,
        zone=zone_of(own, ot, internal),
        exposed=exposed,
    )


def summary(guide: Guide) -> dict[str, Any]:
    applies = guide.applies_to.model_dump(exclude_none=True)
    return {"id": guide.id, "title": guide.title, "applies_to": applies, "shipped": guide.shipped}


@router.get("/guides")
async def list_guides(request: Request, _p: ReadP) -> dict[str, Any]:
    """Every guide in use: shipped, or the installation's replacing them by id."""
    library = get_runtime(request).guides
    return {"guides": [summary(g) for g in sorted(library.guides.values(), key=lambda g: g.id)]}


@router.get("/guides/{guide_id}")
async def get_guide(
    request: Request, p: ReadP, guide_id: str, site: str | None = None
) -> dict[str, Any]:
    """One guide, with the site's incident contacts for the roles it names."""
    runtime = get_runtime(request)
    guide = runtime.guides.guides.get(guide_id)
    if guide is None:
        raise HTTPException(404, "guide not found")
    name = default_site(runtime, p, site)
    return {**summary(guide), "site": name, **guide_view(guide, site_contacts(runtime, name))}


def notification_guide(
    runtime: Runtime, site: str, *, level: int | None = None, missing: bool = False
) -> dict[str, Any] | None:
    """What a notification carries (ADR 0043): the guide of the new level (from 3: the outbox
    asks for no other), or of
    missing data when the confidence falls; the first steps, the roles to call and the
    site's contacts for them. The outbox drops the contacts for channels without personal
    data."""
    library = runtime.guides
    guide = library.missing_data() if missing else library.pick(level=level)
    if guide is None:
        return None
    view = guide_view(guide, site_contacts(runtime, site))
    return {
        "id": guide.id,
        "title": view["title"],
        "first": view["first"][:NOTIFY_STEPS],
        "call": [
            {
                "role": r["role"],
                "label": r["label"],
                "contacts": [
                    {"name": c["name"], "phone": c["phone"], "email": c["email"]}
                    for c in r["contacts"]
                ],
            }
            for r in view["roles"]
        ],
    }
