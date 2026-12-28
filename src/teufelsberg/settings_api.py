# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Settings API (ADR 0031): read and change runtime settings, preview retention, and a
site's domains (``/api/v1/sites/{site}/settings``: read with ``read``, change with
``admin``, with the revision last read so concurrent edits never overwrite each other)."""

from __future__ import annotations

import base64
import binascii
import ipaddress
from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select

from teufelsberg import branding
from teufelsberg.auth.scopes import Principal, require_scope
from teufelsberg.auth.sites import site_id_for
from teufelsberg.db.models import Event
from teufelsberg.evidence.chain import GLOBAL_CHAIN
from teufelsberg.hosts import DEFAULT_HOSTS, normalize_domain, recognised, redundant
from teufelsberg.retention import plan
from teufelsberg.runtime import Runtime, get_runtime
from teufelsberg.settings_store import CONTACT_ROLES, SettingsError, contact_role_label

router = APIRouter(prefix="/api/v1")
AdminP = Annotated[Principal, Depends(require_scope("admin"))]
# a site's own settings: an admin of that site, checked per request (ADR 0062, point 3)
SiteAdminP = Annotated[Principal, Depends(require_scope("admin", any_site=True))]
ReadP = Annotated[Principal, Depends(require_scope("read"))]
SUGGESTION_WINDOW = timedelta(days=7)
SUGGESTION_SCAN = 5000  # newest events read for suggestions
MAX_SUGGESTIONS = 10


@router.get("/settings")
async def list_settings(request: Request, _p: AdminP) -> list[dict[str, Any]]:
    """Every runtime setting with its value and origin: config, runtime or default."""
    return get_runtime(request).settings_store.public()


@router.post("/settings/retention/preview")
async def preview(request: Request, body: dict[str, Any], _p: AdminP) -> dict[str, Any]:
    """What the next nightly run would delete now, and with the proposed windows."""
    runtime = get_runtime(request)
    store = runtime.settings_store
    try:
        proposed = store.proposed(body)
    except SettingsError as exc:
        raise HTTPException(exc.status, str(exc)) from None
    now = datetime.now(UTC)
    async with runtime.sessionmaker() as s:
        current = await plan(s, store.retention(), now)
        after = await plan(s, proposed, now)
    return {"current": current.public(), "proposed": after.public()}


async def apply(runtime: Runtime, changes: dict[str, Any], user_id: str) -> list[dict[str, Any]]:
    """Validate, store and audit; shared by the API and the Settings pages."""
    store = runtime.settings_store
    changed = await store.update(changes, user_id)
    if changed:
        await runtime.writer.append_audit(
            chain_id=GLOBAL_CHAIN,
            site_id=None,
            actor_type="user",
            actor_id=user_id,
            action="setting.changed",
            subject="settings",
            details={"changes": changed},
        )
        runtime.rollup.events_days = store.retention().events_days
    return changed


@router.patch("/settings")
async def update_settings(
    request: Request, body: dict[str, Any], p: AdminP
) -> list[dict[str, Any]]:
    """Change runtime settings; audited. Keys set in the configuration file are refused."""
    runtime = get_runtime(request)
    try:
        await apply(runtime, body, p.user_id)
    except SettingsError as exc:
        raise HTTPException(exc.status, str(exc)) from None
    return runtime.settings_store.public()


# --- a site's domains (ADR 0031, amended 2026-11-26) ---------------------------------------


class DomainsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    domains: list[str] = Field(max_length=200)
    revision: int = Field(ge=0)


def domains_view(runtime: Runtime, site: str) -> dict[str, Any]:
    store = runtime.settings_store
    try:
        value = store.domains(site)
        origin = store.domains_origin(site)
    except SettingsError as exc:
        raise HTTPException(exc.status, str(exc)) from None
    return {
        "value": value,
        "origin": origin,
        "revision": store.domains_revision(site),
        "redundant": sorted(redundant(value)),
    }


async def set_domains(
    runtime: Runtime, site: str, values: list[str], revision: int, user_id: str
) -> dict[str, Any]:
    """Validate, store, audit on the site's chain, apply to new events at once."""
    try:
        change = await runtime.settings_store.set_domains(site, values, revision, user_id)
    except SettingsError as exc:
        raise HTTPException(exc.status, str(exc)) from None
    if change is not None:
        site_id = runtime.site_ids[site]
        # The organization's own domains are not personal data: kept in clear.
        await runtime.writer.append_audit(
            chain_id=site_id,
            site_id=site_id,
            actor_type="user",
            actor_id=user_id,
            action="setting.changed",
            subject=f"site:{site}",
            details={"changes": [change]},
        )
        runtime.registry.apply_domains(site)
    return domains_view(runtime, site)


# --- a site's public addresses (ADR 0057) -------------------------------------------------


class PublicAddressesBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    addresses: list[str] = Field(max_length=64)
    revision: int = Field(ge=0)


def public_addresses_view(runtime: Runtime, site: str) -> dict[str, Any]:
    store = runtime.settings_store
    try:
        value = store.public_addresses(site)
        origin = store.public_addresses_origin(site)
    except SettingsError as exc:
        raise HTTPException(exc.status, str(exc)) from None
    return {"value": value, "origin": origin, "revision": store.public_addresses_revision(site)}


async def set_public_addresses(
    runtime: Runtime, site: str, values: list[str], revision: int, user_id: str
) -> dict[str, Any]:
    """Validate, store, audit on the site's chain, apply to new events at once."""
    try:
        change = await runtime.settings_store.set_public_addresses(site, values, revision, user_id)
    except SettingsError as exc:
        raise HTTPException(exc.status, str(exc)) from None
    if change is not None:
        site_id = runtime.site_ids[site]
        # The organisation's own addresses are not personal data: kept in clear.
        await runtime.writer.append_audit(
            chain_id=site_id,
            site_id=site_id,
            actor_type="user",
            actor_id=user_id,
            action="setting.changed",
            subject=f"site:{site}",
            details={"changes": [change]},
        )
        apply_public_addresses(runtime, site)
    return public_addresses_view(runtime, site)


class AiLocationsBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    locations: list[str] = Field(max_length=4)
    revision: int = Field(ge=0)


def ai_locations_view(runtime: Runtime, site: str) -> dict[str, Any]:
    store = runtime.settings_store
    try:
        value = store.ai_allowed_locations(site)
        origin = store.ai_locations_origin(site)
    except SettingsError as exc:
        raise HTTPException(exc.status, str(exc)) from None
    return {"value": value, "origin": origin, "revision": store.ai_locations_revision(site)}


async def set_ai_locations(
    runtime: Runtime, site: str, values: list[str], revision: int, user_id: str
) -> dict[str, Any]:
    """Validate, store and audit on the site's chain; the next triage follows it."""
    try:
        change = await runtime.settings_store.set_ai_allowed_locations(
            site, values, revision, user_id
        )
    except SettingsError as exc:
        raise HTTPException(exc.status, str(exc)) from None
    if change is not None:
        site_id = runtime.site_ids[site]
        await runtime.writer.append_audit(
            chain_id=site_id,
            site_id=site_id,
            actor_type="user",
            actor_id=user_id,
            action="setting.changed",
            subject=f"site:{site}",
            details={"changes": [change]},
        )
    return ai_locations_view(runtime, site)


def apply_public_addresses(runtime: Runtime, site: str) -> None:
    """The ingest marks events from the site's own addresses from now on (ADR 0057)."""
    site_id = runtime.site_ids.get(site)
    if site_id is None or getattr(runtime, "ingest", None) is None:
        return
    try:
        nets = tuple(ipaddress.ip_network(n) for n in runtime.settings_store.public_addresses(site))
    except (SettingsError, ValueError):
        nets = ()
    runtime.ingest.indicators.set_own(site_id, nets)
    # the exposure check reads the addresses: read them now, not at its next interval
    host = getattr(runtime, "plugin_host", None)
    for name, src in getattr(runtime, "sources", {}).items():
        if (
            host is not None
            and src.site_id == site_id
            and getattr(src.plugin, "name", "") == "exposure-check"
        ):
            host.fetch_now(name)


def profile_view(runtime: Runtime, site: str) -> dict[str, Any]:
    store = runtime.settings_store
    try:
        profile = store.profile(site)
        origin = store.location_origin(site)
    except SettingsError as exc:
        raise HTTPException(exc.status, str(exc)) from None
    return {
        **profile.model_dump(),
        "location_origin": origin,
        "revision": store.profile_revision(site),
    }


async def set_profile(
    runtime: Runtime, site: str, values: dict[str, Any], revision: int, user_id: str
) -> dict[str, Any]:
    """Validate, store, audit (field names only) and refresh the live display at once."""
    try:
        change = await runtime.settings_store.set_profile(site, values, revision, user_id)
    except SettingsError as exc:
        raise HTTPException(exc.status, str(exc)) from None
    if change is not None:
        site_id = runtime.site_ids[site]
        await runtime.writer.append_audit(
            chain_id=site_id,
            site_id=site_id,
            actor_type="user",
            actor_id=user_id,
            action="setting.changed",
            subject=f"site:{site}",
            details={"changes": [change]},
        )
        runtime.display_cache.pop(site, None)
    return profile_view(runtime, site)


class ProfileRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    display_name: str = Field(default="", max_length=200)
    address: str = Field(default="", max_length=1000)
    lat: float | None = None
    lon: float | None = None
    timezone: str = Field(default="", max_length=100)
    revision: int = Field(ge=0)


@router.get("/sites/{site}/profile")
async def get_profile(request: Request, p: ReadP, site: str) -> dict[str, Any]:
    """A site's display name, address and map point, with where the point comes from."""
    site_id_for(get_runtime(request), p, site)
    return profile_view(get_runtime(request), site)


@router.put("/sites/{site}/profile")
async def put_profile(
    request: Request, p: SiteAdminP, site: str, body: ProfileRequest
) -> dict[str, Any]:
    """Replace a site's profile; 409 when ``revision`` is stale, or when coordinates are
    given while the configuration file sets ``location``."""
    values = body.model_dump(exclude={"revision"})
    site_id_for(get_runtime(request), p, site, "admin")
    return await set_profile(get_runtime(request), site, values, body.revision, p.user_id)


def contacts_view(runtime: Runtime, site: str) -> dict[str, Any]:
    store = runtime.settings_store
    try:
        contacts = store.contacts(site)
    except SettingsError as exc:
        raise HTTPException(exc.status, str(exc)) from None
    return {
        "contacts": [c.model_dump() for c in contacts],
        "revision": store.contacts_revision(site),
        "roles": [{"key": r, "label": contact_role_label(r)} for r in CONTACT_ROLES],
    }


async def set_contacts(
    runtime: Runtime, site: str, values: list[dict[str, Any]], revision: int, user_id: str
) -> dict[str, Any]:
    """Validate, store and audit (how many, never who)."""
    try:
        change = await runtime.settings_store.set_contacts(site, values, revision, user_id)
    except SettingsError as exc:
        raise HTTPException(exc.status, str(exc)) from None
    if change is not None:
        site_id = runtime.site_ids[site]
        await runtime.writer.append_audit(
            chain_id=site_id,
            site_id=site_id,
            actor_type="user",
            actor_id=user_id,
            action="setting.changed",
            subject=f"site:{site}",
            details={"changes": [change]},
        )
    return contacts_view(runtime, site)


class ContactsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    # validated one by one by the store, so an error names the field, not the request
    contacts: list[dict[str, Any]] = Field(max_length=50)
    revision: int = Field(ge=0)


@router.get("/sites/{site}/contacts")
async def get_contacts(request: Request, p: ReadP, site: str) -> dict[str, Any]:
    """Whom to call for this site, by role (ADR 0043); personal data, never exported."""
    site_id_for(get_runtime(request), p, site)
    return contacts_view(get_runtime(request), site)


@router.put("/sites/{site}/contacts")
async def put_contacts(
    request: Request, p: SiteAdminP, site: str, body: ContactsRequest
) -> dict[str, Any]:
    """Replace a site's incident contacts (at most 10); 409 when ``revision`` is stale."""
    site_id_for(get_runtime(request), p, site, "admin")
    return await set_contacts(get_runtime(request), site, body.contacts, body.revision, p.user_id)


@router.get("/sites/{site}/settings")
async def site_settings(request: Request, p: ReadP, site: str) -> dict[str, Any]:
    """A site's runtime settings: its domains, public addresses and allowed AI
    locations, with their origin and revision."""
    site_id_for(get_runtime(request), p, site)
    runtime = get_runtime(request)
    return {
        "domains": domains_view(runtime, site),
        "public_addresses": public_addresses_view(runtime, site),
        "ai_allowed_locations": ai_locations_view(runtime, site),
    }


@router.put("/sites/{site}/settings/public_addresses")
async def put_public_addresses(
    request: Request, site: str, body: PublicAddressesBody, p: SiteAdminP
) -> dict[str, Any]:
    """Replace a site's public addresses; refused (409) when set in the configuration
    file or when ``revision`` is not the current one."""
    site_id_for(get_runtime(request), p, site, "admin")
    view = await set_public_addresses(
        get_runtime(request), site, body.addresses, body.revision, p.user_id
    )
    return {"public_addresses": view}


@router.put("/sites/{site}/settings/ai_allowed_locations")
async def put_ai_locations(
    request: Request, site: str, body: AiLocationsBody, p: SiteAdminP
) -> dict[str, Any]:
    """Where AI inference may run for the site (ADR 0047, amended 2026-12-13): an empty
    list sets no limit. Refused (409) when set in the configuration file or when
    ``revision`` is not the current one."""
    site_id_for(get_runtime(request), p, site, "admin")
    view = await set_ai_locations(
        get_runtime(request), site, body.locations, body.revision, p.user_id
    )
    return {"ai_allowed_locations": view}


@router.put("/sites/{site}/settings/domains")
async def put_domains(
    request: Request, p: SiteAdminP, site: str, body: DomainsRequest
) -> dict[str, Any]:
    """Replace a site's domains; refused (409) when set in the configuration file or
    when ``revision`` is not the one last read. Applies to events received from now on."""
    site_id_for(get_runtime(request), p, site, "admin")
    view = await set_domains(get_runtime(request), site, body.domains, body.revision, p.user_id)
    return {"domains": view}


async def domain_suggestions(runtime: Runtime, site: str) -> list[dict[str, Any]]:
    """Host names clients asked for most in the last 7 days that are valid domains and not
    yet recognised. Client-chosen text: only ever proposed, never added by itself."""
    site_id = runtime.site_ids.get(site)
    if site_id is None:
        raise HTTPException(404, "site not found")
    ids = [
        s.id
        for s in runtime.sources.values()
        if s.site_id == site_id and s.plugin.targets_from_requests
    ]
    if not ids:
        return []
    since = datetime.now(UTC) - SUGGESTION_WINDOW
    async with runtime.sessionmaker() as s:
        rows = (
            await s.execute(
                select(Event.target, Event.attributes)
                .where(Event.source_id.in_(ids), Event.received_at >= since)
                .order_by(Event.received_at.desc())
                .limit(SUGGESTION_SCAN)
            )
        ).all()
    domains = runtime.settings_store.domains(site)
    counts: Counter[str] = Counter()
    for target, attributes in rows:
        name = target or (attributes or {}).get("requested_host")
        if not isinstance(name, str) or name in DEFAULT_HOSTS:
            continue
        try:
            domain = normalize_domain(name)
        except ValueError:
            continue  # not a domain: never proposed, never shown
        if not recognised(domain, domains, ()):
            counts[domain] += 1
    return [{"name": n, "count": c} for n, c in counts.most_common(MAX_SUGGESTIONS)]


@router.get("/sites/{site}/settings/domain-suggestions")
async def get_domain_suggestions(request: Request, p: ReadP, site: str) -> dict[str, Any]:
    site_id_for(get_runtime(request), p, site)
    return {"items": await domain_suggestions(get_runtime(request), site)}


# --- the organisation on reports ------------------------------------------------------------


class BrandingRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    organisation: str = Field(default="", max_length=400)
    show_on_reports: bool = False
    # a new logo, base64 (PNG or JPEG); omit to keep the one stored
    logo: str | None = Field(default=None, max_length=(branding.LOGO_MAX_BYTES * 4) // 3 + 8)
    remove_logo: bool = False
    revision: int = Field(ge=0)


def _branding_error(exc: branding.BrandingError) -> HTTPException:
    return HTTPException(exc.status, exc.detail)


@router.get("/sites/{site}/branding")
async def get_branding(request: Request, p: ReadP, site: str) -> dict[str, Any]:
    """The organisation shown on the site's reports, and its logo's type and size."""
    runtime = get_runtime(request)
    site_id = site_id_for(runtime, p, site)
    return branding.view(await branding.load(runtime, site_id), site)


@router.put("/sites/{site}/branding")
async def put_branding(
    request: Request, p: SiteAdminP, site: str, body: BrandingRequest
) -> dict[str, Any]:
    """Set the organisation's name, a logo and whether reports show them; 409 when
    ``revision`` is stale. Audited with the fields changed and the logo's hash only."""
    runtime = get_runtime(request)
    site_id_for(runtime, p, site, "admin")
    logo = None
    if body.logo is not None:
        try:
            logo = base64.b64decode(body.logo, validate=True)
        except (binascii.Error, ValueError):
            raise HTTPException(422, "logo: not base64") from None
    try:
        row = await branding.save(
            runtime,
            site,
            organisation=body.organisation,
            show_on_reports=body.show_on_reports,
            revision=body.revision,
            user_id=p.user_id,
            logo=logo,
            remove_logo=body.remove_logo,
        )
    except branding.BrandingError as exc:
        raise _branding_error(exc) from None
    return branding.view(row, site)


LOGO_HEADERS = {
    "Cache-Control": "private, max-age=86400",
    "Content-Security-Policy": "default-src 'none'; sandbox",
    "Content-Disposition": "inline",
    "X-Content-Type-Options": "nosniff",
    "Cross-Origin-Resource-Policy": "same-origin",
}


@router.get("/sites/{site}/branding/logo")
async def get_logo(request: Request, p: ReadP, site: str) -> Response:
    """The logo, to people who read the site; 404 when there is none."""
    runtime = get_runtime(request)
    site_id = site_id_for(runtime, p, site)
    row = await branding.load(runtime, site_id)
    if row is None or row.logo is None or row.logo_type not in ("image/png", "image/jpeg"):
        raise HTTPException(404, "no logo")
    return Response(row.logo, media_type=row.logo_type, headers=LOGO_HEADERS)
