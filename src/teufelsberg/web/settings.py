# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The Settings section (ADR 0031): index, Retention and privacy, and the old /sources URLs.

Reading the index needs ``read``; the retention page and its changes need ``admin``
and a CSRF token. Shortening a window first shows what the next nightly run will
delete and asks for confirmation.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated, Any
from urllib.parse import quote

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import RedirectResponse, Response
from sqlalchemy import select

from teufelsberg import branding, modules
from teufelsberg.ai.allowed import places_text
from teufelsberg.auth.scopes import Principal, require_scope
from teufelsberg.auth.sites import SITE_NOT_FOUND, chosen_site, ensure_site, visible_sites
from teufelsberg.db.models import Source
from teufelsberg.hosts import redundant
from teufelsberg.i18n import _
from teufelsberg.retention import kept, plan
from teufelsberg.runtime import get_runtime
from teufelsberg.settings_api import (
    ai_locations_view,
    apply,
    contacts_view,
    domain_suggestions,
    domains_view,
    profile_view,
    public_addresses_view,
    set_ai_locations,
    set_contacts,
    set_domains,
    set_profile,
    set_public_addresses,
)
from teufelsberg.settings_store import KEYS, SettingsError, contact_role_label, time_zones
from teufelsberg.web.sources import page_ctx as _ctx
from teufelsberg.web.templating import render

router = APIRouter()
ReadP = Annotated[Principal, Depends(require_scope("read"))]
AdminP = Annotated[Principal, Depends(require_scope("admin"))]
# a site's own settings: an admin of that site, checked per request (ADR 0062, point 3)
SiteAdminP = Annotated[Principal, Depends(require_scope("admin", any_site=True))]


def plan_labels() -> dict[str, str]:
    return {
        "events": _("Events"),
        "engine_inputs": _("Engine inputs"),
        "raw": _("Raw data"),
        "signals": _("Expired signals"),
        "personal_data": _("Addresses and usernames to erase from the vault"),
        "evidence": _("Evidence entries"),
        "assets": _("Devices not seen since then, with their addresses"),
    }


@router.get("/settings")
async def index(request: Request, principal: ReadP) -> Response:
    return render(request, "settings.html", await _ctx(request, principal))


async def _retention_page(
    request: Request,
    principal: Principal,
    *,
    values: dict[str, Any] | None = None,
    error: str | None = None,
    confirm: list[dict[str, Any]] | None = None,
    previewed: str = "",
    status_code: int = 200,
) -> Response:
    runtime = get_runtime(request)
    store = runtime.settings_store
    rows = store.public()
    async with runtime.sessionmaker() as s:
        keeps = await kept(s)
    for r in rows:
        r["shown"] = (values or {}).get(r["key"], r["value"])
    ctx = await _ctx(
        request,
        principal,
        rows=rows,
        error=error,
        confirm=confirm,
        previewed=previewed,
        declared_devices=keeps["declared_devices"],
        saved=request.query_params.get("saved") == "1",
    )
    return render(request, "settings_retention.html", ctx, status_code=status_code)


@router.get("/settings/retention")
async def retention(request: Request, principal: AdminP) -> Response:
    return await _retention_page(request, principal)


@router.post("/settings/retention")
async def retention_submit(request: Request, principal: AdminP) -> Response:
    runtime = get_runtime(request)
    store = runtime.settings_store
    form = await request.form()
    raw = {k: str(form[k]).strip() for k in KEYS if k in form and store.origin(k) != "config"}
    changes: dict[str, Any] = {}
    for key, text in raw.items():
        try:
            changes[key] = int(text)
        except ValueError:
            return await _retention_page(
                request,
                principal,
                values=raw,
                error=_("{key}: enter a whole number of days.").format(key=key),
                status_code=422,
            )
    changes = {k: v for k, v in changes.items() if v != store.value(k)}
    if not changes:
        return RedirectResponse("/settings/retention?saved=1", status_code=303)
    try:
        proposed = store.proposed(changes)
    except SettingsError as exc:
        return await _retention_page(
            request, principal, values=raw, error=str(exc), status_code=exc.status
        )
    shortened = any(v < store.value(k) for k, v in changes.items())
    # The confirmation holds for exactly the values that were previewed.
    previewed = ",".join(f"{k}={v}" for k, v in sorted(changes.items()))
    if shortened and form.get("confirmed") != previewed:
        now = datetime.now(UTC)
        async with runtime.sessionmaker() as s:
            before = (await plan(s, store.retention(), now)).public()
            after = (await plan(s, proposed, now)).public()
        labels = plan_labels()
        confirm = [
            {"label": labels[k], "before": before[k], "after": after[k]}
            for k in labels
            if after[k] != before[k]
        ]
        return await _retention_page(
            request, principal, values=raw, confirm=confirm, previewed=previewed
        )
    try:
        await apply(runtime, changes, principal.user_id)
    except SettingsError as exc:
        return await _retention_page(
            request, principal, values=raw, error=str(exc), status_code=exc.status
        )
    return RedirectResponse("/settings/retention?saved=1", status_code=303)


# --- the old URLs (ADR 0031: "The old /sources URLs redirect") -------------------------------


# --- Site settings: domains (ADR 0031, amended 2026-11-26) ---------------------------------


def _site_name(
    request: Request, principal: Principal, site: str | None, scope: str = "read"
) -> tuple[str, list[str]]:
    """The site the page shows and the person's sites (ADR 0062); with ``scope``, the
    person must hold it there (a change: ``admin`` of that site)."""
    runtime = get_runtime(request)
    name, site_id = chosen_site(runtime, principal, site)
    ensure_site(principal, site_id, scope, SITE_NOT_FOUND)
    return name, list(visible_sites(runtime, principal))


async def _site_page(
    request: Request,
    principal: Principal,
    site: str,
    names: list[str],
    *,
    error: str | None = None,
    typed: str | None = None,
    profile_error: str | None = None,
    profile_typed: dict[str, str] | None = None,
    contacts_error: str | None = None,
    contact_typed: dict[str, str] | None = None,
    public_error: str | None = None,
    public_typed: str | None = None,
    ai_error: str | None = None,
    branding_error: str | None = None,
    branding_typed: dict[str, Any] | None = None,
    status_code: int = 200,
) -> Response:
    runtime = get_runtime(request)
    shown_brand = branding.view(await branding.load(runtime, runtime.site_ids[site]), site)
    contacts = contacts_view(runtime, site)
    for c in contacts["contacts"]:
        c["role_text"] = contact_role_label(c["role"])
        c["tel"] = "".join(ch for ch in c["phone"] if ch.isdigit() or ch == "+")
    view = domains_view(runtime, site)
    public = public_addresses_view(runtime, site)
    ai_locations = ai_locations_view(runtime, site)
    profile = profile_view(runtime, site)
    shown = profile_typed or {
        "display_name": profile["display_name"],
        "address": profile["address"],
        "lat": "" if profile["lat"] is None else f"{profile['lat']:g}",
        "lon": "" if profile["lon"] is None else f"{profile['lon']:g}",
        "timezone": profile["timezone"],
    }
    covered = redundant(view["value"])
    push_sources: list[str] = []
    if runtime.tls is not None and site in runtime.site_ids:
        async with runtime.sessionmaker() as s:
            push_sources = list(
                (
                    await s.scalars(
                        select(Source.config_ref)
                        .where(
                            Source.site_id == runtime.site_ids[site],
                            Source.mode == "push",
                            Source.status != "retired",
                        )
                        .order_by(Source.config_ref)
                    )
                ).all()
            )
    ctx = await _ctx(
        request,
        principal,
        is_admin=principal.can("admin", runtime.site_ids.get(site, "")),
        site=site,
        sites=names,
        domains=view,
        covered=sorted(covered.items()),
        text=typed if typed is not None else "\n".join(view["value"]),
        suggestions=await domain_suggestions(runtime, site),
        error=error,
        saved=request.query_params.get("saved") == "1",
        profile=profile,
        profile_form=shown,
        profile_error=profile_error,
        profile_saved=request.query_params.get("profile") == "1",
        time_zones=time_zones(),
        contacts=contacts,
        contacts_error=contacts_error,
        contact_form=contact_typed or {},
        contacts_saved=request.query_params.get("contacts") == "1",
        tls=runtime.tls,
        browser_host=request.url.hostname,
        push_sources=push_sources,
        public_addresses=public,
        public_text=public_typed if public_typed is not None else "\n".join(public["value"]),
        public_error=public_error,
        public_saved=request.query_params.get("public") == "1",
        ai_locations=ai_locations,
        ai_choice=AI_CHOICES_BY_VALUE.get(tuple(ai_locations["value"]), "other"),
        ai_places=places_text(ai_locations["value"]),
        ai_error=ai_error,
        ai_saved=request.query_params.get("ai") == "1",
        brand=shown_brand,
        panels=await modules.site_panels(runtime.modules, request, principal, site),
        brand_form=branding_typed
        or {
            "organisation": shown_brand["organisation"],
            "show_on_reports": shown_brand["show_on_reports"],
        },
        brand_error=branding_error,
        brand_saved=request.query_params.get("brand") == "1",
        brand_limits={
            "name": branding.NAME_MAX,
            "kb": branding.LOGO_MAX_BYTES // 1000,
            "side": branding.LOGO_MAX_SIDE,
        },
    )
    return render(request, "settings_site.html", ctx, status_code=status_code)


@router.get("/settings/site")
async def site_settings(request: Request, principal: ReadP, site: str | None = None) -> Response:
    name, names = _site_name(request, principal, site)
    return await _site_page(request, principal, name, names)


def _back(site: str) -> RedirectResponse:
    return RedirectResponse(f"/settings/site?site={quote(site)}&saved=1#domains", status_code=303)


@router.post("/settings/site/domains")
async def site_domains_submit(
    request: Request,
    principal: SiteAdminP,
    domains: Annotated[str, Form(max_length=20_000)],
    revision: Annotated[int, Form(ge=0)],
    site: Annotated[str | None, Form()] = None,
) -> Response:
    name, names = _site_name(request, principal, site, "admin")
    values = [line.strip() for line in domains.splitlines() if line.strip()]
    try:
        await set_domains(get_runtime(request), name, values, revision, principal.user_id)
    except HTTPException as exc:
        return await _site_page(
            request,
            principal,
            name,
            names,
            error=str(exc.detail),
            typed=domains,
            status_code=exc.status_code,
        )
    return _back(name)


@router.post("/settings/site/public_addresses")
async def site_public_addresses_submit(
    request: Request,
    principal: SiteAdminP,
    addresses: Annotated[str, Form(max_length=4_000)],
    revision: Annotated[int, Form(ge=0)],
    site: Annotated[str | None, Form()] = None,
) -> Response:
    name, names = _site_name(request, principal, site, "admin")
    values = [line.strip() for line in addresses.splitlines() if line.strip()]
    try:
        await set_public_addresses(get_runtime(request), name, values, revision, principal.user_id)
    except HTTPException as exc:
        return await _site_page(
            request,
            principal,
            name,
            names,
            public_error=str(exc.detail),
            public_typed=addresses,
            status_code=exc.status_code,
        )
    return RedirectResponse(
        f"/settings/site?site={quote(name)}&public=1#public-addresses", status_code=303
    )


# the three choices the page offers; the API takes any set (ADR 0047, amended 2026-12-13)
AI_CHOICES: dict[str, list[str]] = {
    "anywhere": [],
    "europe": ["local", "europe"],
    "local": ["local"],
}
AI_CHOICES_BY_VALUE = {tuple(v): k for k, v in AI_CHOICES.items()}


@router.post("/settings/site/ai_locations")
async def site_ai_locations_submit(
    request: Request,
    principal: SiteAdminP,
    choice: Annotated[str, Form(max_length=20)],
    revision: Annotated[int, Form(ge=0)],
    site: Annotated[str | None, Form()] = None,
) -> Response:
    name, names = _site_name(request, principal, site, "admin")
    if choice not in AI_CHOICES:
        return await _site_page(
            request, principal, name, names, ai_error=_("Choose one."), status_code=422
        )
    try:
        await set_ai_locations(
            get_runtime(request), name, AI_CHOICES[choice], revision, principal.user_id
        )
    except HTTPException as exc:
        return await _site_page(
            request,
            principal,
            name,
            names,
            ai_error=str(exc.detail),
            status_code=exc.status_code,
        )
    return RedirectResponse(f"/settings/site?site={quote(name)}&ai=1#ai-locations", status_code=303)


def _contacts_back(site: str) -> RedirectResponse:
    return RedirectResponse(
        f"/settings/site?site={quote(site)}&contacts=1#contacts", status_code=303
    )


@router.post("/settings/site/contacts/add")
async def site_contact_add(
    request: Request,
    principal: SiteAdminP,
    revision: Annotated[int, Form(ge=0)],
    role: Annotated[str, Form(max_length=40)],
    name: Annotated[str, Form(max_length=200)] = "",
    phone: Annotated[str, Form(max_length=80)] = "",
    email: Annotated[str, Form(max_length=300)] = "",
    hours: Annotated[str, Form(max_length=120)] = "",
    site: Annotated[str | None, Form()] = None,
) -> Response:
    site_name, names = _site_name(request, principal, site, "admin")
    runtime = get_runtime(request)
    typed = {"role": role, "name": name, "phone": phone, "email": email, "hours": hours}
    current = contacts_view(runtime, site_name)["contacts"]
    try:
        await set_contacts(runtime, site_name, [*current, typed], revision, principal.user_id)
    except HTTPException as exc:
        return await _site_page(
            request,
            principal,
            site_name,
            names,
            contacts_error=str(exc.detail),
            contact_typed=typed,
            status_code=exc.status_code,
        )
    return _contacts_back(site_name)


@router.post("/settings/site/contacts/remove")
async def site_contact_remove(
    request: Request,
    principal: SiteAdminP,
    revision: Annotated[int, Form(ge=0)],
    index: Annotated[int, Form(ge=0, le=100)],
    site: Annotated[str | None, Form()] = None,
) -> Response:
    site_name, names = _site_name(request, principal, site, "admin")
    runtime = get_runtime(request)
    current = contacts_view(runtime, site_name)["contacts"]
    kept = [c for i, c in enumerate(current) if i != index]
    try:
        await set_contacts(runtime, site_name, kept, revision, principal.user_id)
    except HTTPException as exc:
        return await _site_page(
            request,
            principal,
            site_name,
            names,
            contacts_error=str(exc.detail),
            status_code=exc.status_code,
        )
    return _contacts_back(site_name)


def _coordinate(text: str) -> float | None:
    """A decimal degree as typed: a comma works as the decimal mark; empty is none."""
    text = text.strip().replace(",", ".")
    if not text:
        return None
    try:
        return float(text)
    except ValueError:
        raise ValueError(text) from None


@router.post("/settings/site/profile")
async def site_profile_submit(
    request: Request,
    principal: SiteAdminP,
    revision: Annotated[int, Form(ge=0)],
    site: Annotated[str | None, Form()] = None,
    display_name: Annotated[str, Form(max_length=200)] = "",
    address: Annotated[str, Form(max_length=1000)] = "",
    lat: Annotated[str, Form(max_length=40)] = "",
    lon: Annotated[str, Form(max_length=40)] = "",
    timezone: Annotated[str, Form(max_length=100)] = "",
) -> Response:
    name, names = _site_name(request, principal, site, "admin")
    typed = {
        "display_name": display_name,
        "address": address,
        "lat": lat,
        "lon": lon,
        "timezone": timezone,
    }
    try:
        values = {
            "display_name": display_name,
            "address": address,
            "lat": _coordinate(lat),
            "lon": _coordinate(lon),
            "timezone": timezone,
        }
    except ValueError:
        return await _site_page(
            request,
            principal,
            name,
            names,
            profile_error=_("Latitude and longitude are decimal degrees, for example 44.4056."),
            profile_typed=typed,
            status_code=422,
        )
    runtime = get_runtime(request)
    if runtime.settings_store.location_origin(name) == "config":
        values["lat"] = values["lon"] = None  # set in the configuration file, shown locked
    try:
        await set_profile(runtime, name, values, revision, principal.user_id)
    except HTTPException as exc:
        return await _site_page(
            request,
            principal,
            name,
            names,
            profile_error=str(exc.detail),
            profile_typed=typed,
            status_code=exc.status_code,
        )
    return RedirectResponse(f"/settings/site?site={quote(name)}&profile=1#profile", status_code=303)


@router.post("/settings/site/domains/add")
async def site_domain_add(
    request: Request,
    principal: SiteAdminP,
    domain: Annotated[str, Form(max_length=253)],
    revision: Annotated[int, Form(ge=0)],
    site: Annotated[str | None, Form()] = None,
) -> Response:
    """Confirm one suggested name: it joins the list (suggestions are never added alone)."""
    name, names = _site_name(request, principal, site, "admin")
    runtime = get_runtime(request)
    current = runtime.settings_store.domains(name)
    try:
        await set_domains(runtime, name, [*current, domain], revision, principal.user_id)
    except HTTPException as exc:
        return await _site_page(
            request, principal, name, names, error=str(exc.detail), status_code=exc.status_code
        )
    return _back(name)


@router.get("/sources")
@router.get("/sources/{rest:path}")
async def old_sources(request: Request, _p: ReadP, rest: str = "") -> Response:
    target = "/settings/sources" + (f"/{rest}" if rest else "")
    if request.url.query:
        target += f"?{request.url.query}"
    return RedirectResponse(target, status_code=308)


@router.post("/settings/site/branding")
async def site_branding_submit(
    request: Request,
    principal: SiteAdminP,
    revision: Annotated[int, Form(ge=0)],
    site: Annotated[str | None, Form()] = None,
    organisation: Annotated[str, Form(max_length=400)] = "",
    show_on_reports: Annotated[str, Form(max_length=5)] = "",
    remove_logo: Annotated[str, Form(max_length=5)] = "",
    logo: Annotated[UploadFile | None, File()] = None,
) -> Response:
    """The organisation on the site's reports: name, logo, and whether they show."""
    name, names = _site_name(request, principal, site, "admin")
    show = show_on_reports == "on"
    data = None
    if logo is not None and logo.filename:
        data = await logo.read(branding.LOGO_MAX_BYTES + 1)
    try:
        await branding.save(
            get_runtime(request),
            name,
            organisation=organisation,
            show_on_reports=show,
            revision=revision,
            user_id=principal.user_id,
            logo=data,
            remove_logo=remove_logo == "on",
        )
    except branding.BrandingError as exc:
        return await _site_page(
            request,
            principal,
            name,
            names,
            branding_error=exc.detail,
            branding_typed={"organisation": organisation, "show_on_reports": show},
            status_code=exc.status,
        )
    return RedirectResponse(f"/settings/site?site={quote(name)}&brand=1#branding", status_code=303)
