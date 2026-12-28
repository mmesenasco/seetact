# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The live display (ADR 0041): the pairing screen, the display page, and Settings → Displays.

``/display`` and ``/display/data/...`` need the ``display`` scope, which readers hold
and a paired screen holds alone; an anonymous browser gets the pairing screen instead of
the login page. ``/display/pair`` is the only anonymous route besides the health checks:
it returns a code, never data, and is rate-limited.
"""

from __future__ import annotations

from typing import Annotated, Any
from urllib.parse import quote

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response

from teufelsberg import display, display_api
from teufelsberg.auth.scopes import Principal, optional_scope, require_scope
from teufelsberg.auth.sites import check_new_on, chosen_site, visible_sites
from teufelsberg.db.models import SiteState
from teufelsberg.display_api import feed_for, summary_for
from teufelsberg.i18n import _
from teufelsberg.mapproj import CROP_VIEWBOX
from teufelsberg.runtime import client_ip, get_runtime
from teufelsberg.web.sources import page_ctx
from teufelsberg.web.templating import render

router = APIRouter()
ViewerP = Annotated[Principal | None, Depends(optional_scope("display"))]
# an admin of the display's site; each handler checks it (ADR 0062, point 3)
AdminP = Annotated[Principal, Depends(require_scope("admin", any_site=True))]


def _error(code: str) -> str:
    return {
        "not_found": _("No screen is waiting with this code. Codes expire after 10 minutes."),
        "name_taken": _("Another display already has this name."),
        "bad_name": _("Use letters, digits, dots, dashes and underscores, at most 64."),
        "bad_picture": _("Choose the map or the polar picture."),
        "unknown_site": _("There is no such site."),
    }[code]


def _cookie_secure(request: Request) -> bool:
    return get_runtime(request).settings.secure_cookies


async def _state(request: Request, principal: Principal) -> dict[str, Any]:
    runtime = get_runtime(request)
    if principal.display_site_id is not None:
        site_id = principal.display_site_id
        site = next((n for n, i in runtime.site_ids.items() if i == site_id), "")
    else:
        site, site_id = chosen_site(runtime, principal, request.query_params.get("site") or None)
    async with runtime.sessionmaker() as s:
        st = await s.get(SiteState, site_id)
    profile = runtime.settings_store.profile(site)
    return {
        "site": site,
        "label": profile.display_name or site,
        "timezone": profile.timezone or "UTC",
        "name": principal.display_name,
        "level": st.level if st else None,
        "confidence": st.confidence if st else "unknown",
    }


@router.get("/display")
async def page(request: Request, principal: ViewerP) -> Response:
    if principal is None:
        return render(request, "display.html", {"nav": False, "pairing": True})
    state = await _state(request, principal)
    if principal.display_name is not None:
        async with get_runtime(request).sessionmaker() as s:
            picture = await display.picture_of(s, principal.display_name)
    else:  # a reader may preview either picture; the map by default
        asked = request.query_params.get("picture", "map")
        picture = asked if asked in display.PICTURES else "map"
    ctx = {
        "picture": picture,
        "nav": False,
        "pairing": False,
        "state": state,
        "signed_in": principal.via != "display",
        "texts": _texts(),
        "map_viewbox": CROP_VIEWBOX,
    }
    return render(request, "display.html", ctx)


def _texts() -> dict[str, Any]:
    """Every sentence the page's script shows, translated here (docs/design/ui-ia.md)."""
    return {
        "level": _("Level {level}"),
        "no_level": _("No level"),
        "confidence": _("confidence {confidence}"),
        "stale": _(
            "These figures are from {time} UTC and are not updating. Check the connection "
            "to seetact."
        ),
        "no_map": _(
            "No geolocation file yet: countries cannot be shown. See Settings, then Displays."
        ),
        "partial": _("Only the busiest addresses are placed on the map."),
        "polar_km": _("{n} km"),
        "polar_farther": _("farther"),
        "polar_north": _("N"),
        "polar_no_site": _(
            "The site has no location, so directions cannot be drawn. Set it in Settings, "
            "then Site."
        ),
        "feed_line": _("{actor} ({country}) on {target}"),
        "feed_line_no_country": _("{actor} on {target}"),
        "feed_from": _("{actor} ({country})"),
        "feed_from_no_country": _("{actor}"),
        "feed_out": _("{actor} reached {peer} ({country})"),
        "feed_out_no_country": _("{actor} reached {peer}"),
        "blocked": _("blocked"),
        "not_blocked": _("not blocked"),
        "seen": _("seen"),
        "seen_long": _(
            "Seen, not stopped here: this source only watches, so it cannot say what "
            "another tool did next."
        ),
        "aimed": _("aimed at you"),
        "inside": _("sign inside"),
        "advancing": _("moving inside"),
        "inside_none": _("No sign of it"),
        "inside_one": _("1 sign inside"),
        "inside_many": _("{n} signs inside"),
        "inside_sources": _("not every source is reporting"),
        "inside_unwatched": _("no tool watches the inside"),
        "source_started": _("{name} started"),
        "source_stopped": _("{name} stopped"),
        "source_blocked": _("{n} hostile events in 24 hours, {blocked} blocked"),
        "new_source_one": _("1 event is from {name}, new this week: you see more than before."),
        "new_source": _("{n} events are from {name}, new this week: you see more than before."),
        "new_sources": _(
            "{n} events are from sources new this week ({names}): you see more than before."
        ),
        "seetact_open_one": _(
            "seetact itself: 1 change or attempt to look at in seetact. It is not an "
            "attack on your tools and is not counted here."
        ),
        "seetact_open_many": _(
            "seetact itself: {n} changes or attempts to look at in seetact. They are not "
            "attacks on your tools and are not counted here."
        ),
        "dismissed": _("dismissed"),
        "expected": _("expected"),
        "no_events": _("No events in the last 24 hours."),
        "receiving": _("receiving"),
        "kev": _("known-exploited vulnerabilities: {n}"),
        "decoys": _("decoys touched: {n}"),
        "outbound_more": _("and {n} more"),
        "unmapped_one": _("1 event names no tactic."),
        "unmapped": _("{n} events name no tactic."),
        "tactics_partial": _("Hatched: no connected tool reports this tactic."),
        "today": _("today"),
        "rhythm_scale": _("fewer"),
        "rhythm_more": _("more"),
        "rhythm_highest": _("highest: {n}"),
        "rhythm_highest_at": _(
            "The busiest hour of the week: {n} hostile events, {day} at {hour}:00 (outlined)."
        ),
        "rhythm_cell": _("{day} {hour}:00, {n} hostile events"),
        "rhythm_empty": _("No hostile events in the last seven days."),
        "weekdays": [_("Mon"), _("Tue"), _("Wed"), _("Thu"), _("Fri"), _("Sat"), _("Sun")],
        "tactic_seen": _("{name}: {n} events"),
        "tactic_quiet": _("{name}: watched, nothing seen"),
        "tactic_unwatched": _("{name}: no connected tool reports this tactic"),
        "repeated": _("×{n}"),  # noqa: RUF001 - the multiplication sign is meant
        "types_more": _("+{n} more"),
        "c2": _("C2"),
        "scanner": _("research scanner ({name})"),
        "feed_addresses": _("{actor} ×{n} addresses"),  # noqa: RUF001 - the sign is meant
        "orgs_none": _("No organisation known for today's addresses."),
        "orgs_unavailable": _(
            "No organisation database yet: who announces an address cannot be shown. See "
            "Settings, then Displays."
        ),
        "orgs_addresses": _("{n} addresses."),
        "orgs_one_address": _("One address."),
        "orgs_scanners": _("{n} of them are research scanners."),
        "listed": _("listed"),
        "hover_places": _("From {places}"),
        "hover_events": _("{n} hostile events from {addresses} addresses in 24 hours"),
        "hover_events_one_address": _("{n} hostile events from one address in 24 hours"),
        "hover_one_event": _("One hostile event in 24 hours"),
        "hover_blocked": _("{n} blocked"),
        "hover_look": _("At least one of them is to look at."),
        "hover_listed": _("{n} from addresses on a list: {lists}"),
        "hover_listed_unnamed": _("{n} from addresses on a list"),
        "hover_types": _("Most frequent: {types}"),
        "hover_last": _("Last event at {time}"),
        "raised": _("raised the level"),
        "correlated": _("part of a correlation"),
        "age_hours": _("{n} h ago"),
        "age_minutes": _("{n} min ago"),
        "age_just_now": _("just now"),
        "peak": _("{n} an hour at {time}"),
        "band_level": _("Level {level}"),
        "band_unknown": _("no level"),
        "hour_cell": _("{time}: {n} hostile events, level {level}"),
        "hour_cell_unknown": _("{time}: {n} hostile events, no level"),
        "now": _("now"),
        "source_ok": _("{name} ok"),
        "source_stale": _("{name} silent"),
        "source_error": _("{name} failing"),
        "source_other": _("{name} {status}"),
        "source_age": _("{source}, {age}"),
        "source_unknown": _("{source}, liveness unknown"),
        "age_min": _("{n} min"),
        "age_h": _("{n} h"),
        "age_d": _("{n} d"),
        "age_now": _("now"),
        "tactics": [
            _("Recon"),
            _("Resource dev"),
            _("Initial access"),
            _("Execution"),
            _("Persistence"),
            _("Privilege esc."),
            _("Defense evasion"),
            _("Credential access"),
            _("Discovery"),
            _("Lateral move"),
            _("Collection"),
            _("Command and control"),
            _("Exfiltration"),
            _("Impact"),
        ],
    }


def _unauthenticated() -> Response:
    return JSONResponse({"detail": "authentication required"}, status_code=401)


@router.get("/display/data/summary")
async def data_summary(request: Request, principal: ViewerP, site: str | None = None) -> Response:
    """The summary for a screen, under /display where its cookie is sent."""
    if principal is None:
        return _unauthenticated()
    data = await summary_for(request, principal, site)
    if principal.display_name is not None:
        # a screen learns here when an administrator chose another picture for it
        async with get_runtime(request).sessionmaker() as s:
            data = {**data, "picture": await display.picture_of(s, principal.display_name)}
    return JSONResponse(data)


@router.get("/display/data/feed")
async def data_feed(
    request: Request, principal: ViewerP, site: str | None = None, after: str | None = None
) -> Response:
    if principal is None:
        return _unauthenticated()
    return JSONResponse(await feed_for(request, principal, site, after))


@router.post("/display/pair")
async def ask(request: Request) -> Response:
    runtime = get_runtime(request)
    try:
        code, claim = await display.start_pairing(
            runtime, client_ip(request), request.headers.get("user-agent", "")
        )
    except display.PairingRefused:
        return render(request, "display_pair.html", {"refused": True}, status_code=429)
    resp = render(request, "display_pair.html", {"code": code, "refused": False})
    resp.set_cookie(
        display.CLAIM_COOKIE,
        claim,
        httponly=True,
        secure=_cookie_secure(request),
        samesite="strict",
        path=display.COOKIE_PATH,
        max_age=int(display.PAIRING_TTL.total_seconds()),
    )
    return resp


@router.get("/display/pair")
async def poll(request: Request) -> Response:
    runtime = get_runtime(request)
    secret = request.cookies.get(display.CLAIM_COOKIE, "")
    claimed = await display.claim(runtime, secret)
    if claimed is None:
        if await display.waiting(runtime, secret):
            return render(request, "display_wait.html", {})
        # expired, or this browser never asked: start again with a new code
        return Response(status_code=200, headers={"HX-Redirect": "/display"})
    resp = Response(status_code=200, headers={"HX-Redirect": "/display"})
    resp.set_cookie(
        display.DISPLAY_COOKIE,
        claimed.token,
        httponly=True,
        secure=_cookie_secure(request),
        samesite="strict",
        path=display.COOKIE_PATH,
        max_age=display.DISPLAY_COOKIE_MAX_AGE,
    )
    resp.delete_cookie(display.CLAIM_COOKIE, path=display.COOKIE_PATH)
    return resp


# --- Settings → Displays -------------------------------------------------------------------


async def _settings_page(
    request: Request,
    principal: Principal,
    *,
    pending: dict[str, Any] | None = None,
    error: str | None = None,
    status_code: int = 200,
) -> Response:
    runtime = get_runtime(request)
    await display.purge(runtime)
    mine = visible_sites(runtime, principal, "admin")
    async with runtime.sessionmaker() as s:
        displays = await display.listing(s, set(mine.values()))
        confirmed = await display.confirmed(s, set(mine.values()))
    ctx = await page_ctx(
        request,
        principal,
        displays=displays,
        confirmed=confirmed,
        geo=runtime.geoip.status() if runtime.geoip is not None else None,
        sites=list(mine),
        pending=pending,
        error=error,
        saved=request.query_params.get("saved") == "1",
        revoked=request.query_params.get("revoked"),
    )
    return render(request, "settings_displays.html", ctx, status_code=status_code)


@router.get("/settings/displays")
async def settings_displays(request: Request, principal: AdminP) -> Response:
    return await _settings_page(request, principal)


@router.post("/settings/displays/check")
async def settings_check(
    request: Request, principal: AdminP, code: Annotated[str, Form(max_length=32)]
) -> Response:
    row = await display.pending(get_runtime(request), code)
    if row is None:
        return await _settings_page(request, principal, error=_error("not_found"), status_code=404)
    shown = {
        "code": code.strip().upper(),
        "ip": row.ip,
        "user_agent": row.user_agent,
        "created_at": row.created_at,
    }
    return await _settings_page(request, principal, pending=shown)


@router.post("/settings/displays/pair")
async def settings_pair(
    request: Request,
    principal: AdminP,
    code: Annotated[str, Form(max_length=32)],
    name: Annotated[str, Form(max_length=display.NAME_MAX)],
    site: Annotated[str, Form(max_length=100)],
) -> Response:
    check_new_on(get_runtime(request), principal, site)
    try:
        await display.approve(get_runtime(request), code, name, site, principal.user_id)
    except display.DisplayError as exc:
        return await _settings_page(
            request, principal, error=_error(exc.code), status_code=exc.status
        )
    return RedirectResponse("/settings/displays?saved=1", status_code=303)


@router.post("/settings/displays/{name}/picture")
async def settings_picture(
    request: Request, name: str, principal: AdminP, picture: Annotated[str, Form(max_length=16)]
) -> Response:
    await display_api.administered_display(get_runtime(request), name, principal)
    try:
        await display.set_picture(
            get_runtime(request).writer, name, picture, "user", principal.user_id
        )
    except display.DisplayError as exc:
        return await _settings_page(
            request, principal, error=_error(exc.code), status_code=exc.status
        )
    return RedirectResponse("/settings/displays?saved=1", status_code=303)


@router.post("/settings/displays/{name}/revoke")
async def settings_revoke(request: Request, name: str, principal: AdminP) -> Response:
    await display_api.administered_display(get_runtime(request), name, principal)
    try:
        await display.revoke(
            get_runtime(request).writer, name, "user", principal.user_id, client_ip(request)
        )
    except display.DisplayError as exc:
        return await _settings_page(
            request, principal, error=_error(exc.code), status_code=exc.status
        )
    return RedirectResponse(f"/settings/displays?revoked={quote(name)}", status_code=303)
