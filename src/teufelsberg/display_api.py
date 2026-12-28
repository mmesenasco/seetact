# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Displays (ADR 0041): list, pair with a code, revoke. Admins of the display's site
(ADR 0062, point 3)."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import select

from teufelsberg import display, display_data
from teufelsberg.auth.scopes import Principal, require_scope
from teufelsberg.auth.sites import check_new_on, chosen_site, ensure_site, visible_site_ids
from teufelsberg.db.models import Display
from teufelsberg.runtime import Runtime, client_ip, get_runtime

router = APIRouter(prefix="/api/v1")
AdminP = Annotated[Principal, Depends(require_scope("admin", any_site=True))]
DisplayP = Annotated[Principal, Depends(require_scope("display"))]


class PairBody(BaseModel):
    code: str = Field(min_length=1, max_length=32)
    name: str = Field(min_length=1, max_length=display.NAME_MAX)
    site: str = Field(min_length=1, max_length=100)


class DisplayBody(BaseModel):
    picture: Literal["map", "polar"]


def _http(exc: display.DisplayError) -> HTTPException:
    return HTTPException(exc.status, exc.code)


async def administered_display(runtime: Runtime, name: str, p: Principal) -> None:
    """A display of a site the person administers (ADR 0062): another site's is not
    found, like an unknown name."""
    async with runtime.sessionmaker() as s:
        site_ids = set((await s.scalars(select(Display.site_id).where(Display.name == name))).all())
    if not site_ids:
        raise HTTPException(404, "not_found")
    for site_id in site_ids:
        ensure_site(p, site_id, "admin", "not_found")


@router.get("/displays")
async def list_displays(request: Request, p: AdminP) -> list[dict[str, Any]]:
    runtime = get_runtime(request)
    async with runtime.sessionmaker() as s:
        return await display.listing(s, visible_site_ids(runtime, p, "admin"))


@router.post("/displays/pair", status_code=201)
async def pair(request: Request, body: PairBody, p: AdminP) -> dict[str, str]:
    check_new_on(get_runtime(request), p, body.site)
    try:
        await display.approve(get_runtime(request), body.code, body.name, body.site, p.user_id)
    except display.DisplayError as exc:
        raise _http(exc) from exc
    return {"name": body.name.strip(), "site": body.site, "state": "waiting_for_screen"}


@router.patch("/displays/{name}")
async def change(request: Request, name: str, body: DisplayBody, p: AdminP) -> dict[str, str]:
    """What a paired screen shows: the world map or the polar picture."""
    await administered_display(get_runtime(request), name, p)
    try:
        await display.set_picture(
            get_runtime(request).writer, name, body.picture, "user", p.user_id
        )
    except display.DisplayError as exc:
        raise _http(exc) from exc
    return {"name": name, "picture": body.picture}


@router.delete("/displays/{name}", status_code=204)
async def revoke(request: Request, name: str, p: AdminP) -> Response:
    await administered_display(get_runtime(request), name, p)
    try:
        await display.revoke(
            get_runtime(request).writer, name, "user", p.user_id, client_ip(request)
        )
    except display.DisplayError as exc:
        raise _http(exc) from exc
    return Response(status_code=204)


# --- what the display shows ----------------------------------------------------------------


def shown_site(request: Request, principal: Principal, site: str | None) -> str:
    """A paired screen always shows its own site; readers choose (default: the first)."""
    runtime = get_runtime(request)
    if principal.display_site_id is not None:
        for name, site_id in runtime.site_ids.items():
            if site_id == principal.display_site_id:
                return name
        raise HTTPException(404, "site not found")
    return chosen_site(runtime, principal, site)[0]  # the person's sites only (ADR 0062)


async def summary_for(request: Request, principal: Principal, site: str | None) -> dict[str, Any]:
    return await display_data.summary(get_runtime(request), shown_site(request, principal, site))


async def feed_for(
    request: Request, principal: Principal, site: str | None, after: str | None
) -> dict[str, Any]:
    name = shown_site(request, principal, site)
    try:
        return await display_data.feed(get_runtime(request), name, after)
    except display_data.CursorError as exc:
        raise HTTPException(422, "bad cursor") from exc


@router.get("/display/summary")
async def summary(request: Request, p: DisplayP, site: str | None = None) -> dict[str, Any]:
    return await summary_for(request, p, site)


@router.get("/display/feed")
async def feed(
    request: Request, p: DisplayP, site: str | None = None, after: str | None = None
) -> dict[str, Any]:
    return await feed_for(request, p, site, after)
