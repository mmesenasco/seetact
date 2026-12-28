# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Settings → Exceptions (ADR 0038): the scoped exceptions of every site.

Viewing needs ``read``, like the API list; renewing and removing need ``operate``
on the exception's site and a CSRF token. Each person sees their own sites (ADR 0062).
Exceptions are added from an event page.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse, Response

from teufelsberg import scoped_exceptions_api
from teufelsberg.auth.scopes import Principal, require_scope
from teufelsberg.auth.sites import visible_sites
from teufelsberg.runtime import get_runtime
from teufelsberg.web import views
from teufelsberg.web.sources import page_ctx
from teufelsberg.web.templating import render

router = APIRouter()
ReadP = Annotated[Principal, Depends(require_scope("read"))]
OperateP = Annotated[Principal, Depends(require_scope("operate"))]


@router.get("/settings/exceptions")
async def exceptions(request: Request, principal: ReadP) -> Response:
    runtime = get_runtime(request)
    now = datetime.now(UTC)
    sites: list[dict[str, Any]] = []
    every: list[dict[str, Any]] = []
    for name, site_id in visible_sites(runtime, principal).items():
        items = await scoped_exceptions_api.list_exceptions(runtime, principal, name)
        for x in items:
            x["expires_text"] = views.clock(datetime.fromisoformat(x["expires_at"]), now)
            x["last_text"] = (
                views.clock(datetime.fromisoformat(x["last_matched_at"]), now)
                if x["last_matched_at"]
                else None
            )
        # the ones about to expire first, then by expiry
        items.sort(key=lambda x: (not x.get("expiring_soon"), x["expires_at"]))
        sites.append(
            {
                "name": name,
                "exceptions": items,
                "can_operate": principal.can("operate", site_id),
            }
        )
        every.extend(items)
    ctx = await page_ctx(
        request,
        principal,
        sites=sites,
        total=len(every),
        soon=sum(1 for x in every if x.get("expiring_soon")),
        multi_site=len(sites) > 1,
        saved=request.query_params.get("saved") == "1",
    )
    return render(request, "settings_exceptions.html", ctx)


@router.post("/settings/exceptions/{site}/{exception_id}/renew")
async def renew(
    request: Request,
    principal: OperateP,
    site: str,
    exception_id: str,
    days: Annotated[int, Form(ge=1, le=180)],
) -> Response:
    await scoped_exceptions_api.renew_exception(
        get_runtime(request), principal, site, exception_id, days
    )
    return RedirectResponse("/settings/exceptions?saved=1", status_code=303)


@router.post("/settings/exceptions/{site}/{exception_id}/remove")
async def remove(request: Request, principal: OperateP, site: str, exception_id: str) -> Response:
    await scoped_exceptions_api.remove_exception(
        get_runtime(request), principal, site, exception_id
    )
    return RedirectResponse("/settings/exceptions?saved=1", status_code=303)
