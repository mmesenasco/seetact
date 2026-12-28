# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Settings → Access (ADR 0063): the single sign-on provider, set here or shown read-only
from the configuration file. For an admin of all sites; the same functions as
``/api/v1/settings/access``.
"""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse, Response
from pydantic import ValidationError

from teufelsberg.access_api import (
    AccessBody,
    access_view,
    remove_provider,
    save_access,
    test_access,
)
from teufelsberg.auth import access
from teufelsberg.auth.scopes import Principal, require_scope
from teufelsberg.config import GroupRole
from teufelsberg.i18n import _
from teufelsberg.runtime import get_runtime
from teufelsberg.web.sources import page_ctx
from teufelsberg.web.templating import render
from teufelsberg.web.users import role_labels

router = APIRouter()
AdminP = Annotated[Principal, Depends(require_scope("admin"))]


def mappings_text(rules: list[dict[str, Any]]) -> str:
    return "\n".join(
        f"{r['group']} = {r['role']}" + (f" @ {r['site']}" if r.get("site") else "") for r in rules
    )


def parse_mappings(text: str) -> list[GroupRole]:
    """One rule a line: ``group = role`` or ``group = role @ site``."""
    rules = []
    for n, line in enumerate(text.splitlines()[:200], start=1):
        if not line.strip():
            continue
        if "=" not in line:
            raise ValueError(_("Line {n}: write a group, =, then a role.").format(n=n))
        group, _sep, rest = line.rpartition("=")
        role, _at, site = rest.partition("@")
        try:
            rules.append(
                GroupRole(
                    group=group.strip(),
                    role=role.strip().lower(),  # type: ignore[arg-type]
                    site=site.strip() or None,
                )
            )
        except ValidationError:
            raise ValueError(
                _("Line {n}: the role is viewer, analyst or admin.").format(n=n)
            ) from None
    return rules


async def _page(
    request: Request, principal: Principal, status_code: int = 200, **kw: Any
) -> Response:
    runtime = get_runtime(request)
    view = access_view(runtime, request)
    ctx = await page_ctx(
        request,
        principal,
        a=view,
        mappings=mappings_text(view.get("group_roles") or []),
        roles=role_labels(),
        sites=sorted(runtime.site_ids),
        problems=await access.turn_off_problems(runtime)
        if runtime.settings_store.local_sign_in()
        else [],
        **kw,
    )
    return render(request, "settings_access.html", ctx, status_code=status_code)


@router.get("/settings/access")
async def access_page(request: Request, principal: AdminP) -> Response:
    done = request.query_params.get("done", "")
    shown = ("saved", "removed", "local-on", "local-off")
    return await _page(request, principal, done=done if done in shown else None)


@router.post("/settings/access")
async def access_submit(request: Request, principal: AdminP) -> Response:
    runtime = get_runtime(request)
    form = await request.form()
    typed = {k: str(v)[:2000] for k, v in form.items() if k != "client_secret"}
    try:
        secret = str(form.get("client_secret") or "")[:2000]
        body = AccessBody(
            issuer=typed.get("issuer", "").strip(),
            client_id=typed.get("client_id", "").strip(),
            client_secret=None if form.get("clear_secret") == "on" else secret,
            label=typed.get("label", "").strip() or "single sign-on",
            scopes=typed.get("scopes", "").strip() or "openid email profile",
            groups_claim=typed.get("groups_claim", "").strip() or "groups",
            create_people=form.get("create_people") == "on",
            group_roles=parse_mappings(typed.get("mappings", "")),
            revision=int(typed.get("revision", "0") or 0),
        )
        await save_access(runtime, principal, body)
    except (ValueError, ValidationError) as exc:
        return await _page(request, principal, 422, error=str(exc), typed=typed)
    except HTTPException as exc:
        return await _page(request, principal, exc.status_code, error=str(exc.detail), typed=typed)
    return RedirectResponse("/settings/access?done=saved", status_code=303)


@router.post("/settings/access/remove")
async def access_remove(request: Request, principal: AdminP) -> Response:
    form = await request.form()
    try:
        await remove_provider(get_runtime(request), principal, int(str(form.get("revision") or 0)))
    except HTTPException as exc:
        return await _page(request, principal, exc.status_code, error=str(exc.detail))
    except ValueError as exc:
        return await _page(request, principal, 422, error=str(exc))
    return RedirectResponse("/settings/access?done=removed", status_code=303)


@router.post("/settings/access/local-sign-in")
async def local_sign_in(request: Request, principal: AdminP) -> Response:
    form = await request.form()
    on = form.get("on") == "1"
    try:
        await access.set_local_sign_in(
            get_runtime(request), on, int(str(form.get("revision") or 0)), principal.user_id
        )
    except HTTPException as exc:
        return await _page(request, principal, exc.status_code, error=str(exc.detail))
    except ValueError as exc:
        return await _page(request, principal, 422, error=str(exc))
    return RedirectResponse(
        f"/settings/access?done={'local-on' if on else 'local-off'}", status_code=303
    )


@router.post("/settings/access/test")
async def access_test(request: Request, principal: AdminP) -> Response:
    result = await test_access(get_runtime(request))
    return await _page(request, principal, test=result)
