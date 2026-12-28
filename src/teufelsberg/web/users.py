# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Settings → Users (ADR 0062): people, their roles on all sites and per site, the
identity grant, disabling, a new password, erasing. For an admin of all sites; the
pages use the same functions as ``/api/v1/users``.
"""

from __future__ import annotations

from typing import Annotated, Any, cast
from urllib.parse import quote

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse, Response
from starlette.datastructures import FormData

from teufelsberg import users_api
from teufelsberg.auth.scopes import Principal, require_scope
from teufelsberg.i18n import _
from teufelsberg.runtime import get_runtime
from teufelsberg.users_api import UserCreate, UserPatch
from teufelsberg.web.sources import page_ctx
from teufelsberg.web.templating import render

router = APIRouter()
AdminP = Annotated[Principal, Depends(require_scope("admin"))]

ROLES = ("viewer", "analyst", "admin")
NOTICES = {
    "created": "created",
    "saved": "saved",
    "password": "password",
    "erased": "erased",
    "second-factor": "second-factor",
    "reviewed": "reviewed",
}


def role_labels() -> dict[str, str]:
    return {"viewer": _("Viewer"), "analyst": _("Analyst"), "admin": _("Administrator")}


def _role_of(form: FormData, key: str) -> str | None:
    value = str(form.get(key) or "")
    return value if value in ROLES else None


def _site_roles(form: FormData, sites: list[str]) -> dict[str, str]:
    """``site:<name>`` fields: a role, or empty for none."""
    return {name: _role_of(form, f"site:{name}") or "none" for name in sites}


async def _page(
    request: Request,
    principal: Principal,
    template: str,
    status_code: int = 200,
    **kw: Any,
) -> Response:
    runtime = get_runtime(request)
    ctx = await page_ctx(
        request,
        principal,
        sites=sorted(runtime.site_ids),
        roles=role_labels(),
        **kw,
    )
    return render(request, template, ctx, status_code=status_code)


@router.get("/settings/users")
async def users_page(request: Request, principal: AdminP) -> Response:
    notice = NOTICES.get(request.query_params.get("done", ""))
    return await _page(
        request,
        principal,
        "settings_users.html",
        users=await users_api.user_views(get_runtime(request)),
        notice=notice,
        name=request.query_params.get("name", "")[:100],
    )


@router.get("/settings/users/new")
async def new_user_page(request: Request, principal: AdminP) -> Response:
    return await _page(request, principal, "settings_user.html", u=None, form={})


@router.post("/settings/users/new")
async def new_user_submit(request: Request, principal: AdminP) -> Response:
    runtime = get_runtime(request)
    form = await request.form()
    sites = sorted(runtime.site_ids)
    login = str(form.get("login") or "").strip()[:100]
    password = str(form.get("password") or "")[:1000]
    typed = {
        "login": login,
        "role": _role_of(form, "role"),
        "sites": {k: v for k, v in _site_roles(form, sites).items() if v != "none"},
        "identity": form.get("identity") == "on",
    }
    error = None
    if password != str(form.get("password_again") or ""):
        error = _("The two passwords are not the same.")
    else:
        try:
            body = UserCreate(
                login=login,
                password=password,
                role=cast(Any, typed["role"]),
                sites=cast(Any, typed["sites"]),
                identity=bool(typed["identity"]),
            )
            await users_api.add_user(runtime, principal, body)
        except HTTPException as exc:
            error = str(exc.detail)
        except ValueError:
            error = _("Check the login: it has 1 to 100 characters.")
    if error:
        return await _page(
            request,
            principal,
            "settings_user.html",
            status_code=422,
            u=None,
            form=typed,
            error=error,
        )
    return RedirectResponse(f"/settings/users?done=created&name={quote(login)}", status_code=303)


@router.get("/settings/users/{user_id}")
async def user_page(request: Request, user_id: str, principal: AdminP) -> Response:
    u = await users_api.user_view(get_runtime(request), user_id)
    return await _page(
        request,
        principal,
        "settings_user.html",
        u=u,
        form=u,
        yourself=u["id"] == principal.user_id,
        notice=NOTICES.get(request.query_params.get("done", "")),
    )


async def _user_error(
    request: Request, principal: Principal, user_id: str, error: str, status_code: int
) -> Response:
    u = await users_api.user_view(get_runtime(request), user_id)
    return await _page(
        request,
        principal,
        "settings_user.html",
        status_code=status_code,
        u=u,
        form=u,
        yourself=u["id"] == principal.user_id,
        error=error,
    )


def _back(user_id: str, done: str) -> Response:
    return RedirectResponse(f"/settings/users/{quote(user_id)}?done={done}", status_code=303)


@router.post("/settings/users/{user_id}")
async def user_submit(request: Request, user_id: str, principal: AdminP) -> Response:
    """Save the roles and the identity grant."""
    runtime = get_runtime(request)
    await users_api.user_view(runtime, user_id)
    form = await request.form()
    body = UserPatch(
        role=cast(Any, _role_of(form, "role") or "none"),
        sites=cast(Any, _site_roles(form, sorted(runtime.site_ids))),
        identity=form.get("identity") == "on",
    )
    if body.role == "none" and not any(v != "none" for v in (body.sites or {}).values()):
        return await _user_error(
            request,
            principal,
            user_id,
            _("Give a role on all sites or on at least one site, or disable the person."),
            422,
        )
    try:
        await users_api.patch_user(runtime, principal, user_id, body)
    except HTTPException as exc:
        return await _user_error(request, principal, user_id, str(exc.detail), exc.status_code)
    return _back(user_id, "saved")


@router.post("/settings/users/{user_id}/disable")
async def user_disable(request: Request, user_id: str, principal: AdminP) -> Response:
    return await _set_disabled(request, user_id, principal, True)


@router.post("/settings/users/{user_id}/enable")
async def user_enable(request: Request, user_id: str, principal: AdminP) -> Response:
    return await _set_disabled(request, user_id, principal, False)


async def _set_disabled(
    request: Request, user_id: str, principal: Principal, disabled: bool
) -> Response:
    try:
        await users_api.patch_user(
            get_runtime(request), principal, user_id, UserPatch(disabled=disabled)
        )
    except HTTPException as exc:
        if exc.status_code == 404:
            raise
        return await _user_error(request, principal, user_id, str(exc.detail), exc.status_code)
    return _back(user_id, "saved")


@router.post("/settings/users/{user_id}/password")
async def user_password(request: Request, user_id: str, principal: AdminP) -> Response:
    form = await request.form()
    password = str(form.get("password") or "")[:1000]
    if password != str(form.get("password_again") or ""):
        return await _user_error(
            request, principal, user_id, _("The two passwords are not the same."), 422
        )
    try:
        await users_api.new_password(get_runtime(request), principal, user_id, password)
    except HTTPException as exc:
        if exc.status_code == 404:
            raise
        return await _user_error(request, principal, user_id, str(exc.detail), exc.status_code)
    return _back(user_id, "password")


@router.post("/settings/users/{user_id}/second-factor/reset")
async def user_second_factor_reset(request: Request, user_id: str, principal: AdminP) -> Response:
    try:
        await users_api.reset_second_factor(get_runtime(request), principal, user_id)
    except HTTPException as exc:
        if exc.status_code == 404:
            raise
        return await _user_error(request, principal, user_id, str(exc.detail), exc.status_code)
    return _back(user_id, "second-factor")


@router.post("/settings/users/{user_id}/break-glass")
async def user_break_glass(request: Request, user_id: str, principal: AdminP) -> Response:
    """Mark or unmark an emergency account (ADR 0063, point 4)."""
    form = await request.form()
    try:
        await users_api.patch_user(
            get_runtime(request),
            principal,
            user_id,
            UserPatch(break_glass=form.get("on") == "1"),
        )
    except HTTPException as exc:
        if exc.status_code == 404:
            raise
        return await _user_error(request, principal, user_id, str(exc.detail), exc.status_code)
    return _back(user_id, "saved")


@router.post("/settings/users/{user_id}/break-glass/reviewed")
async def user_break_glass_reviewed(request: Request, user_id: str, principal: AdminP) -> Response:
    await users_api.mark_reviewed(get_runtime(request), principal, user_id)
    return _back(user_id, "reviewed")


@router.post("/settings/users/{user_id}/erase")
async def user_erase(request: Request, user_id: str, principal: AdminP) -> Response:
    runtime = get_runtime(request)
    u = await users_api.user_view(runtime, user_id)
    form = await request.form()
    if str(form.get("confirm") or "").strip() != u["login"]:
        return await _user_error(
            request,
            principal,
            user_id,
            _("Type the login exactly to erase the person."),
            422,
        )
    try:
        await users_api.remove_user(runtime, principal, user_id)
    except HTTPException as exc:
        return await _user_error(request, principal, user_id, str(exc.detail), exc.status_code)
    return RedirectResponse("/settings/users?done=erased", status_code=303)
