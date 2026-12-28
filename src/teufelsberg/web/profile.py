# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Your profile (ADR 0062): your roles, your password, your other sessions and your API
tokens. Every signed-in person has one; the page uses the same functions as
``/api/v1/me`` and ``/api/v1/tokens``.
"""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse, Response

from teufelsberg import api, me_api
from teufelsberg.auth import second_factor, totp
from teufelsberg.auth.scopes import Principal, require_scope
from teufelsberg.auth.second_factor_routes import qr_svg
from teufelsberg.auth.sites import visible_sites
from teufelsberg.i18n import _
from teufelsberg.runtime import get_runtime
from teufelsberg.web.sources import page_ctx
from teufelsberg.web.templating import render
from teufelsberg.web.users import role_labels

router = APIRouter()
ReadP = Annotated[Principal, Depends(require_scope("read"))]

TOKEN_SCOPES = ("read", "operate", "admin", "identity")
DONE = (
    "password",
    "sessions",
    "revoked",
    "recovery",
    "removed",
    "linked",
    "unlinked",
    "no-password",
    "key-removed",
)


def scope_labels() -> dict[str, str]:
    return {
        "read": _("Read"),
        "operate": _("Act on events"),
        "admin": _("Administer"),
        "identity": _("See account names"),
    }


async def _page(
    request: Request, principal: Principal, status_code: int = 200, **kw: Any
) -> Response:
    runtime = get_runtime(request)
    ctx = await page_ctx(
        request,
        principal,
        section="profile",
        me=await me_api.me(runtime, principal),
        tokens=await api.token_list(runtime, principal),
        roles=role_labels(),
        scope_labels=scope_labels(),
        token_scopes=[x for x in TOKEN_SCOPES if x in principal.scopes],
        token_sites=list(visible_sites(get_runtime(request), principal)),
        sso=runtime.sso.current(),
        **kw,
    )
    return render(request, "profile.html", ctx, status_code=status_code)


@router.get("/profile")
async def profile(request: Request, principal: ReadP) -> Response:
    done = request.query_params.get("done", "")
    return await _page(request, principal, done=done if done in DONE else None)


@router.post("/profile/password")
async def profile_password(request: Request, principal: ReadP) -> Response:
    form = await request.form()
    new = str(form.get("password") or "")[:1000]
    if new != str(form.get("password_again") or ""):
        return await _page(
            request,
            principal,
            422,
            password_error=_("The two new passwords are not the same."),
        )
    try:
        await me_api.change_password(
            get_runtime(request), principal, str(form.get("current") or "")[:1000], new
        )
    except HTTPException as exc:
        if exc.status_code == 401:
            return RedirectResponse("/login", status_code=303)
        message = (
            _("The current password is not right.") if exc.status_code == 403 else str(exc.detail)
        )
        return await _page(request, principal, exc.status_code, password_error=message)
    return RedirectResponse("/profile?done=password", status_code=303)


@router.post("/profile/sessions")
async def profile_sessions(request: Request, principal: ReadP) -> Response:
    await me_api.end_my_other_sessions(request, principal)
    return RedirectResponse("/profile?done=sessions", status_code=303)


@router.post("/profile/tokens")
async def profile_new_token(request: Request, principal: ReadP) -> Response:
    form = await request.form()
    name = str(form.get("name") or "").strip()[:100]
    scopes = [x for x in TOKEN_SCOPES if form.get(f"scope:{x}") == "on"]
    # only these of the person's sites; none ticked: all of them (ADR 0062, point 6)
    sites = sorted({str(x) for x in form.getlist("sites")})[:200] or None
    if not name or not scopes:
        return await _page(
            request,
            principal,
            422,
            token_error=_("Give the token a name and at least one permission."),
        )
    try:
        info, raw = await api.make_token(request, principal, name, scopes, sites)
    except HTTPException as exc:
        return await _page(request, principal, exc.status_code, token_error=str(exc.detail))
    return await _page(request, principal, 201, created={**info, "token": raw})


@router.post("/profile/tokens/{token_id}/revoke")
async def profile_revoke_token(request: Request, token_id: str, principal: ReadP) -> Response:
    await api.end_token(request, principal, token_id)
    return RedirectResponse("/profile?done=revoked", status_code=303)


# --- second factor (ADR 0063) -------------------------------------------------------------


async def _setup_page(
    request: Request, principal: Principal, status_code: int = 200, **kw: Any
) -> Response:
    runtime = get_runtime(request)
    writer = runtime.writer
    secret = await second_factor.pending_secret(writer, principal.user_id)
    if secret is None:
        try:
            secret = await second_factor.start_enrolment(writer, principal.user_id)
        except second_factor.SecondFactorError:
            return RedirectResponse("/profile", status_code=303)
    me = await me_api.me(runtime, principal)
    ctx = await page_ctx(
        request,
        principal,
        section="profile",
        secret=secret,
        qr=qr_svg(totp.provisioning_uri(secret, me["login"])),
        **kw,
    )
    return render(request, "profile_second_factor.html", ctx, status_code=status_code)


@router.post("/profile/security-keys/{key_id}/remove")
async def security_key_remove(request: Request, key_id: str, principal: ReadP) -> Response:
    try:
        await me_api.remove_key(get_runtime(request), principal, key_id)
    except HTTPException as exc:
        return await _page(
            request,
            principal,
            exc.status_code,
            security_key_error=_(
                "This seetact requires a security key for you: add another before removing "
                "this one."
            )
            if exc.status_code == 409
            else _("No such key."),
        )
    return RedirectResponse("/profile?done=key-removed", status_code=303)


@router.get("/profile/second-factor")
async def second_factor_form(request: Request, principal: ReadP) -> Response:
    return await _setup_page(request, principal)


@router.post("/profile/second-factor")
async def second_factor_confirm(request: Request, principal: ReadP) -> Response:
    form = await request.form()
    try:
        codes = await second_factor.confirm_enrolment(
            get_runtime(request).writer, principal.user_id, str(form.get("code") or "")[:64]
        )
    except second_factor.SecondFactorError:
        return await _setup_page(
            request,
            principal,
            422,
            error=_("The code is not right. Enter the code the app shows now."),
        )
    return render(
        request, "recovery_codes.html", {"codes": codes, "next_url": "/profile", "nav": False}
    )


@router.post("/profile/second-factor/codes")
async def second_factor_codes(request: Request, principal: ReadP) -> Response:
    form = await request.form()
    try:
        codes = await second_factor.new_codes(
            get_runtime(request).writer, principal.user_id, str(form.get("code") or "")[:64]
        )
    except second_factor.SecondFactorError:
        return await _page(
            request,
            principal,
            422,
            second_factor_error=_("The code from the app is not right."),
        )
    return render(
        request, "recovery_codes.html", {"codes": codes, "next_url": "/profile", "nav": False}
    )


@router.post("/profile/second-factor/remove")
async def second_factor_remove(request: Request, principal: ReadP) -> Response:
    runtime = get_runtime(request)
    me = await me_api.me(runtime, principal)
    if me["second_factor_required"]:
        return await _page(
            request,
            principal,
            409,
            second_factor_error=_(
                "This seetact requires a second factor for you: you can renew the "
                "recovery codes, not turn it off."
            ),
        )
    form = await request.form()
    code = str(form.get("code") or "")[:64]
    if await second_factor.check(runtime.writer, principal.user_id, code) is None:
        return await _page(
            request,
            principal,
            422,
            second_factor_error=_("The code is not right."),
        )
    await second_factor.remove(runtime.writer, principal.user_id, principal.user_id)
    return RedirectResponse("/profile?done=removed", status_code=303)
