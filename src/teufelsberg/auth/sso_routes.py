# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Signing in with the single sign-on provider (ADR 0063, points 2 and 3), and linking
one's own account to it from the profile.

- ``/login/oidc`` sends the browser to the provider with PKCE, ``state`` and ``nonce``,
  kept in a sealed cookie for ten minutes; ``/login/oidc/callback`` checks them, trades
  the code for an ID token and verifies it.
- A person is found by the provider's subject (``sub``), stored as their external
  identity. Nobody is matched by email or user name: a person links their own account
  once, from their profile, while signed in.
- With ``create_people`` a person the provider knows and whose groups give a role is
  created at their first sign-in; their roles then follow the groups at every sign-in.
- The second factor is the provider's business for these sign-ins. A disabled person
  stays out. Every outcome is audited, failures with a snake_case reason only.
"""

from __future__ import annotations

import secrets
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse, Response
from sqlalchemy import select

from teufelsberg.auth.oidc import OidcError, pkce_pair
from teufelsberg.auth.routes import _session_cookie
from teufelsberg.auth.scopes import Principal, require_scope
from teufelsberg.auth.sessions import create_session
from teufelsberg.auth.sso import open_state, roles_from_groups, seal_state
from teufelsberg.bootstrap import NO_PASSWORD, UserError, change_user, create_user
from teufelsberg.db.models import User
from teufelsberg.evidence.chain import GLOBAL_CHAIN
from teufelsberg.i18n import _
from teufelsberg.runtime import Runtime, client_ip, get_runtime
from teufelsberg.vault import PII
from teufelsberg.web.templating import render

router = APIRouter()
ReadP = Annotated[Principal, Depends(require_scope("read"))]

STATE_COOKIE = "tb_sso"
CALLBACK = "/login/oidc/callback"


def redirect_uri(request: Request) -> str:
    """Where the provider sends the browser back; register it at the provider."""
    runtime = get_runtime(request)
    base = runtime.settings.server.public_url or str(request.base_url)
    return base.rstrip("/") + CALLBACK


def external_id(issuer: str, sub: str) -> str:
    return f"{issuer.rstrip('/')}#{sub}"[:255]


async def _start(request: Request, link: str | None) -> Response:
    runtime = get_runtime(request)
    client, cfg = runtime.sso.client(), runtime.sso.current()
    if client is None or cfg is None:
        return RedirectResponse("/login", status_code=303)
    verifier, challenge = pkce_pair()
    state, nonce = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
    try:
        url = await client.authorization_url(
            redirect_uri(request), cfg.scopes, state, nonce, challenge
        )
    except OidcError as exc:
        return _failed(request, exc.code)
    resp = RedirectResponse(url, status_code=303)
    resp.set_cookie(
        STATE_COOKIE,
        seal_state(
            runtime.vault, {"state": state, "nonce": nonce, "verifier": verifier, "link": link}
        ),
        httponly=True,
        secure=runtime.settings.secure_cookies,
        samesite="lax",  # the provider's redirect back is a top-level GET from its site
        max_age=600,
        path="/login/oidc",
    )
    return resp


def _failed(request: Request, reason: str, status: int = 401) -> Response:
    messages = {
        "not_linked": _(
            "Your single sign-on account is not linked to a person in seetact. Ask an "
            "administrator to add you, then link it from your profile."
        ),
        "no_role": _("Your groups at the provider give no access to seetact."),
        "disabled": _("Your account is disabled. Ask an administrator."),
        "already_linked": _("That single sign-on account is linked to another person."),
    }
    message = messages.get(
        reason, _("Single sign-on did not work. Try again, or sign in with your password.")
    )
    return render(
        request,
        "login_failed.html",
        {"nav": False, "error": message, "reason": reason},
        status_code=status,
    )


@router.get("/login/oidc")
async def sign_in(request: Request) -> Response:
    return await _start(request, None)


async def _audit_failure(runtime: Runtime, request: Request, reason: str) -> None:
    await runtime.writer.append_audit(
        chain_id=GLOBAL_CHAIN,
        site_id=None,
        actor_type="system",
        actor_id="system",
        action="auth.sso_failed",
        subject="login",
        details={"reason": reason, "client_ip": PII("ip", client_ip(request))},
    )


@router.get(CALLBACK)
async def callback(request: Request) -> Response:
    runtime = get_runtime(request)
    state = open_state(runtime.vault, request.cookies.get(STATE_COOKIE, ""))
    params = request.query_params
    client, cfg = runtime.sso.client(), runtime.sso.current()
    reason: str | None = None
    claims: dict[str, Any] = {}
    if state is None or client is None or cfg is None:
        reason = "no_sign_in_started"
    elif not secrets.compare_digest(str(state.get("state")), params.get("state", "")):
        reason = "wrong_state"
    elif params.get("error"):
        reason = "provider_refused"
    elif not params.get("code"):
        reason = "no_code"
    else:
        try:
            token = await client.exchange(
                params["code"][:2000], redirect_uri(request), str(state["verifier"])
            )
            claims = await client.verify(token, str(state["nonce"]))
        except OidcError as exc:
            reason = exc.code
    if reason is not None or cfg is None:
        await _audit_failure(runtime, request, reason or "not_configured")
        resp = _failed(request, reason or "not_configured")
        resp.delete_cookie(STATE_COOKIE, path="/login/oidc")
        return resp
    ext = external_id(cfg.issuer, str(claims["sub"]))
    if state and state.get("link"):
        # the session cookie is SameSite=Strict: this request, coming back from the
        # provider's site, does not carry it. One more step from our own page does.
        sealed = seal_state(runtime.vault, {"link": str(state["link"]), "ext": ext})
        resp = _onward(request, f"/profile/sso/finish?r={sealed}")
    else:
        resp = await _sign_in(request, runtime, ext, claims)
    resp.delete_cookie(STATE_COOKIE, path="/login/oidc")
    return resp


def _onward(request: Request, url: str) -> Response:
    """A page that moves on to ``url`` by itself: a navigation started on our own site,
    so the browser sends the Strict session cookie with it."""
    return render(request, "login_onward.html", {"nav": False, "url": url})


@router.get("/profile/sso/finish")
async def finish_link(request: Request, principal: ReadP, r: str = "") -> Response:
    """Linking from the profile, for the person signed in in this browser only. The sealed
    ``r`` names the person and the provider's account: it cannot be made elsewhere, and it
    lasts ten minutes."""
    runtime = get_runtime(request)
    done = open_state(runtime.vault, r[:4000])
    if done is None or principal.via != "session" or done.get("link") != principal.user_id:
        await _audit_failure(runtime, request, "link_without_session")
        return _failed(request, "link_without_session")
    return await _link(request, runtime, principal.user_id, str(done["ext"]))


async def _link(request: Request, runtime: Runtime, user_id: str, ext: str) -> Response:
    async with runtime.sessionmaker.begin() as s:
        other = await s.scalar(select(User.id).where(User.external_id == ext))
        if other is not None and other != user_id:
            reason = "already_linked"
        else:
            user = await s.get(User, user_id)
            assert user is not None
            user.external_id = ext
            reason = ""
    if reason:
        await _audit_failure(runtime, request, reason)
        return _failed(request, reason, 409)
    await runtime.writer.append_audit(
        chain_id=GLOBAL_CHAIN,
        site_id=None,
        actor_type="user",
        actor_id=user_id,
        action="user.sso_linked",
        subject=f"user:{user_id}",
        details={},
    )
    return RedirectResponse("/profile?done=linked", status_code=303)


def _login_name(claims: dict[str, Any]) -> str:
    for key in ("preferred_username", "email", "sub"):
        value = claims.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()[:90]
    return "person"


async def _sign_in(
    request: Request, runtime: Runtime, ext: str, claims: dict[str, Any]
) -> Response:
    cfg = runtime.sso.current()
    assert cfg is not None
    async with runtime.sessionmaker() as s:
        user = (await s.execute(select(User).where(User.external_id == ext))).scalar_one_or_none()
    sites = sorted(runtime.site_ids)
    role, per_site = roles_from_groups(cfg, claims.get(cfg.groups_claim), sites)
    if user is None:
        if not cfg.create_people or (role is None and not per_site):
            reason = "not_linked" if not cfg.create_people else "no_role"
            await _audit_failure(runtime, request, reason)
            return _failed(request, reason)
        user_id = await _create(runtime, claims, ext, role, per_site)
    else:
        if user.disabled or user.erased_at is not None:
            await _audit_failure(runtime, request, "disabled")
            return _failed(request, "disabled", 403)
        user_id = user.id
        if user.roles_from_provider:  # roles follow the groups at every sign-in
            if role is None and not per_site:
                await _audit_failure(runtime, request, "no_role")
                return _failed(request, "no_role", 403)
            try:
                await change_user(
                    runtime.writer,
                    user_id,
                    "sso",
                    role=role or "none",
                    sites={name: per_site.get(name, "none") for name in sites},
                )
            except UserError:
                await _audit_failure(runtime, request, "roles_refused")
                return _failed(request, "roles_refused", 409)
    async with runtime.sessionmaker.begin() as s:
        fresh = await s.get(User, user_id)
        assert fresh is not None
        fresh.last_login_at = datetime.now(UTC)
        raw = await create_session(s, fresh, runtime.settings.auth, method="sso")
    await runtime.writer.append_audit(
        chain_id=GLOBAL_CHAIN,
        site_id=None,
        actor_type="user",
        actor_id=user_id,
        action="auth.login",
        subject=f"user:{user_id}",
        details={"client_ip": PII("ip", client_ip(request)), "via": "sso"},
    )
    resp = _onward(request, "/")
    _session_cookie(resp, runtime, raw)
    return resp


async def _create(
    runtime: Runtime,
    claims: dict[str, Any],
    ext: str,
    role: str | None,
    per_site: dict[str, str],
) -> str:
    base = _login_name(claims)
    for n in range(1, 50):
        login = base if n == 1 else f"{base}-{n}"
        try:
            return await create_user(
                runtime.writer, login, None, role, False, "sso", sites=per_site, external_id=ext
            )
        except UserError as exc:
            if "already exists" not in str(exc):
                raise
    raise UserError("no free login for this person")


# --- the profile: link and unlink one's own account ----------------------------------------


@router.post("/profile/sso/link")
async def link(request: Request, principal: ReadP) -> Response:
    if principal.via != "session":
        return Response("sign in to link your account", status_code=403)
    return await _start(request, principal.user_id)


@router.post("/profile/sso/unlink")
async def unlink(request: Request, principal: ReadP) -> Response:
    """Only with a local password to sign in with instead: nobody locks themselves out."""
    runtime = get_runtime(request)
    async with runtime.sessionmaker.begin() as s:
        user = await s.get(User, principal.user_id)
        assert user is not None
        if user.password_hash == NO_PASSWORD:
            return RedirectResponse("/profile?done=no-password", status_code=303)
        had = user.external_id is not None
        user.external_id = None
        user.roles_from_provider = False
    if had:
        await runtime.writer.append_audit(
            chain_id=GLOBAL_CHAIN,
            site_id=None,
            actor_type="user",
            actor_id=principal.user_id,
            action="user.sso_unlinked",
            subject=f"user:{principal.user_id}",
            details={},
        )
    return RedirectResponse("/profile?done=unlinked", status_code=303)
