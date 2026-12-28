# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Login and logout pages."""

from __future__ import annotations

import hmac
import secrets
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse, Response
from sqlalchemy import func, select

from teufelsberg.auth import second_factor, security_keys
from teufelsberg.auth.passwords import verify_password
from teufelsberg.auth.scopes import Principal, require_scope
from teufelsberg.auth.sessions import (
    LOGIN_CSRF_COOKIE,
    SESSION_COOKIE,
    create_session,
    delete_session,
)
from teufelsberg.db.models import LoginAttempt, User
from teufelsberg.decoys import decoy_account, record_use
from teufelsberg.evidence.chain import GLOBAL_CHAIN
from teufelsberg.i18n import _
from teufelsberg.runtime import Runtime, client_ip, get_runtime
from teufelsberg.vault import PII
from teufelsberg.web.templating import render

router = APIRouter()


def _login_page(
    request: Request, csrf: str, status: int = 200, error: str | None = None
) -> Response:
    runtime = get_runtime(request)
    resp = render(
        request,
        "login.html",
        {
            "csrf_token": csrf,
            "error": error,
            "nav": False,
            # single sign-on, when a provider is set (ADR 0063)
            "sso_label": cfg.label if (cfg := runtime.sso.current()) is not None else None,
            "local_sign_in": runtime.settings_store.local_sign_in(),
            "password_form": _password_form_shown(request) or status != 200,
            # a self-signed certificate: what to compare with the browser's warning
            "tls_fingerprint": (
                runtime.tls.fingerprint
                if runtime.tls is not None and runtime.tls.mode == "self-signed"
                else None
            ),
        },
        status_code=status,
    )
    resp.set_cookie(
        LOGIN_CSRF_COOKIE,
        csrf,
        httponly=True,
        secure=runtime.settings.secure_cookies,
        samesite="strict",
        path="/login",
    )
    return resp


@router.get("/login")
async def login_form(request: Request) -> Response:
    await get_runtime(request).settings_store.refresh_local_sign_in()
    return _login_page(request, secrets.token_urlsafe(32))


def _password_form_shown(request: Request) -> bool:
    """With sign-in with a password off, the form shows only for an emergency sign-in."""
    runtime = get_runtime(request)
    return runtime.settings_store.local_sign_in() or request.query_params.get("emergency") == "1"


async def _recent_failures(runtime: Runtime, login_key: str, ip_key: str) -> tuple[int, int]:
    since = datetime.now(UTC) - timedelta(minutes=runtime.settings.auth.login_window_minutes)
    async with runtime.sessionmaker() as s:
        base = (
            select(func.count())
            .select_from(LoginAttempt)
            .where(LoginAttempt.at >= since, LoginAttempt.success.is_(False))
        )
        by_login = await s.scalar(base.where(LoginAttempt.login_key == login_key))
        by_ip = await s.scalar(base.where(LoginAttempt.ip_key == ip_key))
    return int(by_login or 0), int(by_ip or 0)


@router.post("/login")
async def login_submit(
    request: Request,
    login: Annotated[str, Form(max_length=100)],
    password: Annotated[str, Form(max_length=1024)],
    csrf_token: Annotated[str, Form(max_length=128)],
) -> Response:
    runtime = get_runtime(request)
    cookie = request.cookies.get(LOGIN_CSRF_COOKIE, "")
    if not cookie or not hmac.compare_digest(cookie, csrf_token):
        return Response("CSRF token missing or invalid", status_code=403)

    ip = client_ip(request)
    login_key = runtime.vault.keyed_hash("login", login.strip().lower())
    ip_key = runtime.vault.keyed_hash("ip", ip)
    audit_details = {"login": PII("username", login), "client_ip": PII("ip", ip)}
    auth = runtime.settings.auth
    decoy = await decoy_account(runtime.writer, login)
    if decoy is not None:  # then the same answer as any wrong password (ADR 0065)
        await record_use(runtime.writer, "account", decoy, ip)

    by_login, by_ip = await _recent_failures(runtime, login_key, ip_key)
    if by_login >= auth.login_max_failures_per_account or by_ip >= auth.login_max_failures_per_ip:
        await runtime.writer.append_audit(
            chain_id=GLOBAL_CHAIN,
            site_id=None,
            actor_type="system",
            actor_id="system",
            action="auth.login_rate_limited",
            subject="login",
            details=audit_details,
        )
        return _login_page(
            request, csrf_token, 429, _("Too many failed attempts. Try again later.")
        )

    stage: str | None = None
    await runtime.settings_store.refresh_local_sign_in()  # outside the transaction
    async with runtime.sessionmaker.begin() as s:
        user = (
            await s.execute(select(User).where(User.login == login.strip()))
        ).scalar_one_or_none()
        ok = verify_password(user.password_hash if user else None, password)
        ok = ok and user is not None and not user.disabled
        # sign-in with a password off: only emergency accounts, and nobody learns whether
        # the password was right (ADR 0063, point 4)
        local = runtime.settings_store.local_sign_in()
        ok = ok and user is not None and (local or user.break_glass)
        s.add(LoginAttempt(login_key=login_key, ip_key=ip_key, success=ok))
        raw_session = None
        if ok and user is not None:
            # the second factor comes next, or must be set up first (ADR 0063); a person
            # who must use a security key and has none adds one first (ADR 0066)
            keys = await security_keys.has_keys(s, user.id)
            if not keys and await security_keys.required(s, runtime.settings, user):
                stage = "enrol"
            elif keys or second_factor.enabled(user):
                stage = "code"
            elif user.break_glass or await second_factor.required(s, runtime.settings, user):
                stage = "enrol"  # an emergency account always has a second factor
            else:
                user.last_login_at = datetime.now(UTC)
            raw_session = await create_session(s, user, auth, stage)
            user_id = user.id

    if raw_session is None:
        await runtime.writer.append_audit(
            chain_id=GLOBAL_CHAIN,
            site_id=None,
            actor_type="system",
            actor_id="system",
            action="auth.login_failed",
            subject="login",
            details=audit_details,
        )
        return _login_page(request, csrf_token, 401, _("Invalid login or password."))

    if stage is not None:
        resp = RedirectResponse(f"/login/{stage}", status_code=303)
        _session_cookie(resp, runtime, raw_session)
        resp.delete_cookie(LOGIN_CSRF_COOKIE, path="/login")
        return resp
    await runtime.writer.append_audit(
        chain_id=GLOBAL_CHAIN,
        site_id=None,
        actor_type="user",
        actor_id=user_id,
        action="auth.login",
        subject=f"user:{user_id}",
        details={"client_ip": PII("ip", ip)},
    )
    resp = RedirectResponse("/", status_code=303)
    _session_cookie(resp, runtime, raw_session)
    resp.delete_cookie(LOGIN_CSRF_COOKIE, path="/login")
    return resp


def _session_cookie(resp: Response, runtime: Runtime, raw: str) -> None:
    resp.set_cookie(
        SESSION_COOKIE,
        raw,
        httponly=True,
        secure=runtime.settings.secure_cookies,
        samesite="strict",
        max_age=runtime.settings.auth.session_absolute_hours * 3600,
    )


@router.post("/logout")
async def logout(
    request: Request, principal: Annotated[Principal, Depends(require_scope("read"))]
) -> Response:
    runtime = get_runtime(request)
    if principal.session_raw:
        async with runtime.sessionmaker.begin() as s:
            await delete_session(s, principal.session_raw)
    await runtime.writer.append_audit(
        chain_id=GLOBAL_CHAIN,
        site_id=None,
        actor_type="user",
        actor_id=principal.user_id,
        action="auth.logout",
        subject=f"user:{principal.user_id}",
        details={"client_ip": PII("ip", client_ip(request))},
    )
    resp = RedirectResponse("/login", status_code=303)
    resp.delete_cookie(SESSION_COOKIE)
    return resp
