# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Your own account (ADR 0062): who you are and what you may do, your password, your
other sessions. API tokens are at ``/api/v1/tokens``. Changing the password and ending
sessions need a signed-in session, never an API token.
"""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select

from teufelsberg.auth import second_factor, security_keys
from teufelsberg.auth.passwords import verify_password
from teufelsberg.auth.scopes import Principal, require_scope
from teufelsberg.auth.sessions import session_hash
from teufelsberg.bootstrap import NO_PASSWORD, UserError, end_other_sessions, set_password
from teufelsberg.db.models import SecurityKey, User, UserSession
from teufelsberg.runtime import Runtime, get_runtime
from teufelsberg.users_api import user_view

router = APIRouter(prefix="/api/v1")
ReadP = Annotated[Principal, Depends(require_scope("read"))]

# wrong current passwords in one session before it is ended: a stolen session must not
# become a way to guess the password
MAX_WRONG = 5
_wrong: dict[str, int] = {}


class PasswordChange(BaseModel):
    model_config = ConfigDict(extra="forbid")
    current: str = Field(max_length=1000)
    password: str = Field(max_length=1000)


def _session(p: Principal) -> str:
    if p.via != "session" or p.session_raw is None:
        raise HTTPException(403, "sign in to change your account; an API token cannot")
    return session_hash(p.session_raw)


def key_view(k: SecurityKey) -> dict[str, Any]:
    return {
        "id": k.id,
        "name": k.name,
        "created_at": k.created_at.isoformat() if k.created_at else None,
        "last_used_at": k.last_used_at.isoformat() if k.last_used_at else None,
    }


async def me(runtime: Runtime, p: Principal) -> dict[str, Any]:
    view = await user_view(runtime, p.user_id)
    others = 0
    if p.via == "session" and p.session_raw is not None:
        async with runtime.sessionmaker() as s:
            others = int(
                await s.scalar(
                    select(func.count())
                    .select_from(UserSession)
                    .where(
                        UserSession.user_id == p.user_id,
                        UserSession.id_hash != session_hash(p.session_raw),
                    )
                )
                or 0
            )
    async with runtime.sessionmaker() as s:
        user = await s.get(User, p.user_id)
        assert user is not None
        must = await second_factor.required(s, runtime.settings, user)
        left = await second_factor.codes_left(s, user.id)
        keys = await security_keys.keys_of(s, user.id)
        key_must = await security_keys.required(s, runtime.settings, user)
    return {
        **view,
        "scopes": sorted(p.scopes - {"display"}),
        "other_sessions": others,
        "via": p.via,
        "second_factor": second_factor.enabled(user),
        "second_factor_required": must,
        "recovery_codes_left": left,
        "security_keys": [key_view(k) for k in keys],
        "security_key_required": key_must,
        "security_keys_available": security_keys.relying_party(runtime.settings) is not None,
        "local_password": user.password_hash != NO_PASSWORD,
        "sso_linked": user.external_id is not None,
        "roles_from_provider": user.roles_from_provider,
    }


async def change_password(runtime: Runtime, p: Principal, current: str, new: str) -> None:
    """Your own password: the current one first. Your other sessions end; after
    ``MAX_WRONG`` wrong current passwords this session ends too."""
    keep = _session(p)
    async with runtime.sessionmaker() as s:
        user = await s.get(User, p.user_id)
    if user is None or not verify_password(user.password_hash, current):
        _wrong[keep] = _wrong.get(keep, 0) + 1
        if _wrong[keep] >= MAX_WRONG:
            _wrong.pop(keep, None)
            await end_other_sessions(runtime.writer, p.user_id, keep="")
            raise HTTPException(401, "too many wrong passwords: you were signed out")
        raise HTTPException(403, "the current password is not right")
    _wrong.pop(keep, None)
    try:
        await set_password(runtime.writer, p.user_id, new, p.user_id, keep_session=keep)
    except UserError as exc:
        raise HTTPException(422, str(exc)) from None


@router.get("/me")
async def get_me(request: Request, p: ReadP) -> dict[str, Any]:
    """Your login, roles on every site and per site, identity grant and scopes."""
    return await me(get_runtime(request), p)


@router.put("/me/password", status_code=204)
async def put_my_password(request: Request, body: PasswordChange, p: ReadP) -> Response:
    await change_password(get_runtime(request), p, body.current, body.password)
    return Response(status_code=204)


@router.post("/me/sessions/end-others")
async def end_my_other_sessions(request: Request, p: ReadP) -> dict[str, int]:
    """Sign out everywhere else: other browsers and devices."""
    keep = _session(p)
    return {"ended": await end_other_sessions(get_runtime(request).writer, p.user_id, keep)}


# --- security keys (ADR 0066): a signed-in session only, never an API token ------------


class KeyAdded(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(default="", max_length=64)
    credential: str = Field(max_length=security_keys.MAX_RESPONSE)


@router.get("/me/security-keys")
async def my_security_keys(request: Request, p: ReadP) -> list[dict[str, Any]]:
    async with get_runtime(request).sessionmaker() as s:
        return [key_view(k) for k in await security_keys.keys_of(s, p.user_id)]


@router.post("/me/security-keys/options")
async def security_key_options(request: Request, p: ReadP) -> Response:
    """The browser's part of adding a key: what to ask the key for."""
    runtime = get_runtime(request)
    try:
        options = await security_keys.registration_options(
            runtime.writer, runtime.settings, p.user_id, _session(p)
        )
    except security_keys.SecurityKeyError as exc:
        raise HTTPException(409, str(exc)) from None
    return Response(options, media_type="application/json")


@router.post("/me/security-keys", status_code=201)
async def add_security_key(request: Request, body: KeyAdded, p: ReadP) -> dict[str, Any]:
    """The key's answer: kept, and recovery codes when you had none (shown once)."""
    runtime = get_runtime(request)
    try:
        codes = await security_keys.register(
            runtime.writer, runtime.settings, p.user_id, _session(p), body.credential, body.name
        )
    except security_keys.SecurityKeyError as exc:
        raise HTTPException(422, str(exc)) from None
    return {"codes": codes or []}


async def remove_key(runtime: Runtime, p: Principal, key_id: str) -> None:
    _session(p)
    async with runtime.sessionmaker() as s:
        user = await s.get(User, p.user_id)
        assert user is not None
        keys = await security_keys.keys_of(s, p.user_id)
        must = await security_keys.required(s, runtime.settings, user)
    if must and len(keys) == 1 and keys[0].id == key_id:
        raise HTTPException(409, "this seetact requires a security key for you: add another first")
    try:
        await security_keys.remove(runtime.writer, p.user_id, key_id, p.user_id)
    except security_keys.SecurityKeyError:
        raise HTTPException(404, "no such key") from None


@router.delete("/me/security-keys/{key_id}", status_code=204)
async def delete_security_key(request: Request, key_id: str, p: ReadP) -> Response:
    await remove_key(get_runtime(request), p, key_id)
    return Response(status_code=204)
