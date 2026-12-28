# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""People and their roles (ADR 0062): the API behind Settings → Users.

Everything here is for an admin of all sites (``admin``). An admin chooses the password
of a new person and can set a new one later; passwords are never returned. Roles are on
all sites, on named sites, or both; ``none`` takes a role away. A person who is disabled
cannot sign in, their sessions end, and their API tokens stop working with them. Nobody
disables or erases themselves here, and the last active admin of all sites stays one.
Every change is an audit entry with the login only as a vault token.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select

from teufelsberg.auth import access, second_factor
from teufelsberg.auth.scopes import Principal, require_scope
from teufelsberg.bootstrap import (
    NO_PASSWORD,
    UserError,
    change_user,
    create_user,
    erase_user,
    set_password,
)
from teufelsberg.db.models import Site, User, UserSiteRole
from teufelsberg.evidence.chain import GLOBAL_CHAIN
from teufelsberg.runtime import Runtime, get_runtime

router = APIRouter(prefix="/api/v1")
AdminP = Annotated[Principal, Depends(require_scope("admin"))]

Role = Literal["viewer", "analyst", "admin"]
RoleOrNone = Literal["viewer", "analyst", "admin", "none"]


class UserCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    login: str = Field(min_length=1, max_length=100)
    password: str = Field(max_length=1000)
    role: Role | None = None  # on all sites
    sites: dict[str, Role] = Field(default_factory=dict, max_length=1000)
    identity: bool = False


class UserPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: RoleOrNone | None = None  # on all sites
    sites: dict[str, RoleOrNone] | None = Field(default=None, max_length=1000)
    identity: bool | None = None
    disabled: bool | None = None
    break_glass: bool | None = None  # an emergency account (ADR 0063, point 4)


class PasswordBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    password: str = Field(max_length=1000)


def http_error(exc: UserError) -> HTTPException:
    message = str(exc)
    if message.startswith("no such user"):
        return HTTPException(404, "no such user")
    if "already exists" in message or "last active admin" in message:
        return HTTPException(409, message)
    return HTTPException(422, message)


def _when(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


async def user_views(runtime: Runtime, user_id: str | None = None) -> list[dict[str, Any]]:
    """The people who can sign in or could again (not erased), by login."""
    async with runtime.sessionmaker() as s:
        q = select(User).where(User.erased_at.is_(None)).order_by(User.login)
        if user_id is not None:
            q = q.where(User.id == user_id)
        users = (await s.scalars(q)).all()
        per_site: dict[str, dict[str, str]] = {}
        for uid, name, role in (
            await s.execute(
                select(UserSiteRole.user_id, Site.name, UserSiteRole.role)
                .join(Site, Site.id == UserSiteRole.site_id)
                .order_by(Site.name)
            )
        ).all():
            per_site.setdefault(str(uid), {})[str(name)] = str(role)
    return [
        {
            "id": u.id,
            "login": u.login,
            "role": u.role,
            "sites": per_site.get(u.id, {}),
            "identity": u.identity,
            "disabled": u.disabled,
            "sso": u.external_id is not None,
            "second_factor": u.totp_enabled_at is not None,
            "local_password": u.password_hash != NO_PASSWORD,
            "break_glass": u.break_glass,
            "decoy": u.decoy,
            "break_glass_used_at": _when(u.break_glass_used_at),
            "break_glass_reviewed_at": _when(u.break_glass_reviewed_at),
            "created_at": _when(u.created_at),
            "last_login_at": _when(u.last_login_at),
        }
        for u in users
    ]


async def user_view(runtime: Runtime, user_id: str) -> dict[str, Any]:
    rows = await user_views(runtime, user_id)
    if not rows:
        raise HTTPException(404, "no such user")
    return rows[0]


def _not_yourself(p: Principal, user_id: str, what: str) -> None:
    if p.user_id == user_id:
        raise HTTPException(409, f"you cannot {what} yourself; ask another administrator")


async def add_user(runtime: Runtime, p: Principal, body: UserCreate) -> str:
    try:
        return await create_user(
            runtime.writer,
            body.login,
            body.password,
            body.role,
            body.identity,
            p.user_id,
            sites=body.sites,
        )
    except UserError as exc:
        raise http_error(exc) from None


async def patch_user(runtime: Runtime, p: Principal, user_id: str, body: UserPatch) -> None:
    if body.disabled:
        _not_yourself(p, user_id, "disable")
    if body.break_glass:
        view = await user_view(runtime, user_id)
        if (body.role or view["role"]) != "admin":
            raise HTTPException(422, "an emergency account is an administrator of every site")
    losing = (
        body.disabled is True
        or body.break_glass is False
        or (body.role is not None and body.role != "admin")
    )
    if losing:
        await access.keep_last_break_glass(runtime, user_id)
    try:
        await change_user(
            runtime.writer,
            user_id,
            p.user_id,
            role=body.role,
            sites=body.sites,
            identity=body.identity,
            disabled=body.disabled,
            break_glass=body.break_glass,
        )
    except UserError as exc:
        raise http_error(exc) from None


async def new_password(runtime: Runtime, p: Principal, user_id: str, password: str) -> None:
    try:
        await set_password(runtime.writer, user_id, password, p.user_id)
    except UserError as exc:
        raise http_error(exc) from None


async def remove_user(runtime: Runtime, p: Principal, user_id: str) -> None:
    _not_yourself(p, user_id, "erase")
    login = (await user_view(runtime, user_id))["login"]
    await access.keep_last_break_glass(runtime, user_id)
    try:
        await erase_user(runtime.writer, login, p.user_id)
    except UserError as exc:
        raise http_error(exc) from None


@router.get("/users")
async def list_users(request: Request, _p: AdminP) -> list[dict[str, Any]]:
    """Every person with their roles; never a password."""
    return await user_views(get_runtime(request))


@router.get("/users/{user_id}")
async def get_user(request: Request, user_id: str, _p: AdminP) -> dict[str, Any]:
    return await user_view(get_runtime(request), user_id)


@router.post("/users", status_code=201)
async def post_user(request: Request, body: UserCreate, p: AdminP) -> dict[str, Any]:
    """A new person with the password the admin chose and at least one role."""
    runtime = get_runtime(request)
    return await user_view(runtime, await add_user(runtime, p, body))


@router.patch("/users/{user_id}")
async def update_user(request: Request, user_id: str, body: UserPatch, p: AdminP) -> dict[str, Any]:
    """Roles on all sites and per site (``none`` takes one away), identity, disabled."""
    runtime = get_runtime(request)
    await patch_user(runtime, p, user_id, body)
    return await user_view(runtime, user_id)


@router.put("/users/{user_id}/password", status_code=204)
async def put_password(request: Request, user_id: str, body: PasswordBody, p: AdminP) -> Response:
    """A new password for the person; their sessions end."""
    await new_password(get_runtime(request), p, user_id, body.password)
    return Response(status_code=204)


async def reset_second_factor(runtime: Runtime, p: Principal, user_id: str) -> None:
    """Turn another person's second factor off, for a lost phone (ADR 0063); audited.
    They set it up again at their next sign-in when the instance requires it."""
    if p.user_id == user_id:
        raise HTTPException(409, "turn your own second factor off from your profile")
    await user_view(runtime, user_id)
    await access.keep_last_break_glass(runtime, user_id)
    await second_factor.remove(runtime.writer, user_id, p.user_id)


@router.delete("/users/{user_id}/second-factor", status_code=204)
async def delete_second_factor(request: Request, user_id: str, p: AdminP) -> Response:
    await reset_second_factor(get_runtime(request), p, user_id)
    return Response(status_code=204)


@router.delete("/users/{user_id}", status_code=204)
async def delete_user(request: Request, user_id: str, p: AdminP) -> Response:
    """Erase the person (ADR 0012): the login and personal data go, the evidence stays."""
    await remove_user(get_runtime(request), p, user_id)
    return Response(status_code=204)


async def mark_reviewed(runtime: Runtime, p: Principal, user_id: str) -> None:
    """An admin of all sites saw an emergency sign-in (ADR 0063, point 4); audited."""
    async with runtime.sessionmaker.begin() as s:
        user = await s.get(User, user_id)
        if user is None or user.break_glass_used_at is None:
            raise HTTPException(404, "no emergency sign-in to review")
        user.break_glass_reviewed_at = datetime.now(UTC)
    await runtime.writer.append_audit(
        chain_id=GLOBAL_CHAIN,
        site_id=None,
        actor_type="user",
        actor_id=p.user_id,
        action="user.break_glass_reviewed",
        subject=f"user:{user_id}",
        details={},
    )


@router.post("/users/{user_id}/break-glass/reviewed", status_code=204)
async def post_reviewed(request: Request, user_id: str, p: AdminP) -> Response:
    await mark_reviewed(get_runtime(request), p, user_id)
    return Response(status_code=204)
