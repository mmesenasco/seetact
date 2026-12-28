# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Sign-in with a password on or off, and emergency (break-glass) accounts (ADR 0063,
point 4).

Sign-in with a password is on by default. It can be turned off only when single sign-on
works and at least one emergency account can still get in: an active admin of all sites
with a password and a second factor. While it is off, nothing may take the last such
account away, and turning it off ends every password session but theirs. Each use of an
emergency account while it is off is audited and shown to the admins of all sites until
one of them marks it reviewed. ``seetact access local-sign-in on`` is the way back from
the host when everything else is lost.
"""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi import HTTPException
from sqlalchemy import and_, delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from teufelsberg.auth.oidc import OidcError
from teufelsberg.bootstrap import NO_PASSWORD
from teufelsberg.db.models import User, UserSession
from teufelsberg.evidence.chain import GLOBAL_CHAIN
from teufelsberg.i18n import _
from teufelsberg.runtime import Runtime
from teufelsberg.settings_store import SettingsError


def usable_break_glass(user: User) -> bool:
    """An emergency account that can get in: an active admin of all sites with a password
    and a second factor."""
    return (
        user.break_glass
        and user.role == "admin"
        and not user.disabled
        and user.erased_at is None
        and user.password_hash != NO_PASSWORD
        and user.totp_enabled_at is not None
    )


async def usable_count(s: AsyncSession, exclude: str | None = None) -> int:
    q = (
        select(func.count())
        .select_from(User)
        .where(
            User.break_glass.is_(True),
            User.role == "admin",
            User.disabled.is_(False),
            User.erased_at.is_(None),
            User.password_hash != NO_PASSWORD,
            User.totp_enabled_at.is_not(None),
        )
    )
    if exclude is not None:
        q = q.where(User.id != exclude)
    return int(await s.scalar(q) or 0)


async def keep_last_break_glass(runtime: Runtime, user_id: str) -> None:
    """Refuse (409) a change that would take away the last usable emergency account while
    sign-in with a password is off."""
    if runtime.settings_store.local_sign_in():
        return
    async with runtime.sessionmaker() as s:
        user = await s.get(User, user_id)
        if user is None or not usable_break_glass(user):
            return
        if await usable_count(s, exclude=user_id):
            return
    raise HTTPException(
        409,
        _(
            "This is the last emergency account and sign-in with a password is off: "
            "make another one, or turn sign-in with a password on, first."
        ),
    )


async def turn_off_problems(runtime: Runtime) -> list[str]:
    """Why sign-in with a password cannot be turned off now; empty when it can."""
    problems = []
    client = runtime.sso.client()
    if client is None:
        problems.append(_("Single sign-on is not set up."))
    else:
        try:
            await client.provider()
        except OidcError:
            problems.append(_("The single sign-on provider does not answer the test."))
    async with runtime.sessionmaker() as s:
        if not await usable_count(s):
            problems.append(
                _(
                    "No emergency account can get in: mark an active administrator of every "
                    "site with a password and a second factor as an emergency account."
                )
            )
    return problems


async def set_local_sign_in(runtime: Runtime, on: bool, revision: int, actor: str) -> None:
    if not on:
        problems = await turn_off_problems(runtime)
        if problems:
            raise HTTPException(409, " ".join(problems))
    try:
        changed = await runtime.settings_store.set_local_sign_in(on, revision, actor)
    except SettingsError as exc:
        raise HTTPException(exc.status, str(exc)) from None
    ended = 0
    if changed and not on:
        async with runtime.sessionmaker.begin() as s:
            emergency = select(User.id).where(User.break_glass.is_(True))
            result = await s.execute(
                delete(UserSession).where(
                    and_(UserSession.method == "password", UserSession.user_id.not_in(emergency))
                )
            )
            ended = int(getattr(result, "rowcount", 0) or 0)
    if changed:
        await runtime.writer.append_audit(
            chain_id=GLOBAL_CHAIN,
            site_id=None,
            actor_type="system" if actor == "cli" else "user",
            actor_id=actor,
            action="auth.local_sign_in_changed",
            subject="auth",
            details={"on": on, "sessions_ended": ended},
        )


async def record_use(runtime: Runtime, user: User) -> None:
    """An emergency account got in while sign-in with a password is off."""
    if runtime.settings_store.local_sign_in() or not user.break_glass:
        return
    async with runtime.sessionmaker.begin() as s:
        row = await s.get(User, user.id)
        if row is not None:
            row.break_glass_used_at = datetime.now(UTC)
    await runtime.writer.append_audit(
        chain_id=GLOBAL_CHAIN,
        site_id=None,
        actor_type="user",
        actor_id=user.id,
        action="auth.break_glass_used",
        subject=f"user:{user.id}",
        details={},
    )


async def unreviewed(s: AsyncSession) -> list[User]:
    """Emergency sign-ins no admin has marked reviewed yet."""
    rows = await s.scalars(
        select(User)
        .where(User.break_glass_used_at.is_not(None))
        .order_by(User.break_glass_used_at.desc())
    )
    return [
        u
        for u in rows.all()
        if u.break_glass_reviewed_at is None
        or (u.break_glass_used_at is not None and u.break_glass_reviewed_at < u.break_glass_used_at)
    ]
