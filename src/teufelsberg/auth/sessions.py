# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Server-side sessions: the cookie holds a random ID, the database only its SHA-256."""

from __future__ import annotations

import hashlib
import secrets
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete
from sqlalchemy.ext.asyncio import AsyncSession

from teufelsberg.config import AuthSettings
from teufelsberg.db.models import User, UserSession

SESSION_COOKIE = "tb_session"
LOGIN_CSRF_COOKIE = "tb_login_csrf"


def _hash(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


# a session half-way through sign-in (its second factor still to come) lasts this long
STAGE_MINUTES = 10


async def create_session(
    session: AsyncSession,
    user: User,
    auth: AuthSettings,
    stage: str | None = None,
    method: str = "password",
) -> str:
    """A session; with ``stage`` (``code`` or ``enrol``, ADR 0063) one that opens no page
    until the second factor is given or set up."""
    raw = secrets.token_urlsafe(32)
    now = datetime.now(UTC)
    session.add(
        UserSession(
            id_hash=_hash(raw),
            user_id=user.id,
            csrf_secret=secrets.token_urlsafe(32),
            created_at=now,
            last_seen_at=now,
            expires_at=now
            + (
                timedelta(minutes=STAGE_MINUTES)
                if stage
                else timedelta(hours=auth.session_absolute_hours)
            ),
            stage=stage,
            method=method,
        )
    )
    await session.flush()
    return raw


async def load_session(
    session: AsyncSession, raw: str, auth: AuthSettings, stage: str | None = None
) -> tuple[UserSession, User] | None:
    """A live session at ``stage``: None (signed in, the default) or a sign-in stage."""
    row = await session.get(UserSession, _hash(raw))
    if row is None or row.stage != stage:
        return None
    now = datetime.now(UTC)
    idle = now - row.last_seen_at > timedelta(minutes=auth.session_idle_minutes)
    absolute = now - row.created_at > timedelta(hours=auth.session_absolute_hours)
    user = await session.get(User, row.user_id)
    if idle or absolute or now > row.expires_at or user is None or user.disabled:
        await session.delete(row)
        return None
    row.last_seen_at = now
    return row, user


async def delete_session(session: AsyncSession, raw: str) -> None:
    await session.execute(delete(UserSession).where(UserSession.id_hash == _hash(raw)))


def session_hash(raw: str) -> str:
    """The stored ID of a session cookie value."""
    return _hash(raw)
