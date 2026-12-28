# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""API tokens (ADR 0011, 0015): high-entropy, shown once, stored as SHA-256."""

from __future__ import annotations

import hashlib
import secrets
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from teufelsberg.db.models import ApiToken

TOKEN_PREFIX = "tb_"  # noqa: S105 - public prefix, not a secret


def hash_token(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


async def create_token(
    session: AsyncSession,
    *,
    user_id: str,
    name: str,
    scopes: list[str],
    site_ids: list[str] | None = None,
) -> tuple[ApiToken, str]:
    """``site_ids``: the sites it is limited to; None: every site of its owner."""
    raw = TOKEN_PREFIX + secrets.token_urlsafe(32)
    token = ApiToken(
        name=name,
        token_hash=hash_token(raw),
        user_id=user_id,
        scopes=sorted(scopes),
        site_ids=None if site_ids is None else sorted(site_ids),
    )
    session.add(token)
    await session.flush()
    return token, raw


async def find_active_token(session: AsyncSession, raw: str) -> ApiToken | None:
    if not raw.startswith(TOKEN_PREFIX):
        return None
    token = (
        await session.execute(select(ApiToken).where(ApiToken.token_hash == hash_token(raw)))
    ).scalar_one_or_none()
    if token is None or token.revoked_at is not None:
        return None
    token.last_used_at = datetime.now(UTC)
    return token
