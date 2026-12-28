# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Hash chain shared by all evidence tables of one chain (one per site, plus "global")."""

from __future__ import annotations

import asyncio
import hashlib
import json
import weakref
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from teufelsberg.db.models import ChainHead, EvidenceMixin

GLOBAL_CHAIN = "global"
GENESIS = "0" * 64

_locks: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, dict[str, asyncio.Lock]] = (
    weakref.WeakKeyDictionary()
)


def chain_lock(chain_id: str) -> asyncio.Lock:
    """In-process lock per chain; the DB lock (FOR UPDATE / BEGIN IMMEDIATE) covers the rest."""
    per_loop = _locks.setdefault(asyncio.get_running_loop(), {})
    lock = per_loop.get(chain_id)
    if lock is None:
        lock = per_loop[chain_id] = asyncio.Lock()
    return lock


def _canon(value: Any) -> Any:
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=UTC)
        return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    if isinstance(value, dict):
        return {str(k): _canon(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [_canon(v) for v in value]
    return value


def canonical_json(value: Any) -> str:
    return json.dumps(_canon(value), sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def payload(row: EvidenceMixin) -> dict[str, Any]:
    body = {name: getattr(row, name) for name in row.chain_fields}
    return {
        "table": getattr(row, "__tablename__", type(row).__name__),
        "chain_id": row.chain_id,
        "seq": row.seq,
        **body,
    }


def compute_hash(prev_hash: str, row: EvidenceMixin) -> str:
    data = prev_hash + "\n" + canonical_json(payload(row))
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


async def ensure_chain(session: AsyncSession, chain_id: str) -> None:
    if await session.get(ChainHead, chain_id) is None:
        session.add(ChainHead(chain_id=chain_id, seq=0, head_hash=GENESIS))
        await session.flush()


async def append(session: AsyncSession, row: EvidenceMixin) -> EvidenceMixin:
    """Link ``row`` to the chain head and insert it (inside a transaction, under chain_lock)."""
    head = (
        await session.execute(
            select(ChainHead).where(ChainHead.chain_id == row.chain_id).with_for_update()
        )
    ).scalar_one_or_none()
    if head is None:
        raise LookupError(f"unknown evidence chain {row.chain_id!r}")
    row.seq = head.seq + 1
    row.prev_hash = head.head_hash
    row.row_hash = compute_hash(row.prev_hash, row)
    session.add(row)
    head.seq = row.seq
    head.head_hash = row.row_hash
    await session.flush()
    return row
