# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Recompute an evidence chain and report the first broken link."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from teufelsberg.db.models import EVIDENCE_MODELS, AuditEntry, ChainHead, EvidenceMixin
from teufelsberg.evidence.chain import GENESIS, compute_hash

TRUNCATED = "chain.truncated"  # also in teufelsberg.retention


@dataclass(frozen=True)
class VerifyResult:
    chain_id: str
    ok: bool
    checked: int
    head_seq: int
    head_hash: str
    first_error_seq: int | None = None
    error: str | None = None
    truncated_through: int = 0  # entries up to here were deleted by retention (chain.truncated)

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


async def verify_chain(
    sessionmaker: async_sessionmaker[AsyncSession], chain_id: str
) -> VerifyResult:
    async with sessionmaker() as session:
        head = await session.get(ChainHead, chain_id)
        rows: list[EvidenceMixin] = []
        for model in EVIDENCE_MODELS:
            stmt = select(model).where(model.chain_id == chain_id)
            rows.extend((await session.execute(stmt)).scalars().all())
    if head is None:
        return VerifyResult(chain_id, False, 0, 0, GENESIS, None, "chain head missing")
    rows.sort(key=lambda r: r.seq)
    # Retention deletes only whole prefixes, after a chain.truncated entry (itself on the
    # chain, so covered by the hashes that follow) recording the last deleted hash.
    marks = [r for r in rows if isinstance(r, AuditEntry) and r.action == TRUNCATED]
    base, prev = 0, GENESIS
    if marks:
        mark = max(marks, key=lambda r: int(r.details["through_seq"]))
        base, prev = int(mark.details["through_seq"]), str(mark.details["last_hash"])

    def fail(seq: int, msg: str, checked: int) -> VerifyResult:
        return VerifyResult(chain_id, False, checked, head.seq, head.head_hash, seq, msg, base)

    if rows and rows[0].seq <= base:
        # A real truncation deleted these; a mark alone must not hide entries from the check.
        return fail(rows[0].seq, "entry before the truncation point still present", 0)

    expected = base + 1
    for checked, row in enumerate(rows):
        if row.seq != expected:
            return fail(expected, f"entry {expected} missing", checked)
        if row.prev_hash != prev:
            return fail(row.seq, "previous-hash link broken", checked)
        if compute_hash(prev, row) != row.row_hash:
            return fail(row.seq, "content does not match its hash", checked)
        prev = row.row_hash
        expected += 1
    if head.seq != expected - 1 or head.head_hash != prev:
        return fail(expected, "entries missing at the end of the chain", len(rows))
    return VerifyResult(chain_id, True, len(rows), head.seq, head.head_hash, truncated_through=base)


async def verify_all(sessionmaker: async_sessionmaker[AsyncSession]) -> list[VerifyResult]:
    async with sessionmaker() as session:
        chain_ids = list((await session.execute(select(ChainHead.chain_id))).scalars())
    return [await verify_chain(sessionmaker, cid) for cid in sorted(chain_ids)]
