# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Single entry point for writing evidence: tokenizes personal data, links the chain."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from teufelsberg.db.models import AuditEntry
from teufelsberg.evidence import chain
from teufelsberg.evidence.chain import canonical_json
from teufelsberg.vault import PII, Vault

MAX_DETAILS_BYTES = 8 * 1024
ActorType = Literal["system", "rule", "user"]


class EvidenceWriter:
    def __init__(self, sessionmaker: async_sessionmaker[AsyncSession], vault: Vault) -> None:
        self.sessionmaker = sessionmaker
        self.vault = vault

    async def _tokenize(self, session: AsyncSession, site_id: str | None, value: Any) -> Any:
        if isinstance(value, PII):
            return await self.vault.tokenize(session, site_id, value.kind, value.value)
        if isinstance(value, dict):
            return {str(k): await self._tokenize(session, site_id, v) for k, v in value.items()}
        if isinstance(value, list | tuple):
            return [await self._tokenize(session, site_id, v) for v in value]
        return value

    async def append_audit(
        self,
        *,
        chain_id: str,
        site_id: str | None,
        actor_type: ActorType,
        actor_id: str,
        action: str,
        subject: str,
        details: dict[str, Any] | None = None,
    ) -> AuditEntry:
        """Append one audit entry in its own transaction.

        ``actor_id`` must not be personal data: use user IDs, never logins.
        Personal data goes in ``details`` wrapped in :class:`PII`.
        """
        async with chain.chain_lock(chain_id), self.sessionmaker.begin() as session:
            return await self.append_audit_in(
                session,
                chain_id=chain_id,
                site_id=site_id,
                actor_type=actor_type,
                actor_id=actor_id,
                action=action,
                subject=subject,
                details=details,
            )

    async def append_audit_in(
        self,
        session: AsyncSession,
        *,
        chain_id: str,
        site_id: str | None,
        actor_type: ActorType,
        actor_id: str,
        action: str,
        subject: str,
        details: dict[str, Any] | None = None,
    ) -> AuditEntry:
        """Append inside the caller's transaction; the caller holds ``chain_lock(chain_id)``.

        Use this when the entry must commit atomically with other changes.
        """
        clean = await self._tokenize(session, site_id, details or {})
        if len(canonical_json(clean).encode("utf-8")) > MAX_DETAILS_BYTES:
            raise ValueError("audit details exceed 8 KiB")
        entry = AuditEntry(
            chain_id=chain_id,
            site_id=site_id,
            at=datetime.now(UTC),
            actor_type=actor_type,
            actor_id=actor_id,
            action=action,
            subject=subject,
            details=clean,
        )
        await chain.append(session, entry)
        return entry
