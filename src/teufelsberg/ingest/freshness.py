# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Source freshness: "silence is not safety".

A source is ``ok`` while signs of life (authenticated pushes, heartbeats,
successful polls) arrive within its expected freshness; otherwise ``stale``.
A source never seen since startup, or since it was added, goes stale after its window
too, so a misconfigured integration is visible instead of looking calm; until then it is
``pending`` and the confidence does not count it as silent. Every status
change is written to the site's evidence chain.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from teufelsberg.db.models import Source
from teufelsberg.evidence.writer import EvidenceWriter
from teufelsberg.ingest.onboarding import clear_rejection
from teufelsberg.ingest.sources import SourceRuntime

MAX_ERROR = 500


INACTIVE = ("disabled", "retired")  # paused or removed: never marked ok or stale


class FreshnessMonitor:
    def __init__(
        self,
        sessionmaker: async_sessionmaker[AsyncSession],
        writer: EvidenceWriter,
        sources: dict[str, SourceRuntime],
        started_at: datetime,
    ) -> None:
        self.sessionmaker = sessionmaker
        self.writer = writer
        self.sources = sources
        self.started_at = started_at

    async def _transition(self, src: SourceRuntime, old: str, new: str, reason: str) -> None:
        await self.writer.append_audit(
            chain_id=src.site_id,
            site_id=src.site_id,
            actor_type="system",
            actor_id="freshness",
            action="source.status_changed",
            subject=f"source:{src.name}",
            details={"source": src.name, "from": old, "to": new, "reason": reason},
        )

    async def mark_alive(
        self, name: str, at: datetime, *, with_events: bool = False, heartbeat: bool = False
    ) -> None:
        """A sign of life. With a heartbeat interval set (ADR 0050), only a heartbeat (from
        the endpoint or seetact's own check of the tool) makes the source ``ok``: events
        still update their time, but cannot hide a broken path."""
        src = self.sources.get(name)
        if src is None:  # paused or retired meanwhile
            return
        counts = heartbeat or not src.cfg.heartbeat_interval_s
        async with self.sessionmaker.begin() as s:
            row = await s.get(Source, src.id)
            if row is None or row.status in INACTIVE:
                return
            old = row.status
            row.last_success_at = (
                at if row.last_success_at is None else max(row.last_success_at, at)
            )
            if heartbeat:
                row.last_heartbeat_at = (
                    at if row.last_heartbeat_at is None else max(row.last_heartbeat_at, at)
                )
            if with_events:
                row.last_event_at = at
            row.retry_after_until = None  # the tool answers again: no wait is pending
            if row.last_rejected_at is not None and row.last_rejected_at <= at:
                clear_rejection(row)
            if counts and old != "ok":
                row.status = "ok"
        if counts and old != "ok":
            await self._transition(
                src, old, "ok", "heartbeat received" if heartbeat else "sign of life received"
            )

    async def mark_error(
        self, name: str, code: str, message: str, at: datetime, *, status: int | None = None
    ) -> None:
        """``code`` goes to the evidence chain; ``message`` (already cleaned) only to the row."""
        src = self.sources.get(name)
        if src is None:
            return
        async with self.sessionmaker.begin() as s:
            row = await s.get(Source, src.id)
            if row is None or row.status in INACTIVE:
                return
            old = row.status
            row.last_error_at = at
            row.last_error = message[:MAX_ERROR]
            row.last_error_code = code[:64]
            row.last_error_status = status
            row.retry_after_until = None
            row.status = "error"
        if old != "error":
            await self._transition(src, old, "error", code)

    async def mark_limited(
        self,
        name: str,
        message: str,
        status: int | None,
        until: datetime | None,
        at: datetime,
    ) -> None:
        """The tool asks seetact to wait (HTTP 429, or 503 with Retry-After). Not a failure:
        the status stays as it is, and the source goes stale only if no read succeeds within
        its expected interval (silence is not safety). Nothing enters the evidence chain
        here; the stale transition, if it comes, does."""
        src = self.sources.get(name)
        if src is None:
            return
        async with self.sessionmaker.begin() as s:
            row = await s.get(Source, src.id)
            if row is None or row.status in INACTIVE:
                return
            row.last_error_at = at
            row.last_error = message[:MAX_ERROR]
            row.last_error_code = "rate_limited"
            row.last_error_status = status
            row.retry_after_until = until
            # an earlier failure is over: the provider answers, and the last good read
            # stays in use; with nothing ever read, the error stands
            recovered = row.status == "error" and row.last_success_at is not None
            if recovered:
                row.status = "ok"
        if recovered:
            await self._transition(
                src, "error", "ok", "the provider limits requests; the last good read stays in use"
            )

    async def check(self, now: datetime) -> None:
        changed: list[tuple[SourceRuntime, str]] = []
        async with self.sessionmaker.begin() as s:
            for src in list(self.sources.values()):
                row = await s.get(Source, src.id)
                if row is None or row.status in ("stale", "error", *INACTIVE):
                    continue
                beats = bool(src.cfg.heartbeat_interval_s)
                last = row.last_heartbeat_at if beats else row.last_success_at
                reference = last or self._since(row)
                if now - reference > timedelta(seconds=src.expected_freshness_s):
                    changed.append((src, row.status))
                    row.status = "stale"
        for src, old in changed:
            what = "heartbeat" if src.cfg.heartbeat_interval_s else "sign of life"
            await self._transition(
                src, old, "stale", f"no {what} for over {src.expected_freshness_s} s"
            )

    def _since(self, row: Source) -> datetime:
        """Where the window of a source never heard from starts: when seetact started, or
        when the source was added or changed after that, so it gets its chance to report."""
        changed = row.updated_at
        if changed is None:
            return self.started_at
        if changed.tzinfo is None:
            changed = changed.replace(tzinfo=UTC)
        return max(self.started_at, changed)

    async def statuses(self) -> dict[str, str]:
        ids = {src.id: name for name, src in self.sources.items()}
        async with self.sessionmaker() as s:
            rows = (await s.execute(select(Source).where(Source.id.in_(ids)))).scalars()
            return {ids[r.id]: r.status for r in rows}
