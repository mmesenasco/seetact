# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Ingest completeness in the evidence chain (data-model.md "Ingest rollups").

Accepted events are operational data, not evidence. To make deletion or
forgery of event rows detectable, every closed hourly window of a site is
summarized in one ``ingest.rollup`` audit entry on that site's chain: per-source
counters and a digest of the rows created in the window. Quiet hours get an
entry too: silence is recorded, never inferred.

The digest covers only immutable fields (id, source, received_at, category,
type) and no personal data, so the evidence chain holds no IP-derived values.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import case, delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from teufelsberg.db.models import (
    CORE_ORIGIN,
    AuditEntry,
    Event,
    IngestWindow,
    RollupState,
    Site,
    Source,
    UnreadProgram,
)
from teufelsberg.evidence.chain import chain_lock
from teufelsberg.evidence.writer import EvidenceWriter
from teufelsberg.ingest.pipeline import window_start

WINDOW = timedelta(hours=1)
ROLLUP_GRACE = timedelta(seconds=120)  # in-flight requests finish before a window closes
MAX_WINDOWS_PER_RUN = 168  # catch-up after a long outage is spread over several runs
ACTION = "ingest.rollup"
PURGED = "retention.purged"  # also in teufelsberg.retention
TRUNCATED = "chain.truncated"
COUNTERS = ("accepted", "deduplicated", "aggregated", "rejected", "filtered", "not_recognised")
SYSLOG_ONLY = ("filtered", "not_recognised")


def _iso(at: datetime) -> str:
    return at.strftime("%Y-%m-%dT%H:%M:%SZ")


async def _rows_in_window(
    session: AsyncSession, site_id: str, start: datetime, end: datetime
) -> tuple[int, str]:
    rows = (
        await session.execute(
            select(Event.id, Event.source_id, Event.received_at, Event.category, Event.type)
            .where(Event.site_id == site_id, Event.received_at >= start, Event.received_at < end)
            .order_by(Event.id)
        )
    ).all()
    h = hashlib.sha256()
    for row_id, source_id, received_at, category, type_ in rows:
        h.update(f"{row_id}|{source_id}|{_iso(received_at)}|{category}|{type_}\n".encode())
    return len(rows), h.hexdigest()


@dataclass
class RollupJob:
    sessionmaker: async_sessionmaker[AsyncSession]
    writer: EvidenceWriter
    site_ids: dict[str, str]  # site name -> id
    events_days: int

    async def run_once(self, now: datetime) -> int:
        """Close every window of every site that ended more than ROLLUP_GRACE ago."""
        written = 0
        for site_id in sorted(self.site_ids.values()):
            while written < MAX_WINDOWS_PER_RUN and await self._close_next(site_id, now):
                written += 1
        return written

    async def _close_next(self, site_id: str, now: datetime) -> bool:
        async with chain_lock(site_id), self.sessionmaker.begin() as session:
            state = await session.get(RollupState, site_id)
            if state is None:
                oldest = (
                    await session.execute(
                        select(func.min(IngestWindow.window_start)).where(
                            IngestWindow.site_id == site_id
                        )
                    )
                ).scalar_one_or_none()
                start = window_start(now) if oldest is None else min(oldest, window_start(now))
                state = RollupState(site_id=site_id, next_window_start=start)
                session.add(state)
                await session.flush()
            start = state.next_window_start
            end = start + WINDOW
            if end + ROLLUP_GRACE > now:
                return False
            # Counters of earlier windows (clock moved backwards) are folded in, never lost.
            windows = (
                await session.execute(
                    select(IngestWindow, Source.config_ref)
                    .join(Source, Source.id == IngestWindow.source_id)
                    .where(IngestWindow.site_id == site_id, IngestWindow.window_start < end)
                )
            ).all()
            sources: dict[str, dict[str, int]] = {}
            for win, name in windows:
                counts = sources.setdefault(name, dict.fromkeys(COUNTERS, 0))
                for key in COUNTERS:
                    counts[key] += getattr(win, key)
            for counts in sources.values():
                for key in SYSLOG_ONLY:  # older entries never had these keys
                    if not counts[key]:
                        del counts[key]
            n_rows, digest = await _rows_in_window(session, site_id, start, end)
            await self.writer.append_audit_in(
                session,
                chain_id=site_id,
                site_id=site_id,
                actor_type="system",
                actor_id="rollup",
                action=ACTION,
                subject="ingest",
                details={
                    "window_start": _iso(start),
                    "window_end": _iso(end),
                    "sources": dict(sorted(sources.items())),
                    "rows": n_rows,
                    "rows_digest": digest,
                },
            )
            await session.execute(
                delete(IngestWindow).where(
                    IngestWindow.site_id == site_id, IngestWindow.window_start < end
                )
            )
            state.next_window_start = end
        return True

    async def verify(self, now: datetime | None = None) -> dict[str, Any]:
        return await verify_ingest(self.sessionmaker, self.events_days, now)


async def recent_counts(
    session: AsyncSession,
    site_id: str,
    source_id: str,
    name: str,
    now: datetime,
    hours: int = 24,
) -> dict[str, int]:
    """What a source sent in the last ``hours`` hourly windows, the current one included:
    the open windows' counters plus the closed windows' rollup entries."""
    return (await recent_counts_by_source(session, site_id, {source_id: name}, now, hours))[name]


async def unread_programs(
    session: AsyncSession, source_id: str, now: datetime, hours: int = 24
) -> list[dict[str, Any]]:
    """The programs whose lines a source's plugin did not understand in the last
    ``hours`` hourly windows, the most lines first."""
    since = window_start(now) - timedelta(hours=hours - 1)
    rows = await session.execute(
        select(UnreadProgram.program, func.sum(UnreadProgram.lines))
        .where(UnreadProgram.source_id == source_id, UnreadProgram.window_start >= since)
        .group_by(UnreadProgram.program)
    )
    found = [{"program": program, "lines": int(lines)} for program, lines in rows]
    return sorted(found, key=lambda r: (-r["lines"], r["program"]))


async def recent_counts_by_source(
    session: AsyncSession,
    site_id: str,
    sources: Mapping[str, str],
    now: datetime,
    hours: int = 24,
) -> dict[str, dict[str, int]]:
    """:func:`recent_counts` for several sources of one site (id -> name), reading the
    windows and the rollup entries once: keyed by source name."""
    since = window_start(now) - timedelta(hours=hours - 1)
    totals = {name: dict.fromkeys(COUNTERS, 0) for name in sources.values()}
    if not sources:
        return totals
    windows = await session.scalars(
        select(IngestWindow).where(
            IngestWindow.source_id.in_(list(sources)), IngestWindow.window_start >= since
        )
    )
    for win in windows:
        into = totals[sources[win.source_id]]
        for key in COUNTERS:
            into[key] += getattr(win, key)
    # A window is closed shortly after it ends, so its entry is never older than its start.
    entries = await session.scalars(
        select(AuditEntry.details).where(
            AuditEntry.chain_id == site_id,
            AuditEntry.action == ACTION,
            AuditEntry.at >= since,
        )
    )
    for details in entries:
        if not isinstance(details, dict) or str(details.get("window_start", "")) < _iso(since):
            continue
        sent = details.get("sources") or {}
        if not isinstance(sent, dict):
            continue
        for name, into in totals.items():
            counts = sent.get(name) or {}
            if not isinstance(counts, dict):
                continue
            for key in COUNTERS:
                value = counts.get(key, 0)
                if isinstance(value, int):
                    into[key] += value
    return totals


def _parse(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


async def verify_ingest(
    sessionmaker: async_sessionmaker[AsyncSession],
    events_days: int,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Check event rows against the rollups recorded in the (separately verified) chains.

    - each rollup window still within event retention: row count and digest match;
    - rollups are contiguous (no window skipped);
    - per site, the sum of event counts equals the occurrences recorded in rollups
      plus the still-open windows, minus what retention purged (``retention.purged``).
      The events seetact makes about itself (ADR 0065) never come in from a source, so
      no counter holds them: they are left out of both sides and told apart
      (``own_events``). The rows and digests of the windows cover them.
      Rollups and purges deleted with an evidence prefix are carried by the
      ``chain.truncated`` entry, so this keeps holding after both kinds of retention.
    """
    now = now or datetime.now(UTC)
    horizon = now - timedelta(days=events_days)
    sites: list[dict[str, Any]] = []
    async with sessionmaker() as session:
        for site_id, site_name in (await session.execute(select(Site.id, Site.name))).all():
            entries = (
                (
                    await session.execute(
                        select(AuditEntry)
                        .where(
                            AuditEntry.chain_id == site_id,
                            AuditEntry.action.in_((ACTION, PURGED, TRUNCATED)),
                        )
                        .order_by(AuditEntry.seq)
                    )
                )
                .scalars()
                .all()
            )
            mismatched: list[dict[str, Any]] = []
            gaps: list[dict[str, str]] = []
            recorded = purged = 0
            site_horizon = horizon
            mark = max(
                (e for e in entries if e.action == TRUNCATED),
                key=lambda e: int(e.details["through_seq"]),
                default=None,
            )
            base = 0
            if mark is not None:
                base = int(mark.details["through_seq"])
                recorded += int(mark.details["carried"]["rollup_occurrences"])
                purged += int(mark.details["carried"]["purged_occurrences"])
            for entry in entries:
                if entry.seq <= base or entry.action != PURGED:
                    continue
                purged += int(entry.details["occurrences"])
                site_horizon = max(site_horizon, _parse(entry.details["events_before"]))
            checked = 0
            prev_end: str | None = None
            for entry in entries:
                if entry.seq <= base or entry.action != ACTION:
                    continue
                d = entry.details
                if prev_end is not None and d["window_start"] != prev_end:
                    gaps.append({"after": prev_end, "next": d["window_start"]})
                prev_end = d["window_end"]
                for counts in d["sources"].values():
                    recorded += counts["accepted"] + counts["deduplicated"] + counts["aggregated"]
                start, end = _parse(d["window_start"]), _parse(d["window_end"])
                if end <= site_horizon:
                    continue  # rows purged by retention; the entry itself stays as evidence
                checked += 1
                n_rows, digest = await _rows_in_window(session, site_id, start, end)
                if n_rows != d["rows"] or digest != d["rows_digest"]:
                    mismatched.append(
                        {
                            "window_start": d["window_start"],
                            "expected_rows": d["rows"],
                            "actual_rows": n_rows,
                        }
                    )
            open_counts = (
                await session.execute(
                    select(
                        func.coalesce(
                            func.sum(
                                IngestWindow.accepted
                                + IngestWindow.deduplicated
                                + IngestWindow.aggregated
                            ),
                            0,
                        )
                    ).where(IngestWindow.site_id == site_id)
                )
            ).scalar_one()
            total, own = (
                await session.execute(
                    select(
                        func.coalesce(func.sum(Event.count), 0),
                        func.coalesce(
                            func.sum(case((Source.origin == CORE_ORIGIN, Event.count), else_=0)), 0
                        ),
                    )
                    .join(Source, Source.id == Event.source_id)
                    .where(Event.site_id == site_id)
                )
            ).one()
            actual = int(total) - int(own)
            expected = recorded + int(open_counts) - purged
            sites.append(
                {
                    "site": site_name,
                    "site_id": site_id,
                    "ok": not mismatched and not gaps and expected == actual,
                    "rollups": sum(1 for e in entries if e.action == ACTION and e.seq > base),
                    "purged_total": purged,
                    "windows_checked": checked,
                    "mismatched_windows": mismatched,
                    "gaps": gaps,
                    "totals_ok": expected == actual,
                    "expected_total": expected,
                    "actual_total": actual,
                    "own_events": int(own),
                }
            )
    return {"ok": all(s["ok"] for s in sites), "sites": sites}
