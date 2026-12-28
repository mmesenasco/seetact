# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""What came before an event or an episode, as counts and dates ("Seen before").

The AI triage (ADR 0047) and the event's page read the same history, from the same
queries: the actor's earlier events on the site in the 30 days before, how many other
addresses produced the same types around the same time, how many earlier events of these
types were dismissed (by category) or expected by an exception, and when these types were
last seen. Counts and dates only: no address, no name, no text a person wrote. Each query
is bounded.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from teufelsberg.db.models import Event

HISTORY = timedelta(days=30)  # the actor's earlier events, earlier dismissals
WAVE = timedelta(hours=24)  # other addresses with the same types
MAX_COUNT = 1000  # a count beyond it is reported as this


@dataclass(frozen=True)
class Precedents:
    """``earlier_events``: the actor's events (with their repeats) in the 30 days before
    ``start`` (None: no actor), ``first_seen`` the earliest of them; ``other_actors``:
    other addresses with any of the types in the 24 hours up to ``end``; ``dismissed``:
    earlier events of these types dismissed, by category; ``expected``: those an
    exception expected; ``last_seen_at``: when these types were last seen before
    ``start``."""

    earlier_events: int | None = None
    first_seen: datetime | None = None
    other_actors: int = 0
    dismissed: dict[str, int] = field(default_factory=dict)
    expected: int = 0
    last_seen_at: datetime | None = None


async def precedents(
    s: AsyncSession,
    site_id: str,
    *,
    types: Sequence[str],
    actor: str | None,
    start: datetime,
    end: datetime,
    exclude_ids: Sequence[str],
) -> Precedents:
    earlier, first_seen = None, None
    if actor:
        capped = (
            select(Event.received_at, Event.count)
            .where(
                Event.site_id == site_id,
                Event.actor == actor,
                Event.received_at >= start - HISTORY,
                Event.received_at < start,
            )
            .limit(MAX_COUNT + 1)
            .subquery()
        )
        earlier, first_seen = (
            await s.execute(select(func.sum(capped.c.count), func.min(capped.c.received_at)))
        ).one()
    others = (
        await s.scalar(
            select(func.count(func.distinct(Event.actor))).where(
                Event.site_id == site_id,
                Event.type.in_(types),
                Event.received_at >= end - WAVE,
                Event.received_at <= end,
                Event.actor.is_not(None),
                *([Event.actor != actor] if actor else []),
            )
        )
        if types
        else 0
    )
    dismissed = (
        (
            await s.execute(
                select(Event.dismissed_category, func.count())
                .where(
                    Event.site_id == site_id,
                    Event.type.in_(types),
                    Event.received_at >= start - HISTORY,
                    Event.received_at <= end,
                    Event.dismissed_at.is_not(None),
                    Event.id.not_in(exclude_ids),
                )
                .group_by(Event.dismissed_category)
            )
        ).all()
        if types
        else []
    )
    expected, last_seen = 0, None
    if types:
        earlier_of_types = (
            Event.site_id == site_id,
            Event.type.in_(types),
            Event.received_at >= start - HISTORY,
            Event.received_at < start,
            Event.id.not_in(exclude_ids),
        )
        expected = int(
            await s.scalar(
                select(func.count()).select_from(
                    select(Event.id)
                    .where(*earlier_of_types, Event.expected_by.is_not(None))
                    .limit(MAX_COUNT + 1)
                    .subquery()
                )
            )
            or 0
        )
        last_seen = await s.scalar(select(func.max(Event.received_at)).where(*earlier_of_types))
    return Precedents(
        earlier_events=int(earlier or 0) if actor else None,
        first_seen=first_seen,
        other_actors=int(others or 0),
        dismissed={str(k or ""): int(n) for k, n in dismissed},
        expected=min(expected, MAX_COUNT),
        last_seen_at=last_seen,
    )
