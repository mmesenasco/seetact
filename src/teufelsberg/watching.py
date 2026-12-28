# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Which sources can stop something, and which only watch (ADR 0076, point 6).

An intrusion detection engine says ``allowed`` both when it lets something pass and when
it could never stop it. One that has blocked nothing in the last day only watches: its
events are ``seen``, since it cannot know what another tool did next.
"""

from __future__ import annotations

import time
from collections.abc import Collection, Mapping
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from teufelsberg.db.models import Event, Source
from teufelsberg.outcome import outcome

ShownOutcome = Literal["blocked", "not_blocked", "seen"]
WATCHING_PLUGINS = ("suricata", "opnsense")
WINDOW = timedelta(hours=24)
CACHE_S = 300.0


async def _read(s: AsyncSession, site_id: str, now: datetime) -> set[str]:
    ids = await s.scalars(
        select(Event.source_id)
        .join(Source, Source.id == Event.source_id)
        .where(
            Event.site_id == site_id,
            Source.plugin_type.in_(WATCHING_PLUGINS),
            Event.received_at > now - WINDOW,
            Event.attributes["blocked"].as_boolean().is_(True),
        )
        .distinct()
    )
    return set(ids)


class Blocking:
    """The sources of a site that stopped something in the last day, kept for five
    minutes."""

    def __init__(self) -> None:
        self._kept: dict[str, tuple[float, set[str]]] = {}

    def forget(self) -> None:
        self._kept.clear()

    async def of(
        self, sessions: async_sessionmaker[AsyncSession], site_ids: Collection[str]
    ) -> set[str]:
        found: set[str] = set()
        for site_id in site_ids:
            kept = self._kept.get(site_id)
            if kept is None or time.monotonic() - kept[0] >= CACHE_S:
                async with sessions() as s:
                    kept = (time.monotonic(), await _read(s, site_id, datetime.now(UTC)))
                self._kept[site_id] = kept
            found |= kept[1]
        return found


def shown_outcome(
    attributes: Mapping[str, Any], source_id: str, blocking: Collection[str]
) -> ShownOutcome | None:
    result = outcome(attributes)
    allowed = str(attributes.get("action") or "").lower() == "allowed"
    watching = allowed and attributes.get("blocked") is None and source_id not in blocking
    return "seen" if result == "not_blocked" and watching else result
