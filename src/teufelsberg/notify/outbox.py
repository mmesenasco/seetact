# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The notification outbox (ADR 0028): enqueue with the change, deliver with retries.

- ``Outbox.rows`` builds the rows for one change; the engine service adds them in
  the transaction that records the change, so a crash or an unreachable receiver
  never loses a notification.
- ``Notifier.run_once`` delivers what is due. A failure is retried with growing
  pauses (30 s, 1 min, 2 min, ... up to 1 h); after ``GIVE_UP_AFTER`` the row is
  ``failed`` and stays visible in ``status``. Silence of an output is not safety.
- Delivered and failed rows are purged after ``KEEP_FOR``.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

import httpx2 as httpx
import structlog
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from teufelsberg.db.models import NotificationOutbox
from teufelsberg.engine.model import Change, ConfidenceChanged, LevelChanged
from teufelsberg.notify.channels import Channel, send
from teufelsberg.notify.event import (
    action_event,
    confidence_event,
    exception_event,
    level_event,
    reminder_event,
    self_event,
)

log = structlog.get_logger("teufelsberg.notify")

FIRST_RETRY = timedelta(seconds=30)
MAX_RETRY = timedelta(hours=1)
GIVE_UP_AFTER = timedelta(hours=24)
KEEP_FOR = timedelta(days=7)
BATCH = 20


def retry_delay(attempts: int) -> timedelta:
    """Pause after the ``attempts``-th failure (1-based)."""
    seconds = FIRST_RETRY.total_seconds() * 2 ** min(attempts - 1, 16)
    return min(timedelta(seconds=seconds), MAX_RETRY)


# (site, level, missing data) -> the guide a notification carries (ADR 0043)
GuideFor = Callable[[str, int | None, bool], dict[str, Any] | None]


@dataclass
class Outbox:
    channels: dict[str, Channel]
    public_url: str | None = None
    guide_for: GuideFor | None = None
    # the site's time zone name ("" for UTC): messages give the time a person reads there
    zone_for: Callable[[str], str] | None = None
    # whether a responder of the site can act (ADR 0072): then it is not observe-only
    acting_for: Callable[[str], bool] | None = None

    def with_mode(self, site: str, payload: dict[str, Any]) -> dict[str, Any]:
        """``observe_only`` as the site stands: false once one of its responders can act.
        A notification about an action already says false and keeps it."""
        if payload.get("observe_only", True) and self.acting_for is not None:
            payload["observe_only"] = not self.acting_for(site)
        return payload

    def _zoned(self, site: str, payload: dict[str, Any]) -> dict[str, Any]:
        if self.zone_for is not None:
            payload["timezone"] = self.zone_for(site)
        return self.with_mode(site, payload)

    def _guide(self, site: str, level: int | None, missing: bool) -> dict[str, Any] | None:
        return self.guide_for(site, level, missing) if self.guide_for else None

    def exception_rows(
        self,
        site_id: str,
        site: str,
        action: str,
        at: datetime,
        *,
        source: str,
        actor: str,
        types: list[str],
        target: str | None,
        expires_at: datetime,
    ) -> list[NotificationOutbox]:
        """A scoped exception changed (ADR 0038): never silent for the rest of the team."""
        out = []
        for channel in self.channels.values():
            if not channel.wants(site, "exception"):
                continue
            payload = exception_event(
                action,
                site,
                at,
                source=source,
                actor=actor,
                types=types,
                target=target,
                expires_at=expires_at,
                personal=channel.settings.include_personal_data,
                public_url=self.public_url,
            )
            out.append(
                NotificationOutbox(
                    site_id=site_id,
                    channel=channel.name,
                    kind="exception",
                    created_at=at,
                    status="pending",
                    attempts=0,
                    next_attempt_at=at,
                    payload=self._zoned(site, payload),
                )
            )
        return out

    def action_rows(
        self,
        site_id: str,
        site: str,
        what: str,
        at: datetime,
        *,
        action: str,
        alias: str | None,
        case_id: str,
        auto_at: datetime | None,
        duration_s: int | None = None,
    ) -> list[NotificationOutbox]:
        """seetact acts on its own (ADR 0048): every channel serving the site hears of it,
        whatever changes it chose, since a person may have to undo it."""
        out = []
        for channel in self.channels.values():
            if channel.settings.sites and site not in channel.settings.sites:
                continue
            payload = action_event(
                what,
                site,
                at,
                action=action,
                alias=alias,
                case_id=case_id,
                auto_at=auto_at,
                duration_s=duration_s,
                public_url=self.public_url,
            )
            out.append(
                NotificationOutbox(
                    site_id=site_id,
                    channel=channel.name,
                    kind="action",
                    created_at=at,
                    status="pending",
                    attempts=0,
                    next_attempt_at=at,
                    payload=self._zoned(site, payload),
                )
            )
        return out

    def reminder_rows(
        self, site_id: str, site: str, at: datetime, *, key: str, text: str, case_id: str
    ) -> list[NotificationOutbox]:
        """A module's reminder on a case (ADR 0073): every channel serving the site, as
        for an action, since a person must act on it. Not to syslog, which is a log."""
        out = []
        for channel in self.channels.values():
            if channel.settings.kind == "syslog":
                continue
            if channel.settings.sites and site not in channel.settings.sites:
                continue
            payload = reminder_event(
                site, at, key=key, text=text, case_id=case_id, public_url=self.public_url
            )
            out.append(
                NotificationOutbox(
                    site_id=site_id,
                    channel=channel.name,
                    kind="reminder",
                    created_at=at,
                    status="pending",
                    attempts=0,
                    next_attempt_at=at,
                    payload=self._zoned(site, payload),
                )
            )
        return out

    def self_rows(
        self, sites: list[tuple[str, str, str]], kind: str, at: datetime
    ) -> list[NotificationOutbox]:
        """An action on seetact itself (ADR 0065): one message per channel serving any of
        ``sites`` (name, id, event id), whatever changes the channel chose."""
        out = []
        for channel in self.channels.values():
            mine = [
                x for x in sites if not channel.settings.sites or x[0] in channel.settings.sites
            ]
            if not mine:
                continue
            name, site_id, event_id = mine[0]
            payload = self_event(
                kind, [x[0] for x in mine], at, event_id=event_id, public_url=self.public_url
            )
            out.append(
                NotificationOutbox(
                    site_id=site_id,
                    channel=channel.name,
                    kind="self",
                    created_at=at,
                    status="pending",
                    attempts=0,
                    next_attempt_at=at,
                    payload=self._zoned(name, payload),
                )
            )
        return out

    def rows(
        self,
        site_id: str,
        site: str,
        change: Change,
        *,
        level: int,
        confidence: str,
        who: str | None = None,
    ) -> list[NotificationOutbox]:
        out = []
        guide: dict[str, Any] | None = None
        if isinstance(change, LevelChanged) and change.to_level >= 3:
            if change.to_level > (change.from_level or 0):
                guide = self._guide(site, change.to_level, False)
        elif isinstance(change, ConfidenceChanged) and change.to_state != "ok":
            guide = self._guide(site, None, True)
        for channel in self.channels.values():
            event: dict[str, Any]
            personal = channel.settings.include_personal_data
            if isinstance(change, LevelChanged):
                touched = max(change.from_level or 0, change.to_level)
                if not channel.wants(site, "level", touched):
                    continue
                event = level_event(
                    change,
                    site,
                    confidence,
                    personal=personal,
                    public_url=self.public_url,
                    who=who,
                    guide=guide,
                )
                kind = "level"
            elif isinstance(change, ConfidenceChanged):
                if not channel.wants(site, "confidence"):
                    continue
                event = confidence_event(
                    change,
                    site,
                    level,
                    public_url=self.public_url,
                    personal=personal,
                    guide=guide,
                )
                kind = "confidence"
            else:
                continue
            out.append(
                NotificationOutbox(
                    site_id=site_id,
                    channel=channel.name,
                    kind=kind,
                    created_at=change.at,
                    status="pending",
                    attempts=0,
                    next_attempt_at=change.at,
                    payload=self._zoned(site, event),
                )
            )
        return out


class Notifier:
    def __init__(
        self,
        sessionmaker: async_sessionmaker[AsyncSession],
        channels: dict[str, Channel],
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.sessionmaker = sessionmaker
        self.channels = channels
        self.transport = transport

    async def run_once(self, now: datetime) -> int:
        """Deliver what is due; return how many rows were attempted."""
        async with self.sessionmaker() as s:
            due = (
                await s.scalars(
                    select(NotificationOutbox)
                    .where(
                        NotificationOutbox.status == "pending",
                        NotificationOutbox.next_attempt_at <= now,
                    )
                    .order_by(NotificationOutbox.created_at, NotificationOutbox.id)
                    .limit(BATCH)
                )
            ).all()
        for row in due:
            await self._deliver(row, now)
        await self.purge(now)
        return len(due)

    async def _deliver(self, row: NotificationOutbox, now: datetime) -> None:
        channel = self.channels.get(row.channel)
        error = (
            "channel_removed"
            if channel is None
            else await send(channel, row.payload, row.id, transport=self.transport)
        )
        async with self.sessionmaker.begin() as s:
            current = await s.get(NotificationOutbox, row.id)
            if current is None:
                return
            current.attempts += 1
            if error is None:
                current.status, current.delivered_at = "delivered", now
                log.info("notification_delivered", channel=row.channel, kind=row.kind)
                return
            current.last_error, current.last_error_at = error, now
            if channel is None or now - current.created_at >= GIVE_UP_AFTER:
                current.status = "failed"
                log.error(
                    "notification_abandoned",
                    channel=row.channel,
                    kind=row.kind,
                    error=error,
                    attempts=current.attempts,
                )
            else:
                current.next_attempt_at = now + retry_delay(current.attempts)
                log.warning(
                    "notification_failed",
                    channel=row.channel,
                    kind=row.kind,
                    error=error,
                    attempts=current.attempts,
                )

    async def purge(self, now: datetime) -> None:
        async with self.sessionmaker.begin() as s:
            await s.execute(
                delete(NotificationOutbox).where(
                    NotificationOutbox.status.in_(("delivered", "failed")),
                    NotificationOutbox.created_at < now - KEEP_FOR,
                )
            )


async def status(s: AsyncSession, channels: dict[str, Channel]) -> list[dict[str, Any]]:
    """Per channel: backlog, failures kept, last success and last error."""
    counts: dict[tuple[str, str], int] = {
        (c, st): n
        for c, st, n in (
            await s.execute(
                select(
                    NotificationOutbox.channel, NotificationOutbox.status, func.count()
                ).group_by(NotificationOutbox.channel, NotificationOutbox.status)
            )
        ).all()
    }
    out = []
    for name in sorted(set(channels) | {c for c, _ in counts}):
        last_ok = await s.scalar(
            select(func.max(NotificationOutbox.delivered_at)).where(
                NotificationOutbox.channel == name
            )
        )
        last_err = (
            await s.execute(
                select(NotificationOutbox.last_error, NotificationOutbox.last_error_at)
                .where(
                    NotificationOutbox.channel == name,
                    NotificationOutbox.last_error_at.is_not(None),
                )
                .order_by(NotificationOutbox.last_error_at.desc())
                .limit(1)
            )
        ).first()
        channel = channels.get(name)
        out.append(
            {
                "name": name,
                "kind": channel.settings.kind if channel else None,
                "configured": channel is not None,
                "sites": list(channel.settings.sites) if channel else [],
                "pending": counts.get((name, "pending"), 0),
                "failed": counts.get((name, "failed"), 0),
                "last_delivered_at": last_ok.isoformat() if last_ok else None,
                "last_error": last_err[0] if last_err else None,
                "last_error_at": last_err[1].isoformat() if last_err and last_err[1] else None,
            }
        )
    return out
