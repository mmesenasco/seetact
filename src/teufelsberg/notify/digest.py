# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The weekly digest (ADR 0044): the period summary as a scheduled notification.

- ``last_slot`` is the latest weekday and hour (``digest`` settings) in a site's time
  zone that is not after now.
- ``DigestScheduler.run_once`` enqueues one digest per site and slot into the outbox
  (ADR 0028), for the channels with ``digest: true``. A ``digest_run`` row with a unique
  slot makes it go out once. A slot more than ``ON_TIME`` old is sent late, once; a
  fresh install skips the slot it never watched.
- ``digest_event`` renders the sentences once, at enqueue time, like every notification.
  Actors and usernames leave only through channels with ``include_personal_data``.
"""

from __future__ import annotations

from datetime import UTC, datetime, time, timedelta, tzinfo
from typing import TYPE_CHECKING, Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import structlog
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError

from teufelsberg.config import WEEKDAYS, DigestSettings
from teufelsberg.db.models import DigestRun, NotificationOutbox
from teufelsberg.i18n import _, ngettext
from teufelsberg.notify.event import SCHEMA, clip
from teufelsberg.summary import period_summary, site_timezone, span

if TYPE_CHECKING:
    from teufelsberg.runtime import Runtime

log = structlog.get_logger("teufelsberg.notify")

PERIOD = timedelta(days=7)
ON_TIME = timedelta(hours=1)  # later than this after its slot, a digest is marked late
KEEP_RUNS = timedelta(days=400)
TOP = 5


def last_slot(now: datetime, tz: tzinfo, cfg: DigestSettings) -> datetime:
    """The latest ``cfg.weekday`` at ``cfg.hour`` in ``tz`` that is not after ``now``."""
    local = now.astimezone(tz)
    back = (local.weekday() - WEEKDAYS.index(cfg.weekday)) % 7
    day = local.date() - timedelta(days=back)
    slot = datetime.combine(day, time(cfg.hour), tzinfo=tz)
    if slot > now:
        slot = datetime.combine(day - timedelta(days=7), time(cfg.hour), tzinfo=tz)
    return slot.astimezone(UTC)


def _zone(name: str) -> tzinfo:
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError):
        return UTC


def _report_link(public_url: str | None, summary: dict[str, Any]) -> str | None:
    """The printable report of the week: whole local days, both included."""
    if not public_url:
        return None
    tz = _zone(str(summary.get("timezone") or "UTC"))
    first = datetime.fromisoformat(summary["from"]).astimezone(tz).date()
    # the days before the slot's day: Monday 08:00 to Monday 08:00 is Monday to Sunday
    last = datetime.fromisoformat(summary["to"]).astimezone(tz).date() - timedelta(days=1)
    return (
        f"{public_url.rstrip('/')}/reports/{summary['site']}"
        f"?from={first.isoformat()}&to={last.isoformat()}"
    )


def _highlights(s: dict[str, Any]) -> list[str]:
    level, events, trend = s["level"], s["events"], s["trend"]
    out = []
    if level["max"] is None:
        out.append(_("Highest level: unknown, no level was computed."))
    elif level["seconds_at_3_or_more"]:
        out.append(
            _("Highest level: {max}, at 3 or more for {duration}.").format(
                max=level["max"], duration=span(level["seconds_at_3_or_more"])
            )
        )
    else:
        out.append(_("Highest level: {max}.").format(max=level["max"]))
    out.append(
        _("Findings: {n}, {high} of high severity (previous week: {before}).").format(
            n=events["total"], high=events["high"], before=trend["events"]["before"]
        )
    )
    return out


def _look_at(s: dict[str, Any]) -> list[str]:
    t, cov = s["to_do"], s["coverage"]
    v = t["new_vulnerabilities"]
    out = []
    if cov["sources_not_reporting"]:
        names = ", ".join(clip(x["name"], 100) for x in cov["sources_not_reporting"][:10])
        out.append(_("Sources not reporting now: {names}.").format(names=names))
    if v["kev"] or v["euvd"] or v["csaf"]:
        out.append(
            _(
                "New vulnerabilities on your devices: {kev} known to be exploited (KEV), "
                "{euvd} in the EU vulnerability database, {csaf} from vendor advisories."
            ).format(kev=v["kev"], euvd=v["euvd"], csaf=v["csaf"])
        )
    if t["assets_unclassified"]:
        out.append(
            ngettext(
                "{n} device has no zone or criticality yet.",
                "{n} devices have no zone or criticality yet.",
                t["assets_unclassified"],
            ).format(n=t["assets_unclassified"])
        )
    if t["exceptions_expiring"]:
        out.append(
            ngettext(
                "{n} exception ends in the next {days} days.",
                "{n} exceptions end in the next {days} days.",
                t["exceptions_expiring"],
            ).format(n=t["exceptions_expiring"], days=t["exceptions_horizon_days"])
        )
    waiting = len(cov["rules_waiting"])
    if waiting:
        out.append(
            ngettext(
                "{n} correlation pattern cannot fire: no connected tool sends what it needs.",
                "{n} correlation patterns cannot fire: no connected tool sends what they need.",
                waiting,
            ).format(n=waiting)
        )
    return out


def _findings(s: dict[str, Any], personal: bool) -> list[str]:
    out = []
    for f in s["top_findings"][:TOP]:
        values = {
            "type": clip(f["type"], 80),
            "source": clip(f["source"], 100),
            "severity": f["severity"],
            "target": clip(f.get("target") or "-", 128),
        }
        if personal and f.get("actor"):
            out.append(
                _("{type} from {actor} on {target}, by {source} (severity {severity})").format(
                    actor=clip(f["actor"], 128), **values
                )
            )
        else:
            out.append(_("{type} on {target}, by {source} (severity {severity})").format(**values))
    return out


def _public_summary(s: dict[str, Any], personal: bool) -> dict[str, Any]:
    """The summary as sent: without actors unless the channel takes personal data."""
    if personal:
        return s
    findings = [{k: v for k, v in f.items() if k != "actor"} for f in s["top_findings"]]
    return {**s, "top_findings": findings, "personal_data": False}


def digest_event(
    summary: dict[str, Any], *, late: bool, public_url: str | None, observe_only: bool = True
) -> dict[str, Any]:
    personal = bool(summary.get("personal_data"))
    s = _public_summary(summary, personal)
    return {
        "schema": SCHEMA,
        "type": "weekly_digest",
        "site": s["site"],
        "at": s["to"],
        "late": late,
        "observe_only": observe_only,
        "period": {"from": s["from"], "to": s["to"]},
        "headline": clip(s["headline"]["text"], 500),
        "reason": {"template": s["headline"]["template"], "text": clip(s["headline"]["text"], 500)},
        "highlights": _highlights(s),
        "silent": [
            {"name": clip(x["name"], 100), "for": span(x["seconds"])}
            for x in s["silence"]["sources"][:10]
        ],
        "look_at": _look_at(s),
        "findings": _findings(s, personal),
        "patterns": [
            ngettext("{title}: once", "{title}: {n} times", c["hits"]).format(
                title=clip(c["title"], 200), n=c["hits"]
            )
            for c in s["correlations"]["items"][:10]
        ],
        "link": _report_link(public_url, s),
        "summary": s,
    }


class DigestScheduler:
    def __init__(self, runtime: Runtime) -> None:
        self.runtime = runtime

    def _channels(self, site: str) -> list[Any]:
        return [
            c
            for c in self.runtime.channels.values()
            if c.settings.digest
            and c.settings.kind != "syslog"
            and (not c.settings.sites or site in c.settings.sites)
        ]

    async def run_once(self, now: datetime) -> int:
        """Enqueue the digests that are due; return how many outbox rows were added."""
        added = 0
        for site in sorted(self.runtime.site_ids):
            try:
                added += await self._site(site, now)
            except IntegrityError:  # another instance took the slot first
                continue
        async with self.runtime.sessionmaker.begin() as s:
            await s.execute(delete(DigestRun).where(DigestRun.slot_at < now - KEEP_RUNS))
        return added

    async def _site(self, site: str, now: datetime) -> int:
        runtime = self.runtime
        site_id = runtime.site_ids[site]
        slot = last_slot(now, site_timezone(runtime, site), runtime.settings_store.digest())
        async with runtime.sessionmaker() as s:
            done = await s.scalar(
                select(DigestRun.id).where(DigestRun.site_id == site_id, DigestRun.slot_at == slot)
            )
            watched = await s.scalar(
                select(DigestRun.id).where(DigestRun.site_id == site_id).limit(1)
            )
        if done is not None:
            return 0
        late = now - slot > ON_TIME
        if watched is None and late:
            # a fresh install: no digest of a week seetact never watched
            await self._record(site_id, slot, now, "skipped", late=False, rows=[])
            log.info("digest_skipped", site=site, slot=slot.isoformat())
            return 0
        channels = self._channels(site)
        summaries: dict[bool, dict[str, Any]] = {}
        rows = []
        for channel in channels:
            personal = channel.settings.include_personal_data
            if personal not in summaries:
                summaries[personal] = await period_summary(
                    runtime, site, slot - PERIOD, slot, personal=personal, now=now
                )
            rows.append(
                NotificationOutbox(
                    site_id=site_id,
                    channel=channel.name,
                    kind="digest",
                    created_at=now,
                    status="pending",
                    attempts=0,
                    next_attempt_at=now,
                    payload=digest_event(
                        summaries[personal],
                        late=late,
                        public_url=runtime.settings.server.public_url,
                        observe_only=not runtime.actuators.acting(site),
                    ),
                )
            )
        await self._record(site_id, slot, now, "sent", late=late, rows=rows)
        log.info("digest_enqueued", site=site, slot=slot.isoformat(), late=late, channels=len(rows))
        return len(rows)

    async def _record(
        self,
        site_id: str,
        slot: datetime,
        now: datetime,
        status: str,
        *,
        late: bool,
        rows: list[NotificationOutbox],
    ) -> None:
        async with self.runtime.sessionmaker.begin() as s:
            s.add(
                DigestRun(
                    site_id=site_id,
                    slot_at=slot,
                    created_at=now,
                    status=status,
                    late=late,
                    channels=len(rows),
                )
            )
            s.add_all(rows)
