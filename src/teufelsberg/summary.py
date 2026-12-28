# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The summary of a site over a period (ADR 0044).

One computation feeds the weekly digest, the printable report and
``GET /api/v1/sites/{site}/summary``. It reads only what seetact already keeps: level
and confidence changes (evidence), events by ``received_at``, correlation hits from the
engine input log, and the current inventory and exceptions.

Silence comes before numbers: a period with missing data never reads as a calm one, and
the opening sentence says so first. No addresses or usernames leave this module unless
``personal`` is set (the report, on an admin's request, ADR 0044)."""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta, tzinfo
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from teufelsberg.db.models import (
    ConfidenceChange,
    CsafMatch,
    EngineInput,
    EuvdMatch,
    Event,
    KevMatch,
    LevelChange,
    ScopedException,
    Source,
)
from teufelsberg.events_api import HIT_KINDS, _is_hit
from teufelsberg.i18n import _, ngettext
from teufelsberg.inventory_api import asset_views
from teufelsberg.rules_api import site_rules
from teufelsberg.runtime import Runtime
from teufelsberg.vault import TOKEN_PREFIX

DEFAULT_PERIOD = timedelta(days=7)
MAX_PERIOD = timedelta(days=92)
HIGH_SEVERITY = 70
RAISED_LEVEL = 3
TOP_FINDINGS = 5
EXPIRY_HORIZON = timedelta(days=14)  # exceptions ending soon enough to plan for
MAX_CORRELATION_SCAN = 20_000
ATTENTION = ("stale", "error")  # source states that mean data is not arriving now


@dataclass(frozen=True)
class Step:
    """The level from ``at`` on; None while no level is known."""

    at: datetime
    level: int | None


def _utc(at: datetime) -> datetime:
    return at.replace(tzinfo=UTC) if at.tzinfo is None else at.astimezone(UTC)


def _segments(
    steps: Sequence[tuple[datetime, Any]], start: datetime, end: datetime, before: Any
) -> Iterable[tuple[datetime, datetime, Any]]:
    """[a, b) pieces of [start, end) with the value in force, from ascending steps."""
    value = before
    cursor = start
    for at, new in steps:
        at = _utc(at)
        if at <= start:
            value = new
            continue
        if at >= end:
            break
        if at > cursor:
            yield cursor, at, value
        cursor, value = at, new
    if cursor < end:
        yield cursor, end, value


def _days(start: datetime, end: datetime, tz: tzinfo) -> list[tuple[date, datetime, datetime]]:
    out = []
    day = start.astimezone(tz).date()
    last = (end - timedelta(microseconds=1)).astimezone(tz).date()
    while day <= last:
        a = datetime.combine(day, time(), tzinfo=tz).astimezone(UTC)
        b = datetime.combine(day + timedelta(days=1), time(), tzinfo=tz).astimezone(UTC)
        out.append((day, max(a, start), min(b, end)))
        day += timedelta(days=1)
    return out


def _highest(values: Iterable[int | None]) -> int | None:
    known = [v for v in values if v is not None]
    return max(known) if known else None


def level_by_day(
    steps: Sequence[Step], start: datetime, end: datetime, tz: tzinfo
) -> dict[str, Any]:
    """Highest level per local day, time at 3 or more, and time with no level known."""
    start, end = _utc(start), _utc(end)
    pairs = sorted(((_utc(s.at), s.level) for s in steps), key=lambda p: p[0])
    pieces = list(_segments(pairs, start, end, None))
    days = []
    for day, a, b in _days(start, end, tz):
        levels = [v for x, y, v in pieces if x < b and y > a]
        days.append({"day": day.isoformat(), "max": _highest(levels)})
    raised = sum(
        (b - a).total_seconds() for a, b, v in pieces if v is not None and v >= RAISED_LEVEL
    )
    unknown = sum((b - a).total_seconds() for a, b, v in pieces if v is None)
    return {
        "days": days,
        "max": _highest(v for _a, _b, v in pieces),
        "start": pieces[0][2] if pieces else None,
        "end": pieces[-1][2] if pieces else None,
        "seconds_at_3_or_more": int(raised),
        "seconds_unknown": int(unknown),
    }


def silence(
    changes: Sequence[tuple[str, Sequence[str], datetime]],
    start: datetime,
    end: datetime,
    names: dict[str, str],
) -> dict[str, Any]:
    """Time the confidence was not ok, overall and per stale source (longest first).
    No confidence known counts as silence: missing data never reads as calm."""
    start, end = _utc(start), _utc(end)
    pairs = sorted(
        ((_utc(at), (state, tuple(ids))) for state, ids, at in changes), key=lambda p: p[0]
    )
    total = 0.0
    per: dict[str, float] = {}
    for a, b, (state, ids) in _segments(pairs, start, end, ("unknown", ())):
        if state == "ok":
            continue
        span = (b - a).total_seconds()
        total += span
        for source_id in ids:
            per[source_id] = per.get(source_id, 0.0) + span
    sources = [
        {"id": sid, "name": names.get(sid, sid), "seconds": int(sec)}
        for sid, sec in sorted(per.items(), key=lambda kv: (-kv[1], names.get(kv[0], kv[0])))
    ]
    return {"seconds": int(total), "sources": sources}


TREND_KEYS = ("events", "high", "max_level", "seconds_at_3_or_more")


def trend(now: dict[str, Any], before: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key in TREND_KEYS:
        a, b = now.get(key), before.get(key)
        if a is None or b is None:
            direction = "unknown"
        elif a > b:
            direction = "up"
        elif a < b:
            direction = "down"
        else:
            direction = "same"
        out[key] = {"now": a, "before": b, "direction": direction}
    return out


def span(seconds: int) -> str:
    """A duration for a sentence: 40 minutes, 5 hours, 2 days."""
    if seconds < 2 * 3600:
        n = max(1, seconds // 60)
        return ngettext("{n} minute", "{n} minutes", n).format(n=n)
    if seconds < 2 * 86400:
        n = seconds // 3600
        return ngettext("{n} hour", "{n} hours", n).format(n=n)
    n = seconds // 86400
    return ngettext("{n} day", "{n} days", n).format(n=n)


def headline(
    level: dict[str, Any], silent: dict[str, Any], *, high: int, period_days: int
) -> dict[str, Any]:
    """The opening sentence: template id, raw parameters and the rendered text."""
    top = level.get("max")
    quiet_for = silent.get("seconds", 0)
    sources = silent.get("sources") or []
    source = sources[0]["name"] if sources else None
    params: dict[str, Any] = {"max": top, "high": high, "days": period_days}
    if top is None:
        template = "summary.no_level"
        text = _("No alert level was computed in this period, so seetact cannot say how it went.")
    elif quiet_for and top < RAISED_LEVEL:
        params |= {"seconds": quiet_for, "source": source}
        if source is not None:
            template = "summary.quiet_but_silent"
            text = _(
                "The level stayed at {max} or below, but {source} was silent for {duration}: "
                "the quiet may not be real."
            ).format(max=top, source=source, duration=span(quiet_for))
        else:
            template = "summary.quiet_but_data_missing"
            text = _(
                "The level stayed at {max} or below, but data was missing for {duration}: "
                "the quiet may not be real."
            ).format(max=top, duration=span(quiet_for))
    elif quiet_for:
        template = "summary.raised_but_silent"
        params |= {"seconds": quiet_for, "source": source}
        text = _("The level reached {max}, and data was missing for {duration} as well.").format(
            max=top, duration=span(quiet_for)
        )
    elif top >= RAISED_LEVEL:
        template = "summary.raised"
        params["seconds"] = level.get("seconds_at_3_or_more", 0)
        text = ngettext(
            "The level reached {max} and stayed at 3 or more for {duration}, "
            "with {high} high-severity finding.",
            "The level reached {max} and stayed at 3 or more for {duration}, "
            "with {high} high-severity findings.",
            high,
        ).format(max=top, duration=span(params["seconds"]), high=high)
    else:
        template = "summary.quiet"
        text = _("The level stayed at {max} or below, and every source kept reporting.").format(
            max=top
        )
    return {"template": template, "params": params, "text": text}


# --- reading the database ------------------------------------------------------------------


def site_timezone(runtime: Runtime, site: str) -> tzinfo:
    name = runtime.settings_store.profile(site).timezone
    if not name:
        return UTC
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError):
        return UTC


async def _changes(
    s: AsyncSession, model: Any, site_id: str, since: datetime, until: datetime
) -> list[Any]:
    """Rows from ``since`` to ``until``, plus the last one before ``since``."""
    q = select(model).where(model.site_id == site_id)
    prior = await s.scalar(q.where(model.at < since).order_by(model.seq.desc()).limit(1))
    rows = (await s.scalars(q.where(model.at >= since, model.at < until).order_by(model.seq))).all()
    return ([prior] if prior is not None else []) + list(rows)


async def _event_counts(
    s: AsyncSession, site_id: str, start: datetime, end: datetime
) -> dict[str, Any]:
    in_period = (Event.site_id == site_id, Event.received_at >= start, Event.received_at < end)
    real = (*in_period, Event.dismissed_at.is_(None), Event.expected_by.is_(None))
    by_category = dict(
        (
            await s.execute(
                select(Event.category, func.count()).where(*real).group_by(Event.category)
            )
        ).all()
    )
    high = await s.scalar(
        select(func.count()).select_from(Event).where(*real, Event.severity >= HIGH_SEVERITY)
    )
    dismissed = await s.scalar(
        select(func.count()).select_from(Event).where(*in_period, Event.dismissed_at.is_not(None))
    )
    expected = await s.scalar(
        select(func.count())
        .select_from(Event)
        .where(*in_period, Event.dismissed_at.is_(None), Event.expected_by.is_not(None))
    )
    return {
        "total": sum(by_category.values()),
        "high": high or 0,
        "by_category": dict(sorted(by_category.items(), key=lambda kv: (-kv[1], kv[0]))),
        "dismissed": dismissed or 0,
        "expected": expected or 0,
    }


def _is_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    return True


def _shown_target(value: str | None) -> str | None:
    """A target names a service or a host name; an address or a vault token is personal."""
    if not value or value.startswith(TOKEN_PREFIX) or _is_address(value):
        return None
    return value


async def _top_findings(
    s: AsyncSession,
    site_id: str,
    start: datetime,
    end: datetime,
    names: dict[str, str],
    personal: bool,
) -> list[dict[str, Any]]:
    rows = (
        await s.scalars(
            select(Event)
            .where(
                Event.site_id == site_id,
                Event.received_at >= start,
                Event.received_at < end,
                Event.dismissed_at.is_(None),
                Event.expected_by.is_(None),
            )
            .order_by(Event.severity.desc(), Event.received_at.desc())
            .limit(TOP_FINDINGS)
        )
    ).all()
    out = []
    for e in rows:
        item: dict[str, Any] = {
            "id": e.id,
            "received_at": _utc(e.received_at).isoformat(),
            "source": names.get(e.source_id, e.source_id),
            "category": e.category,
            "type": e.type,
            "severity": e.severity,
            "count": e.count,
            "target": e.target if personal else _shown_target(e.target),
        }
        if personal:
            item["actor"] = e.actor
        out.append(item)
    return out


async def _correlations(
    runtime: Runtime, s: AsyncSession, site_id: str, start: datetime, end: datetime
) -> dict[str, Any]:
    rules = {r.id: r for r in (runtime.engine_service.rules if runtime.engine_service else [])}
    rows = (
        await s.scalars(
            select(EngineInput)
            .where(
                EngineInput.site_id == site_id,
                EngineInput.kind.in_(HIT_KINDS),
                EngineInput.at >= start,
                EngineInput.at < end,
            )
            .order_by(EngineInput.seq)
            .limit(MAX_CORRELATION_SCAN + 1)
        )
    ).all()
    found: dict[str, dict[str, Any]] = {}
    for row in rows[:MAX_CORRELATION_SCAN]:
        if not _is_hit(row):
            continue
        p = row.payload
        rule_id = str(p.get("type") or "")
        rule = rules.get(rule_id)
        entry = found.setdefault(
            rule_id,
            {
                "rule": rule_id,
                "title": rule.title if rule is not None else rule_id,
                "hits": set(),
                "severity": 0,
                "last_at": None,
            },
        )
        entry["hits"].add(p.get("event_id") or row.id)
        entry["severity"] = max(entry["severity"], int(p.get("severity") or 0))
        entry["last_at"] = _utc(row.at).isoformat()
    items = [{**e, "hits": len(e["hits"])} for e in found.values()]
    items.sort(key=lambda e: (-e["severity"], -e["hits"], e["rule"]))
    return {"items": items, "truncated": len(rows) > MAX_CORRELATION_SCAN}


async def _coverage(runtime: Runtime, s: AsyncSession, site: str, site_id: str) -> dict[str, Any]:
    waiting = [
        {"id": r["id"], "title": r["title"]}
        for r in site_rules(runtime, site)
        if r["status"] == "waiting"
    ]
    sources = (
        await s.scalars(
            select(Source)
            .where(Source.site_id == site_id, Source.status.in_(ATTENTION), Source.managed())
            .order_by(Source.config_ref)
        )
    ).all()
    return {
        "rules_waiting": waiting,
        "sources_not_reporting": [{"name": x.config_ref, "status": x.status} for x in sources],
    }


async def _to_do(
    s: AsyncSession,
    site_id: str,
    unclassified: int,
    start: datetime,
    end: datetime,
    now: datetime,
) -> dict[str, Any]:
    expiring = await s.scalar(
        select(func.count())
        .select_from(ScopedException)
        .where(
            ScopedException.site_id == site_id,
            ScopedException.expires_at > now,
            ScopedException.expires_at <= now + EXPIRY_HORIZON,
        )
    )

    async def new(model: Any) -> int:
        n = await s.scalar(
            select(func.count())
            .select_from(model)
            .where(
                model.site_id == site_id,
                model.baseline.is_(False),
                model.first_seen_at >= start,
                model.first_seen_at < end,
            )
        )
        return int(n or 0)

    return {
        "assets_unclassified": unclassified,
        "exceptions_expiring": int(expiring or 0),
        "exceptions_horizon_days": EXPIRY_HORIZON.days,
        "new_vulnerabilities": {
            "kev": await new(KevMatch),
            "euvd": await new(EuvdMatch),
            "csaf": await new(CsafMatch),
        },
    }


async def period_summary(
    runtime: Runtime,
    site: str,
    start: datetime,
    end: datetime,
    *,
    personal: bool = False,
    now: datetime | None = None,
) -> dict[str, Any]:
    """The summary of ``site`` over [start, end); the caller checks the site exists."""
    site_id = runtime.site_ids[site]
    start, end = _utc(start), _utc(end)
    now = _utc(now) if now is not None else datetime.now(UTC)
    length = end - start
    prev_start = start - length
    tz = site_timezone(runtime, site)
    # asset_views opens its own session: read it before ours (SQLite holds one writer)
    unclassified = sum(1 for a in await asset_views(runtime, site) if a.get("unclassified"))
    async with runtime.sessionmaker() as s:
        names = {
            r.id: r.config_ref
            for r in (await s.scalars(select(Source).where(Source.site_id == site_id))).all()
        }
        level_rows = await _changes(s, LevelChange, site_id, prev_start, end)
        confidence_rows = await _changes(s, ConfidenceChange, site_id, start, end)
        events = await _event_counts(s, site_id, start, end)
        before = await _event_counts(s, site_id, prev_start, start)
        top = await _top_findings(s, site_id, start, end, names, personal)
        correlations = await _correlations(runtime, s, site_id, start, end)
        coverage = await _coverage(runtime, s, site, site_id)
        to_do = await _to_do(s, site_id, unclassified, start, end, now)
    steps = [Step(r.at, r.to_level) for r in level_rows]
    level = level_by_day(steps, start, end, tz)
    level_before = level_by_day(steps, prev_start, start, tz)
    silent = silence(
        [(r.to_state, list(r.stale_source_ids or []), r.at) for r in confidence_rows],
        start,
        end,
        names,
    )
    days = max(1, round(length.total_seconds() / 86400))
    return {
        "site": site,
        "timezone": str(tz),
        "from": start.isoformat(),
        "to": end.isoformat(),
        "generated_at": now.isoformat(),
        "headline": headline(level, silent, high=events["high"], period_days=days),
        "silence": silent,
        "level": level,
        "events": events,
        "top_findings": top,
        "correlations": correlations,
        "coverage": coverage,
        "to_do": to_do,
        "personal_data": personal,
        "previous": {"from": prev_start.isoformat(), "to": start.isoformat()},
        "trend": trend(
            {
                "events": events["total"],
                "high": events["high"],
                "max_level": level["max"],
                "seconds_at_3_or_more": level["seconds_at_3_or_more"],
            },
            {
                "events": before["total"],
                "high": before["high"],
                "max_level": level_before["max"],
                "seconds_at_3_or_more": level_before["seconds_at_3_or_more"],
            },
        ),
    }
