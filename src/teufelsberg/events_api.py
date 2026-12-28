# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Events API: what the sources reported, and how each event counted.

``GET /api/v1/events`` lists normalized events, newest first, with filters and a
cursor. ``GET /api/v1/events/{id}`` adds how the event affected the level: the
trigger it fired, its signal now, and the level changes it contributed to.
``GET /api/v1/events/{id}/raw`` returns what the source sent, as text inside JSON,
while raw retention keeps it. All scope ``read`` (ADR 0015).

Event fields are attacker-controlled: they are returned as JSON data and never
interpreted. Events are not evidence: addresses are in clear while event
retention keeps them (ADR 0012); the evidence chain holds only tokens.
"""

from __future__ import annotations

from collections.abc import Collection
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Annotated, Any, Literal, Protocol

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import and_, func, or_, select

from teufelsberg.auth.scopes import Principal, require_scope
from teufelsberg.auth.sites import ensure_site, site_id_for, visible_site_ids
from teufelsberg.campaign_book import places_of
from teufelsberg.db.models import (
    EngineInput,
    Event,
    LevelChange,
    PersonalData,
    SiteState,
    Source,
)
from teufelsberg.engine.model import EventDismissed
from teufelsberg.engine.pipeline import CORRELATION_SOURCE
from teufelsberg.episodes import group
from teufelsberg.machines import machines_of, mark
from teufelsberg.precedents import HISTORY, precedents
from teufelsberg.reach import reach
from teufelsberg.runtime import Runtime, get_runtime
from teufelsberg.vault import PII, TOKEN_PREFIX
from teufelsberg.watching import shown_outcome

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

    from teufelsberg.engine.correlation.rules import Rule

router = APIRouter(prefix="/api/v1")
ReadP = Annotated[Principal, Depends(require_scope("read"))]

MAX_LIMIT = 200
EVENT_TYPE = r"^[A-Za-z0-9][A-Za-z0-9_.:/@-]{0,79}$"  # as EventIn.type
SELF_CATEGORY = "self"  # events about seetact itself (ADR 0065, self_signals.CATEGORY)
# which events a list shows: all, those of the sources (tools) or those about seetact
About = Literal["all", "tools", "seetact"]
HISTORY_SCAN = 500  # level changes searched for an event's contributions


# Input-log rows that name the events of a correlation pattern: hits (events of the
# virtual correlation source) and their repetitions (ADR 0019).
HIT_KINDS = ("event", "correlation_refresh")


def _is_hit(row: EngineInput) -> bool:
    return row.kind == "correlation_refresh" or (
        row.kind == "event" and row.payload.get("source_id") == CORRELATION_SOURCE
    )


def _parse_time(value: str | None, name: str) -> datetime | None:
    if value is None:
        return None
    try:
        at = datetime.fromisoformat(value)
    except ValueError:
        raise HTTPException(422, f"{name} must be an ISO 8601 time") from None
    return at.replace(tzinfo=UTC) if at.tzinfo is None else at.astimezone(UTC)


def _cursor(event: Event) -> str:
    return f"{event.last_seen_at.astimezone(UTC).isoformat()}|{event.id}"


def _parse_cursor(value: str) -> tuple[datetime, str]:
    at, sep, event_id = value.partition("|")
    if not sep or not event_id:
        raise HTTPException(422, "before is not a cursor from this API")
    parsed = _parse_time(at, "before")
    assert parsed is not None
    return parsed, event_id


def _sites(runtime: Runtime) -> dict[str, str]:
    return {v: k for k, v in runtime.site_ids.items()}


def _view(runtime: Runtime, event: Event) -> Any:
    service = runtime.engine_service
    if service is None or event.site_id not in service.sites:
        return None
    return service.sites[event.site_id].engine.state.sources.get(event.source_id)


def _public(
    runtime: Runtime, event: Event, source_names: dict[str, str], blocking: Collection[str]
) -> dict[str, Any]:
    view = _view(runtime, event)
    out: dict[str, Any] = {
        "id": event.id,
        "site": _sites(runtime).get(event.site_id, event.site_id),
        "source": source_names.get(event.source_id, event.source_id),
        "source_class": view.klass if view is not None else None,
        "observed_at": event.observed_at.isoformat(),
        "received_at": event.received_at.isoformat(),
        "last_seen_at": event.last_seen_at.isoformat(),
        "count": event.count,
        "aggregated": event.aggregated,
        "category": event.category,
        "type": event.type,
        "severity": event.severity,
        "actor": event.actor,
        "actor_internal": event.actor_internal,
        "peer": event.peer,
        "target": event.target,
        "attributes": event.attributes or {},
        # blocked / not_blocked when the source said so; null when it did not
        "outcome": shown_outcome(event.attributes or {}, event.source_id, blocking),
        "dismissed": None
        if event.dismissed_at is None
        else {
            "at": event.dismissed_at.isoformat(),
            "category": event.dismissed_category,
            "reason": event.dismissed_reason,
        },
        # matched a scoped exception (ADR 0038): kept and shown, never counted
        "expected": None if event.expected_by is None else {"exception": event.expected_by},
    }
    out["reach"] = reach(out)  # how far it says someone got (ADR 0076); null: not known
    return out


async def _source_names(runtime: Runtime, site_ids: set[str] | None = None) -> dict[str, str]:
    """Source id -> name; with ``site_ids``, only the sources of those sites."""
    q = select(Source)
    if site_ids is not None:
        q = q.where(Source.site_id.in_(site_ids))
    async with runtime.sessionmaker() as s:
        return {r.id: r.config_ref for r in (await s.scalars(q)).all()}


def _filtered(
    runtime: Runtime,
    p: Principal,
    names: dict[str, str],
    *,
    site: str | None,
    source: str | None,
    category: str | None,
    actor: str | None,
    target: str | None,
    min_severity: int | None,
    since: datetime | None,
    until: datetime | None,
    kind: str | None = None,
    about: About = "all",
) -> Any:
    """The events query with the filters of /events, on the person's sites (ADR 0062);
    unknown site or source, or one not theirs: 404. ``names`` holds their sources only.
    ``about``: ``tools``, the events of the sources only; ``seetact``, the events about
    seetact itself only (category ``self``, ADR 0065)."""
    q = select(Event)
    if site is not None:
        q = q.where(Event.site_id == site_id_for(runtime, p, site))
    else:
        q = q.where(Event.site_id.in_(visible_site_ids(runtime, p)))
    if source is not None:
        ids = [i for i, n in names.items() if n == source]
        if not ids:
            raise HTTPException(404, "source not found")
        q = q.where(Event.source_id.in_(ids))
    if category is not None:
        q = q.where(Event.category == category)
    if about == "tools":
        q = q.where(Event.category != SELF_CATEGORY)
    elif about == "seetact":
        q = q.where(Event.category == SELF_CATEGORY)
    if kind is not None:
        q = q.where(Event.type == kind)
    if actor is not None:
        q = q.where(Event.actor == actor)
    if target is not None:
        q = q.where(Event.target == target)
    if min_severity is not None:
        q = q.where(Event.severity >= min_severity)
    if since is not None:
        q = q.where(Event.received_at >= since)
    if until is not None:
        q = q.where(Event.received_at <= until)
    return q


@router.get("/events")
async def list_events(
    request: Request,
    p: ReadP,
    site: str | None = None,
    source: str | None = None,
    category: str | None = Query(default=None, max_length=40),
    actor: str | None = Query(default=None, max_length=255),
    target: str | None = Query(default=None, max_length=255),
    min_severity: int | None = Query(default=None, ge=0, le=100),
    since: str | None = None,
    until: str | None = None,
    before: str | None = Query(default=None, max_length=120),
    limit: int = Query(default=50, ge=1, le=MAX_LIMIT),
    kind: Annotated[str | None, Query(alias="type", pattern=EVENT_TYPE)] = None,
    about: About = "all",
) -> dict[str, Any]:
    """Normalized events, the most recent occurrence first: an event that repeated
    (identical events merged into it, ``count``) moves up with its last repeat."""
    runtime = get_runtime(request)
    names = await _source_names(runtime, visible_site_ids(runtime, p))
    q = _filtered(
        runtime,
        p,
        names,
        site=site,
        source=source,
        category=category,
        actor=actor,
        target=target,
        min_severity=min_severity,
        since=None,
        until=None,
        kind=kind,
        about=about,
    )
    # An event is in the window when it occurred in it at least once: first received
    # before the end, last seen after the start.
    since_at, until_at = _parse_time(since, "since"), _parse_time(until, "until")
    if since_at is not None:
        q = q.where(Event.last_seen_at >= since_at)
    if until_at is not None:
        q = q.where(Event.received_at <= until_at)
    if before is not None:
        at, event_id = _parse_cursor(before)
        q = q.where(
            or_(Event.last_seen_at < at, and_(Event.last_seen_at == at, Event.id < event_id))
        )
    q = q.order_by(Event.last_seen_at.desc(), Event.id.desc()).limit(limit + 1)
    async with runtime.sessionmaker() as s:
        rows = list((await s.scalars(q)).all())
    more = len(rows) > limit
    rows = rows[:limit]
    blocking = await runtime.blocking.of(runtime.sessionmaker, {e.site_id for e in rows})
    return {
        "items": [_public(runtime, e, names, blocking) for e in rows],
        "next": _cursor(rows[-1]) if more and rows else None,
    }


async def _event(runtime: Runtime, event_id: str, p: Principal, scope: str = "read") -> Event:
    """An event of one of the person's sites (ADR 0062): another site's is not found."""
    async with runtime.sessionmaker() as s:
        event = await s.get(Event, event_id)
    if event is None:
        raise HTTPException(404, "event not found")
    ensure_site(p, event.site_id, scope, "event not found")
    return event


CORRELATION_SCAN = 2000  # correlation hits searched after an event


async def _correlations(runtime: Runtime, event: Event) -> list[dict[str, Any]]:
    """Correlation patterns this event was part of, from the input log."""
    titles = {
        r.id: r.title for r in (runtime.engine_service.rules if runtime.engine_service else [])
    }
    async with runtime.sessionmaker() as s:
        rows = (
            await s.scalars(
                select(EngineInput)
                .where(
                    EngineInput.site_id == event.site_id,
                    EngineInput.kind.in_(HIT_KINDS),
                    EngineInput.at >= event.received_at,
                )
                .order_by(EngineInput.seq)
                .limit(CORRELATION_SCAN)
            )
        ).all()
    out = []
    for row in rows:
        p = row.payload
        if not _is_hit(row) or event.id not in (p.get("members") or []):
            continue
        out.append(
            {
                "rule": p["type"],
                "title": titles.get(p["type"], p["type"]),
                "at": p["at"],
                "severity": p["severity"],
                "events": len(p["members"]),
                "attack_tactic": p.get("attack_tactic")
                or (p.get("attributes") or {}).get("attack_tactic"),
                # the pattern completed again within its window (ADR 0019)
                "repeated": row.kind == "correlation_refresh",
            }
        )
    return out


@router.get("/events/{event_id}")
async def get_event(request: Request, p: ReadP, event_id: str) -> dict[str, Any]:
    """One event, how it affected the level, and how long it is kept."""
    runtime = get_runtime(request)
    event = await _event(runtime, event_id, p)
    blocking = await runtime.blocking.of(runtime.sessionmaker, [event.site_id])
    out = _public(runtime, event, await _source_names(runtime), blocking)
    view = _view(runtime, event)
    out["source_reliability"] = getattr(view, "reliability", None)

    influence: dict[str, Any] = {"triggers": [], "signal": None, "level_changes": []}
    service = runtime.engine_service
    if service is not None and event.site_id in service.sites:
        explanation = service.explain(event.site_id, datetime.now(UTC))
        influence["triggers"] = [t for t in explanation["triggers"] if t.get("ref") == event.id]
        influence["signal"] = next(
            (c for c in explanation["contributions"] if c["signal"] == event.id), None
        )
    async with runtime.sessionmaker() as s:
        changes = (
            await s.scalars(
                select(LevelChange)
                .where(LevelChange.site_id == event.site_id, LevelChange.at >= event.received_at)
                .order_by(LevelChange.seq)
                .limit(HISTORY_SCAN)
            )
        ).all()
    for lc in changes:
        for rank, c in enumerate(lc.contributions or [], start=1):
            if c.get("signal") == event.id:
                influence["level_changes"].append(
                    {
                        "seq": lc.seq,
                        "at": lc.at.isoformat(),
                        "from": lc.from_level,
                        "to": lc.to_level,
                        "reason_template": lc.reason_template,
                        "rank": rank,
                        "decayed": c.get("decayed"),
                    }
                )
                break
    influence["correlations"] = await _correlations(runtime, event)
    out["influence"] = influence

    retention = runtime.settings_store.retention()
    out["retention"] = {
        "event_until": (event.received_at + timedelta(days=retention.events_days)).isoformat(),
        "raw_until": (event.received_at + timedelta(days=retention.raw_days)).isoformat(),
    }
    out["raw"] = event.raw_ref is not None and runtime.ingest.raw.read(event.raw_ref) is not None
    return out


@router.get("/events/{event_id}/ban")
async def get_ban(request: Request, p: ReadP, event_id: str) -> dict[str, Any]:
    """Whether CrowdSec has an active ban on the event's address now: ``banned`` (with
    ``until``, ``scenario``, ``origin`` and the ``source`` that said so), ``none``,
    ``unknown`` (CrowdSec could not be asked) or ``not_set_up``. It says nothing about the
    moment of the event, and the event's ``outcome`` never changes because of it."""
    runtime = get_runtime(request)
    return await runtime.bans.of(await _event(runtime, event_id, p))


@router.get("/events/{event_id}/precedents")
async def get_precedents(request: Request, p: ReadP, event_id: str) -> dict[str, Any]:
    """What came before this event ("Seen before"), as the AI triage sees it: counts and
    dates only, no address, no name, no text a person wrote (``precedents.py``)."""
    runtime = get_runtime(request)
    event = await _event(runtime, event_id, p)
    at = event.received_at
    async with runtime.sessionmaker() as s:
        before = await precedents(
            s,
            event.site_id,
            types=[event.type],
            actor=event.actor,
            start=at,
            end=at,
            exclude_ids=[event.id],
        )
        first_of_source = await s.scalar(
            select(func.min(Event.received_at)).where(
                Event.site_id == event.site_id, Event.source_id == event.source_id
            )
        )

    def days(since: datetime | None) -> int | None:
        if since is None:
            return None
        since = since if since.tzinfo else since.replace(tzinfo=UTC)
        when = at if at.tzinfo else at.replace(tzinfo=UTC)
        return max(0, (when - since).days)

    return {
        "window_days": HISTORY.days,
        "actor_events": before.earlier_events,
        "actor_first_seen_days_ago": days(before.first_seen) if before.earlier_events else None,
        "other_addresses": before.other_actors,
        "dismissed": before.dismissed,
        "expected": before.expected,
        "last_seen_at": _iso(before.last_seen_at),
        "source_days": days(first_of_source),
    }


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    return (value if value.tzinfo else value.replace(tzinfo=UTC)).isoformat()


@router.get("/events/{event_id}/raw")
async def get_raw(request: Request, p: ReadP, event_id: str) -> dict[str, Any]:
    """What the source sent, as text. Never rendered: clients show it as preformatted text."""
    runtime = get_runtime(request)
    event = await _event(runtime, event_id, p)
    body = runtime.ingest.raw.read(event.raw_ref) if event.raw_ref else None
    if body is None:
        raise HTTPException(404, "raw data is not kept for this event")
    text = body.decode("utf-8", errors="replace")
    truncated = text.startswith('{"truncated": true')
    return {"content": text, "truncated": truncated}


# --- identities (ADR 0034) -------------------------------------------------------------------

IdentityP = Annotated[Principal, Depends(require_scope("identity"))]


@router.get("/events/{event_id}/identities")
async def get_identities(request: Request, p: IdentityP, event_id: str) -> dict[str, Any]:
    """The accounts an identity source named in this event, in clear.

    Every call is audited (event and tokens, never the values). A value retention has
    erased comes back as null and is listed in ``erased``."""
    runtime = get_runtime(request)
    event = await _event(runtime, event_id, p, "identity")
    refs = {
        key.removesuffix("_ref"): value
        for key, value in sorted((event.attributes or {}).items())
        if key.endswith("_ref") and isinstance(value, str)
    }
    if not refs:
        raise HTTPException(404, "this event names no account")
    identities: dict[str, str | None] = {}
    async with runtime.sessionmaker() as s:
        for name, ref in refs.items():
            row = await s.get(PersonalData, ref.removeprefix(TOKEN_PREFIX))
            # Only the event's own site and the account kind: anything else is not ours.
            valid = row is not None and row.kind == "account" and row.site_id == event.site_id
            identities[name] = runtime.vault.value_of(row) if valid and row is not None else None
    await runtime.writer.append_audit(
        chain_id=event.site_id,
        site_id=event.site_id,
        actor_type="user",
        actor_id=p.user_id,
        action="identity.resolved",
        subject=f"event:{event.id}",
        details={"refs": sorted(refs.values()), "via": p.via, "token_id": p.token_id},
    )
    erased = sorted(name for name, value in identities.items() if value is None)
    return {"identities": identities, "erased": erased}


# --- dismissing (ADR 0030) -------------------------------------------------------------------

AdminP = Annotated[Principal, Depends(require_scope("admin"))]
OperateP = Annotated[Principal, Depends(require_scope("operate"))]
RELATED_WINDOW = timedelta(hours=1)


class DismissRequest(BaseModel):
    category: Literal["test", "false_positive", "authorized_activity"]
    reason: str = Field(min_length=3, max_length=500)
    related: bool = False  # also the same actor's events on the same source, within 1 h


@router.post("/events/{event_id}/dismiss")
async def dismiss_event(
    request: Request, p: OperateP, event_id: str, body: DismissRequest
) -> dict[str, Any]:
    """Say an event (and, with ``related``, its neighbours) was not real: its signal,
    triggers and correlation signals leave the level, which is recomputed at once.
    Nothing is deleted; the decision is audited and any level change is notified."""
    runtime = get_runtime(request)
    service = runtime.engine_service
    if service is None:
        raise HTTPException(503, "the level engine is disabled")
    now = datetime.now(UTC)
    async with runtime.sessionmaker.begin() as s:
        event = await s.get(Event, event_id)
        if event is None:
            raise HTTPException(404, "event not found")
        ensure_site(p, event.site_id, "operate", "event not found")
        if event.dismissed_at is not None:
            raise HTTPException(409, "this event is already dismissed")
        rows = [event]
        if body.related and event.actor:
            rows += (
                await s.scalars(
                    select(Event).where(
                        Event.site_id == event.site_id,
                        Event.source_id == event.source_id,
                        Event.actor == event.actor,
                        Event.id != event.id,
                        Event.dismissed_at.is_(None),
                        Event.received_at >= event.received_at - RELATED_WINDOW,
                        Event.received_at <= event.received_at + RELATED_WINDOW,
                    )
                )
            ).all()
        ids = {r.id for r in rows}
        hits = await _hits_with_members(s, event.site_id, min(r.received_at for r in rows), ids)
        for r in rows:
            r.dismissed_at, r.dismissed_by = now, p.user_id
            r.dismissed_category, r.dismissed_reason = body.category, body.reason
    await runtime.writer.append_audit(
        chain_id=event.site_id,
        site_id=event.site_id,
        actor_type="user",
        actor_id=p.user_id,
        action="event.dismissed",
        subject=f"event:{event.id}",
        details={
            "category": body.category,
            # Free text a person wrote may name people: the evidence holds a vault token.
            "reason": PII("note", body.reason),
            "events": sorted(ids),
            "correlations": sorted(hits),
        },
    )
    await service.submit(
        event.site_id,
        EventDismissed(
            at=now,
            event_ids=tuple(sorted(ids) + sorted(hits)),
            category=body.category,
            by=p.user_id,
        ),
    )
    async with runtime.sessionmaker() as s:
        st = await s.get(SiteState, event.site_id)
    return {
        "dismissed": sorted(ids),
        "correlations": sorted(hits),
        "level": st.level if st else None,
    }


async def _hits_with_members(s: Any, site_id: str, since: datetime, ids: set[str]) -> set[str]:
    """Correlation hits formed with any of ``ids``, from the input log."""
    rows = (
        await s.scalars(
            select(EngineInput)
            .where(
                EngineInput.site_id == site_id,
                EngineInput.kind.in_(HIT_KINDS),
                EngineInput.at >= since,
            )
            .order_by(EngineInput.seq)
            .limit(CORRELATION_SCAN)
        )
    ).all()
    return {
        r.payload["event_id"]
        for r in rows
        if _is_hit(r) and ids & set(r.payload.get("members") or [])
    }


# --- episodes (ADR 0037) -------------------------------------------------------------------

EPISODE_WINDOW = timedelta(hours=24)
MAX_EPISODE_WINDOW = timedelta(days=7)
MAX_EPISODE_EVENTS = 5000
MAX_CORRELATION_SCAN = 20_000  # input log rows read for the window's correlation hits


class _HitSource(Protocol):
    @property
    def sessionmaker(self) -> async_sessionmaker[AsyncSession]: ...
    @property
    def engine_service(self) -> _HasRules | None: ...


class _HasRules(Protocol):
    @property
    def rules(self) -> list[Rule]: ...


async def _correlations_by_event(
    runtime: _HitSource, site_ids: set[str], since: datetime, until: datetime
) -> tuple[dict[str, list[dict[str, Any]]], bool]:
    """event id -> patterns it was part of, for hits in the window (and up to a day
    after it, since a hit comes after its events); True when the scan was cut."""
    titles = {
        r.id: r.title for r in (runtime.engine_service.rules if runtime.engine_service else [])
    }
    async with runtime.sessionmaker() as s:
        rows = (
            await s.scalars(
                select(EngineInput)
                .where(
                    EngineInput.site_id.in_(site_ids),
                    EngineInput.kind.in_(HIT_KINDS),
                    EngineInput.at >= since,
                    EngineInput.at <= until + timedelta(days=1),
                )
                .order_by(EngineInput.at)
                .limit(MAX_CORRELATION_SCAN + 1)
            )
        ).all()
    found: dict[str, list[dict[str, Any]]] = {}
    for row in rows[:MAX_CORRELATION_SCAN]:
        p = row.payload
        if not _is_hit(row):
            continue
        hit = {"rule": p["type"], "title": titles.get(p["type"], p["type"])}
        for event_id in p.get("members") or []:
            found.setdefault(event_id, []).append(hit)
    return found, len(rows) > MAX_CORRELATION_SCAN


@router.get("/episodes")
async def list_episodes(
    request: Request,
    p: ReadP,
    site: str | None = None,
    source: str | None = None,
    category: str | None = Query(default=None, max_length=40),
    actor: str | None = Query(default=None, max_length=255),
    target: str | None = Query(default=None, max_length=255),
    min_severity: int | None = Query(default=None, ge=0, le=100),
    since: str | None = None,
    until: str | None = None,
    limit: int = Query(default=50, ge=1, le=MAX_LIMIT),
    kind: Annotated[str | None, Query(alias="type", pattern=EVENT_TYPE)] = None,
    about: About = "all",
) -> dict[str, Any]:
    """Events of one actor, each within 15 minutes of the previous one (ADR 0037),
    read over a window (default: the 24 hours before ``until``, at most 7 days and
    5 000 events). Newest first; ``older`` is the ``until`` of the previous window."""
    runtime = get_runtime(request)
    names = await _source_names(runtime, visible_site_ids(runtime, p))
    end = _parse_time(until, "until") or datetime.now(UTC)
    start = _parse_time(since, "since") or end - EPISODE_WINDOW
    if start >= end or end - start > MAX_EPISODE_WINDOW:
        raise HTTPException(422, "since must be before until, at most 7 days apart")
    q = _filtered(
        runtime,
        p,
        names,
        site=site,
        source=source,
        category=category,
        actor=actor,
        target=target,
        min_severity=min_severity,
        since=start,
        until=end,
        kind=kind,
        about=about,
    )
    q = q.order_by(Event.received_at.desc(), Event.id.desc()).limit(MAX_EPISODE_EVENTS + 1)
    async with runtime.sessionmaker() as s:
        rows = list((await s.scalars(q)).all())
    events_cut = len(rows) > MAX_EPISODE_EVENTS
    rows = rows[:MAX_EPISODE_EVENTS]
    # cut by the event cap: the window effectively starts at the oldest event read
    window_start = rows[-1].received_at if events_cut and rows else start
    correlations, scan_cut = await _correlations_by_event(
        runtime, {e.site_id for e in rows}, window_start, end
    )
    blocking = await runtime.blocking.of(runtime.sessionmaker, {e.site_id for e in rows})
    episodes = group(
        [_public(runtime, e, names, blocking) for e in rows],
        since=window_start,
        until=end,
        correlations=correlations,
    )[: limit + 1]
    more = len(episodes) > limit
    episodes = episodes[:limit]
    async with runtime.sessionmaker() as s:
        site_ids = {name: runtime.site_ids[name] for name in {str(e["site"]) for e in episodes}}
        mark(
            episodes,
            {
                name: await machines_of(
                    s, site_id, [t for e in episodes if e["site"] == name for t in e["targets"]]
                )
                for name, site_id in site_ids.items()
            },
        )
        campaigns, related = await places_of(s, [e["first_event_id"] for e in episodes])
    for ep in episodes:
        ep["campaign"] = campaigns.get(ep["first_event_id"])
        ep["related"] = related.get(ep["first_event_id"], [])
    return {
        "items": episodes,
        "since": window_start.isoformat(),
        "until": end.isoformat(),
        "older": window_start.isoformat(),
        "truncated": events_cut or more,
        "correlations_complete": not scan_cut,
    }
