# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""What the live display shows (ADR 0041): the 24-hour summary of a site and its feed.

Hostile events are those with an outside actor, a match on an indicator feed or a
connection to a command-and-control server. Events dismissed as tests or false
positives (ADR 0030) and those under a scoped exception (ADR 0038) count nowhere, as
for the level; the feed still shows them, marked. Addresses are shown in clear (the
display is for use inside the company); usernames and raw attributes never leave this
module. Locations are worked out here and never stored.
"""

from __future__ import annotations

import json
import re
import time
from collections import Counter, defaultdict
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime, timedelta, tzinfo
from datetime import time as dtime
from functools import cache
from importlib import resources
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sqlalchemy import and_, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from teufelsberg.db.models import EngineInput, Event, LevelChange, SiteState, Source
from teufelsberg.engine.model import CONTEXT_TYPES
from teufelsberg.events_api import HIT_KINDS, MAX_CORRELATION_SCAN, SELF_CATEGORY, _is_hit
from teufelsberg.feeds.ioc import DERIVED_TYPES
from teufelsberg.geoip import Location, Organisation
from teufelsberg.ingest.liveness import liveness
from teufelsberg.mapproj import shown
from teufelsberg.neighbours import network_key
from teufelsberg.network_context import organisation_of
from teufelsberg.outcome import outcome
from teufelsberg.plugins.api import ATTACK_TACTICS, CollectorPlugin
from teufelsberg.plugins.registry import available_plugins
from teufelsberg.reach import INSIDE_CLASSES, reach
from teufelsberg.runtime import Runtime
from teufelsberg.watching import shown_outcome
from teufelsberg.web.views import changes, hourly, severity_band

WINDOW = timedelta(hours=24)
KEV_WINDOW = timedelta(days=30)
CACHE_S = 60.0
RHYTHM_DAYS = 7
RHYTHM_CACHE_S = 300.0  # the week changes slowly; the current hour catches up
MARKED_COUNTRIES = 12
ARCS = 6
ARC_RECENT = timedelta(hours=1)  # an arc means "happening now"
DETAIL_TYPES = 3
DETAIL_LISTS = 5
DETAIL_PLACES = 5
_FEED_NAME = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")
OUTBOUND = 6
TARGETS = 5
ORGANISATIONS = 5
PORTS = 6
MAX_ADDRESSES = 5000  # the most active ones are located; the response says when cut
MAX_ROWS = 100_000  # events read for one summary; the response says when cut
STREAM_BATCH = 1000
SUMMARY_COLUMNS = (
    Event.received_at,
    Event.source_id,
    Event.severity,
    Event.count.label("repeats"),  # a row is a tuple: .count is its method
    Event.category,
    Event.type,
    Event.target,
    Event.actor,
    Event.actor_internal,
    Event.peer,
    Event.attributes,
    Event.dismissed_at,
    Event.expected_by,
)
FEED_LIMIT = 30
NEW_SOURCE = timedelta(days=7)  # how long the display says that a source is new
# Sources that would show an effect inside, beyond the perimeter's
SEES_INSIDE = INSIDE_CLASSES | {"identity", "deception"}
MAX_MARKS = 300  # event ids per kind of mark the summary sends for the feed
LEVEL_CHANGE_SCAN = 500
TOOL_LABEL = 16
TACTICS = ATTACK_TACTICS
_PORT = re.compile(r"^(?:\[(?P<v6>[0-9A-Fa-f:.]+)\]|(?P<host>[^:\s]+)):(?P<port>\d{1,5})$")


class CursorError(ValueError):
    pass


# Never counted as attacks: a derived event restates a stored one (ADR 0054), and an
# address-list alert says who knocked, not what they did (ADR 0022).
NOT_ATTACKS = (*DERIVED_TYPES, *sorted(CONTEXT_TYPES))


@cache
def centroids() -> dict[str, tuple[str, float, float]]:
    """Natural Earth label points (public domain), by ISO 3166-1 alpha-2 code."""
    text = resources.files("teufelsberg.data").joinpath("country_centroids.json").read_text()
    return {k: (str(v[0]), float(v[1]), float(v[2])) for k, v in json.loads(text).items()}


def short_type(value: str) -> str:
    """An event type without its vendor's prefix (``crowdsecurity/http-probing`` →
    ``http-probing``); the full type stays in the row's title."""
    head, sep, rest = value.partition("/")
    return rest if sep and head and rest else value


def tool_label(name: str, cls: type[CollectorPlugin] | None) -> str:
    """The tool's name for a narrow column: its short title, else its title, else the
    plugin name."""
    label = (cls.short_title or cls.title) if cls is not None else ""
    return (label or name)[:TOOL_LABEL]


@cache
def _tool_labels() -> dict[str, str]:
    return {name: tool_label(name, cls) for name, cls in available_plugins().items()}


def forget(runtime: Runtime) -> None:
    runtime.display_cache.clear()
    runtime.blocking.forget()


def _split_target(target: str | None) -> tuple[str | None, str | None]:
    if not target:
        return None, None
    m = _PORT.match(target)
    if m is None:
        return target, None
    port = int(m.group("port"))
    if not 0 < port < 65536:
        return target, None
    return m.group("v6") or m.group("host"), str(port)


def _proxy_of(runtime: Runtime, address: str | None) -> str | None:
    """The CDN or proxy whose range holds the address (ADR 0070), worked out when read."""
    proxies = runtime.proxies
    op = proxies.operator_of(address) if proxies is not None else None
    return op.name if op is not None else None


def _scanner_of(runtime: Runtime, site_id: str, address: str | None) -> str | None:
    """The research scanner an address is, from answers already known (ADR 0070): the
    display never starts a DNS lookup, and an address not looked up yet carries no mark
    (which says nothing either way)."""
    lookup = runtime.scanners
    if lookup is None or not address or runtime.ingest.indicators.is_own(site_id, address):
        return None
    found = lookup.cached(address)
    return found.scanner.operator if found.state == "scanner" and found.scanner else None


def _hostile(e: Any, runtime: Runtime | None = None) -> bool:
    a = e.attributes or {}
    if a.get("own_address") is True:
        return False  # from the site's own public address (ADR 0057): not an attack
    if runtime is not None and not e.actor_internal and _proxy_of(runtime, e.actor):
        return False  # a CDN's address reported as the actor (ADR 0070): not the attacker
    outside = e.actor is not None and not e.actor_internal
    return outside or a.get("ioc_match") is True or a.get("c2_connection") is True


def _excluded(e: Any) -> bool:
    return e.dismissed_at is not None or e.expected_by is not None


def _classes(n: int) -> list[int]:
    """Five classes by rank, the busiest first: the map looks the same at any volume."""
    return [5 - (5 * i) // n for i in range(n)]


def _point(loc: Location | None, code: str | None) -> tuple[float | None, float | None]:
    if loc is not None and loc.latitude is not None:
        return loc.latitude, loc.longitude
    if code and code in centroids():
        _name, lat, lon = centroids()[code]
        return lat, lon
    return None, None


def _xy(lat: float | None, lon: float | None) -> dict[str, float | None]:
    """Where a point falls on the map (``web/static/world.svg``), inside the display's crop;
    None when unknown."""
    if lat is None or lon is None:
        return {"x": None, "y": None}
    x, y = shown(lat, lon)
    return {"x": x, "y": y}


def _classes_of(runtime: Runtime, site_id: str) -> dict[str, str]:
    service = runtime.engine_service
    if service is None or site_id not in service.sites:
        return {}
    return {k: v.klass for k, v in service.sites[site_id].engine.state.sources.items()}


async def _starts(
    runtime: Runtime, s: AsyncSession, site_id: str, now: datetime
) -> dict[str, datetime]:
    """When each source's first kept event arrived, for the ones new this week. A source
    whose older events were deleted is never new: it has events older than the week, or
    was quiet for the whole retention, which reads as starting again."""
    key = f"{site_id}\x00starts"
    cached = runtime.display_cache.get(key)
    if cached is None or time.monotonic() - cached[0] >= RHYTHM_CACHE_S:
        rows = await s.execute(
            select(Event.source_id, func.min(Event.received_at))
            .where(Event.site_id == site_id, Event.category != SELF_CATEGORY)
            .group_by(Event.source_id)
        )
        found = {str(k): at for k, at in rows.all() if at is not None}
        cached = (time.monotonic(), {k: v.isoformat() for k, v in found.items()})
        runtime.display_cache[key] = cached
    out: dict[str, datetime] = {}
    for source_id, text in cached[1].items():
        at = datetime.fromisoformat(text)
        at = at if at.tzinfo else at.replace(tzinfo=UTC)
        if at > now - NEW_SOURCE:
            out[source_id] = at
    # a site's first day: every source is new, and there is nothing to compare with
    return out if len(out) < len(cached[1]) else {}


async def summary(runtime: Runtime, site: str, now: datetime | None = None) -> dict[str, Any]:
    cached = runtime.display_cache.get(site)
    if cached is not None and time.monotonic() - cached[0] < CACHE_S:
        return cached[1]
    data = await _summary(runtime, site, now or datetime.now(UTC))
    runtime.display_cache[site] = (time.monotonic(), data)
    return data


def _catalogue_tactic(runtime: Runtime, a: Mapping[str, Any]) -> str | None:
    """The tactic of a CrowdSec scenario, from CrowdSec's catalogue (ADR 0056): the
    furthest stage of the kill chain it names. None without a catalogue or an entry."""
    catalogue = getattr(runtime, "scenarios", None)
    scenario = catalogue.lookup(a.get("scenario")) if catalogue is not None else None
    if scenario is None or not scenario.tactics:
        return None
    named = [t for t in TACTICS if t in scenario.tactics]
    return named[-1] if named else None


def _watched_tactics(sources: Sequence[Source]) -> set[str]:
    """Tactics that a source reporting now (status ok) can name (``reported_tactics``)."""
    plugins = available_plugins()
    out: set[str] = set()
    for x in sources:
        plugin = plugins.get(x.plugin_type)
        if x.status == "ok" and plugin is not None:
            out |= plugin.reported_tactics
    return out


def _source(runtime: Runtime, x: Source, now: datetime) -> dict[str, Any]:
    """A source on the display's bar: its state and its latest sign of life (ADR 0050):
    a heartbeat, a successful poll or an event, whichever came last. The page counts the
    age itself, so a summary up to a minute old does not make it look younger."""
    signs = [
        (at, kind)
        for at, kind in (
            (x.last_heartbeat_at, "heartbeat"),
            (x.last_success_at, "poll"),
            (x.last_event_at, "event"),
        )
        if at is not None
    ]
    at, kind = max(signs, key=lambda sign: sign[0]) if signs else (None, None)
    src = runtime.sources.get(x.config_ref)
    known = src is None or liveness(src, x.last_heartbeat_at, now) != "events"
    return {
        "name": x.config_ref,
        "status": x.status,
        "last_event_at": x.last_event_at.isoformat() if x.last_event_at else None,
        "alive_at": at.isoformat() if at else None,
        "alive_by": kind,
        "liveness_known": known,
    }


def _marks(
    sources: Sequence[Source], starts: Mapping[str, datetime], since: datetime, now: datetime
) -> list[dict[str, Any]]:
    """Where in the last day a source started or stopped reporting."""
    out = [
        {"at": starts[x.id].isoformat(), "name": x.config_ref, "kind": "started"}
        for x in sources
        if x.id in starts and starts[x.id] > since
    ]
    for x in sources:
        signs = [t for t in (x.last_heartbeat_at, x.last_success_at, x.last_event_at) if t]
        if x.status in ("stale", "error") and signs and since < max(signs) <= now:
            out.append({"at": max(signs).isoformat(), "name": x.config_ref, "kind": "stopped"})
    return sorted(out, key=lambda m: m["at"])


def _zone(name: str | None) -> tzinfo:
    try:
        return ZoneInfo(name) if name else UTC
    except (ZoneInfoNotFoundError, ValueError):
        return UTC


def _hour_bucket(s: AsyncSession) -> Any:
    """The UTC hour an event was received in, as the database can group it."""
    if s.get_bind().dialect.name == "postgresql":
        return func.date_trunc("hour", func.timezone("UTC", Event.received_at))
    return func.strftime("%Y-%m-%dT%H:00:00", Event.received_at)


async def _rhythm(
    runtime: Runtime, s: AsyncSession, site: str, site_id: str, tz: tzinfo, now: datetime
) -> dict[str, Any]:
    """Hostile events per local hour over the last seven days, grouped in the database:
    the panel the live display shows when no tool reports ATT&CK tactics."""
    key = f"{site}\x00rhythm"
    cached = runtime.display_cache.get(key)
    if cached is not None and time.monotonic() - cached[0] < RHYTHM_CACHE_S:
        return cached[1]
    today = now.astimezone(tz).date()
    first = today - timedelta(days=RHYTHM_DAYS - 1)
    since = datetime.combine(first, dtime(), tzinfo=tz).astimezone(UTC)
    window = (
        Event.site_id == site_id,
        Event.received_at >= since,
        Event.received_at <= now,
        Event.dismissed_at.is_(None),
        Event.expected_by.is_(None),
        Event.type.not_in(NOT_ATTACKS),
    )
    per_hour: Counter[datetime] = Counter()
    bucket = _hour_bucket(s).label("hour")
    inbound = await s.execute(
        select(bucket, func.sum(Event.count))
        .where(*window, Event.actor.is_not(None), Event.actor_internal.is_(False))
        .group_by(bucket)
    )
    for hour, n in inbound.all():
        at = hour if isinstance(hour, datetime) else datetime.fromisoformat(str(hour))
        per_hour[at.replace(tzinfo=UTC)] += int(n or 0)
    # an internal host that reached a listed or command-and-control address (rare rows)
    outbound = await s.execute(
        select(Event.received_at, Event.count, Event.attributes).where(
            *window, Event.actor_internal.is_(True), Event.peer.is_not(None)
        )
    )
    for at, n, attrs in outbound.all():
        a = attrs or {}
        if a.get("ioc_match") is True or a.get("c2_connection") is True:
            hour = at.astimezone(UTC).replace(minute=0, second=0, microsecond=0)
            per_hour[hour] += max(int(n or 1), 1)
    grid = {first + timedelta(days=d): [0] * 24 for d in range(RHYTHM_DAYS)}
    for hour, n in per_hour.items():
        local = hour.astimezone(tz)
        if local.date() in grid:
            grid[local.date()][local.hour] += n
    current = now.astimezone(tz).hour
    days: list[dict[str, Any]] = []
    for day, hours in grid.items():
        row: list[int | None] = list(hours)
        if day == today:
            row[current + 1 :] = [None] * (23 - current)  # not yet: unknown, never zero
        days.append({"day": day.isoformat(), "weekday": day.weekday(), "hours": row})
    total = sum(per_hour.values())
    data = {
        "days": days,
        "max": max((h for d in days for h in d["hours"] if h is not None), default=0),
        "total": total,
        "current_hour": current,
    }
    runtime.display_cache[key] = (time.monotonic(), data)
    return data


async def _summary(runtime: Runtime, site: str, now: datetime) -> dict[str, Any]:
    site_id = runtime.site_ids[site]
    since = now - WINDOW
    cfg = next((x for x in runtime.settings.sites if x.name == site), None)

    events = blocked = not_blocked = unknown = corr = 0
    rows_read = 0
    seetact_open = 0  # events about seetact itself in the window, not dismissed
    addresses: set[str] = set()
    inbound: Counter[str] = Counter()
    # addresses an indicator list names (confirmed hostile) and ones that got through:
    # the map colours them apart (UI review, December 2026)
    inbound_listed: set[str] = set()
    inbound_open: set[str] = set()
    # per inbound address, for what a point on the map says on hover
    inbound_last: dict[str, datetime] = {}
    inbound_types: dict[str, Counter[str]] = defaultdict(Counter)
    inbound_blocked: Counter[str] = Counter()
    inbound_listed_n: Counter[str] = Counter()
    inbound_feeds: dict[str, set[str]] = defaultdict(set)
    outbound: Counter[str] = Counter()
    outbound_assets: dict[str, set[str]] = defaultdict(set)
    outbound_c2: dict[str, bool] = defaultdict(bool)
    tactics: Counter[str] = Counter()
    # tactics CrowdSec's catalogue named for an event in the window: the CrowdSec source
    # watches them, though its plugin declares none (ADR 0056)
    catalogue_tactics: set[str] = set()
    unmapped = 0
    per_hour = [0] * 24
    targets: Counter[str] = Counter()
    ports: Counter[str] = Counter()
    decoys: set[str] = set()
    # the three questions (ADR 0076): who shows signs inside, who to look at, who knocks
    klasses = _classes_of(runtime, site_id)
    inside: set[str] = set()
    look: set[str] = set()
    knocks: set[str] = set()
    inbound_look: set[str] = set()
    per_source: Counter[str] = Counter()
    per_source_blocked: Counter[str] = Counter()

    def place(event: Mapping[str, Any], result: str | None) -> bool:
        """Count one event under the question it answers; True when it is to look at."""
        found = reach(event)
        who = str(event.get("actor") or event.get("target") or event.get("type"))
        if found in ("inside", "advancing"):
            inside.add(who)
            return True
        if found == "knock":
            knocks.add(who)
            return False
        # what code cannot place is to look at, unless the source stopped it
        if found == "aimed" or (event.get("hostile") and result != "blocked"):
            look.add(who)
            return True
        return False

    # its own session, before this one: two at once wait for each other on SQLite
    blocking = await runtime.blocking.of(runtime.sessionmaker, [site_id])
    async with runtime.sessionmaker() as s:
        # Only the columns the summary reads, streamed in batches: a busy site's day of
        # events never sits in memory at once, which matters on a Raspberry Pi.
        q = (
            select(*SUMMARY_COLUMNS)
            .where(Event.site_id == site_id, Event.received_at > since)
            .order_by(Event.received_at.desc())
            .limit(MAX_ROWS)
            .execution_options(yield_per=STREAM_BATCH)
        )
        rows = await s.stream(q)
        async for e in rows:
            rows_read += 1
            if _excluded(e) or e.type in NOT_ATTACKS:
                continue
            if e.category == SELF_CATEGORY:
                # about seetact itself (ADR 0065): never an attack on the tools, counted
                # apart so that the display says one needs attention
                seetact_open += 1
                continue
            a = e.attributes or {}
            n = max(int(e.repeats or 1), 1)
            if e.category == "honeypot" and e.target:
                decoys.add(e.target)
            hostile = _hostile(e, runtime)
            result = shown_outcome(a, e.source_id, blocking)
            attention = False
            if a.get("own_address") is not True:
                attention = place(
                    {
                        "category": e.category,
                        "type": e.type,
                        "severity": e.severity,
                        "actor": e.actor,
                        "actor_internal": e.actor_internal,
                        "target": e.target,
                        "source_class": klasses.get(e.source_id),
                        "attributes": a,
                        "outcome": outcome(a),
                        "hostile": hostile,
                    },
                    result,
                )
            if not hostile:
                continue
            events += n
            per_source[e.source_id] += n
            per_source_blocked[e.source_id] += n if result == "blocked" else 0
            hour = int((e.received_at - since).total_seconds() // 3600)
            per_hour[min(max(hour, 0), 23)] += n
            ext = e.peer or (e.actor if not e.actor_internal else None)
            if ext:
                addresses.add(ext)
            if result == "blocked":
                blocked += n
            elif result == "not_blocked":
                not_blocked += n
            else:
                unknown += n
            tactic = a.get("attack_tactic")
            if not (isinstance(tactic, str) and tactic in TACTICS):
                tactic = _catalogue_tactic(runtime, a)
                if tactic is not None:
                    catalogue_tactics.add(tactic)
            if isinstance(tactic, str) and tactic in TACTICS:
                tactics[tactic] += n
            else:
                unmapped += n
            if e.actor and not e.actor_internal:
                inbound[e.actor] += n
                inbound_last.setdefault(e.actor, e.received_at)  # rows come newest first
                inbound_types[e.actor][short_type(e.type)] += n
                if result == "blocked":
                    inbound_blocked[e.actor] += n
                if a.get("ioc_match") is True:
                    inbound_listed.add(e.actor)
                    inbound_listed_n[e.actor] += n
                    feeds = a.get("ioc_feeds")
                    for f in feeds if isinstance(feeds, list) else []:
                        if isinstance(f, str) and _FEED_NAME.match(f):
                            inbound_feeds[e.actor].add(f)
                if result == "not_blocked":
                    inbound_open.add(e.actor)
                if attention:
                    inbound_look.add(e.actor)
                host, port = _split_target(e.target)
                if host:
                    targets[host] += n
                if port:
                    ports[port] += n
            elif e.peer and (a.get("c2_connection") is True or a.get("ioc_match") is True):
                outbound[e.peer] += n
                if e.actor:
                    outbound_assets[e.peer].add(e.actor)
                outbound_c2[e.peer] |= a.get("c2_connection") is True

        # Correlation hits are inputs of the engine, never rows of the event table
        # (ADR 0019): read them from its log. A pattern that completes again within its
        # window is the same hit; its rule's tactic counts once (ADR 0041).
        hit_rows = (
            await s.scalars(
                select(EngineInput)
                .where(
                    EngineInput.site_id == site_id,
                    EngineInput.kind.in_(HIT_KINDS),
                    EngineInput.at > since,
                )
                .order_by(EngineInput.at.desc())
                .limit(MAX_CORRELATION_SCAN)
            )
        ).all()
        hit_tactics: dict[str, str | None] = {}
        correlated: dict[str, None] = {}  # event ids in a pattern, newest hit first
        for row in hit_rows:
            if not _is_hit(row):
                continue
            for member in row.payload.get("members") or []:
                if len(correlated) < MAX_MARKS:
                    correlated.setdefault(str(member), None)
            if row.kind != "event":
                continue  # a refresh repeats a hit already counted
            p = row.payload
            hit_id = str(p.get("event_id") or row.id)
            tactic = (p.get("attributes") or {}).get("attack_tactic")
            hit_tactics[hit_id] = tactic if isinstance(tactic, str) else None
            place(p, None)  # a pattern: its rule says how far it goes
        corr = len(hit_tactics)
        # events among the causes of a rise of the level, as on the event's page
        raised: dict[str, None] = {}
        rises = await s.scalars(
            select(LevelChange)
            .where(LevelChange.site_id == site_id, LevelChange.at > since)
            .order_by(LevelChange.seq.desc())
            .limit(LEVEL_CHANGE_SCAN)
        )
        for lc in rises:
            if lc.from_level is not None and lc.to_level <= lc.from_level:
                continue
            for c in lc.contributions or []:
                signal = c.get("signal") if isinstance(c, dict) else None
                if isinstance(signal, str) and len(raised) < MAX_MARKS:
                    raised.setdefault(signal, None)
        for tactic in hit_tactics.values():
            if tactic in TACTICS:
                tactics[tactic] += 1

        kev: set[str] = set()
        kev_rows = await s.scalars(
            select(Event).where(
                Event.site_id == site_id,
                Event.received_at > now - KEV_WINDOW,
                Event.type.in_(("kev.match", "kev.baseline")),
            )
        )
        for k in kev_rows:
            a = k.attributes or {}
            if isinstance(a.get("cve"), str):
                kev.add(a["cve"])
            for cve in a.get("cves") or []:
                if isinstance(cve, str):
                    kev.add(cve)

        state = await s.get(SiteState, site_id)
        sources = (
            await s.scalars(
                select(Source)
                .where(
                    Source.site_id == site_id,
                    Source.status.not_in(("retired", "disabled")),
                    Source.managed(),
                )
                .order_by(Source.config_ref)
            )
        ).all()
        starts = await _starts(runtime, s, site_id, now)
        levels, confidences = await changes(s, runtime, site_id, since, names=False)
        rhythm = await _rhythm(
            runtime, s, site, site_id, _zone(runtime.settings_store.profile(site).timezone), now
        )

    geo = runtime.geoip
    located: dict[str, Location | None] = {}
    busiest = [ip for ip, _n in inbound.most_common(MAX_ADDRESSES)]
    for ip in busiest + [ip for ip, _n in outbound.most_common(MAX_ADDRESSES)]:
        located[ip] = geo.lookup(ip) if geo is not None else None
    partial = len(inbound) > MAX_ADDRESSES or rows_read >= MAX_ROWS

    # who announces the busiest addresses (ADR 0070): the same addresses as the map, so
    # the two never disagree; the organisation is context, it hides nothing
    org_events: Counter[str] = Counter()
    org_addresses: Counter[str] = Counter()
    org_scanners: Counter[str] = Counter()
    for ip in busiest:
        org = organisation_of(runtime, site_id, ip)
        if org is None:
            continue
        org_events[org.label] += inbound[ip]
        org_addresses[org.label] += 1
        if _scanner_of(runtime, site_id, ip):
            org_scanners[org.label] += 1
    orgs_status = runtime.organisations.status() if runtime.organisations is not None else None

    by_country: Counter[str] = Counter()
    listed_country: Counter[str] = Counter()
    open_country: set[str] = set()
    listed_place: set[tuple[str, str | None]] = set()
    open_place: set[tuple[str, str | None]] = set()
    look_country: set[str] = set()
    look_place: set[tuple[str, str | None]] = set()
    names: dict[str, str] = {}
    by_place: Counter[tuple[str, str | None]] = Counter()
    places: dict[tuple[str, str | None], Location] = {}
    place_ips: dict[tuple[str, str | None], list[str]] = defaultdict(list)
    country_ips: dict[str, list[str]] = defaultdict(list)
    for ip in busiest:
        loc = located[ip]
        if loc is None:
            continue
        by_country[loc.country] += inbound[ip]
        country_ips[loc.country].append(ip)
        place_ips[(loc.country, loc.city)].append(ip)
        names[loc.country] = loc.country_name
        key = (loc.country, loc.city)
        by_place[key] += inbound[ip]
        if ip in inbound_listed:
            listed_country[loc.country] += inbound[ip]
            listed_place.add(key)
        if ip in inbound_open:
            open_country.add(loc.country)
            open_place.add(key)
        if ip in inbound_look:
            look_country.add(loc.country)
            look_place.add(key)
        if key not in places or (places[key].latitude is None and loc.latitude is not None):
            places[key] = loc

    ranked = sorted(by_country.items(), key=lambda kv: (-kv[1], kv[0]))
    classes = _classes(len(ranked))
    countries = [
        {"code": code, "name": names[code], "count": n, "class": cls}
        for (code, n), cls in zip(ranked, classes, strict=True)
    ]
    # A country's point is where most of its attacks come from (the arcs start there),
    # else its centroid: the mark and its busiest arc meet.
    busiest_place: dict[str, Location] = {}
    for (code, _city), _n in sorted(by_place.items(), key=lambda kv: (-kv[1], kv[0][0])):
        loc = places[(code, _city)]
        if code not in busiest_place and loc.latitude is not None:
            busiest_place[code] = loc

    def _detail(code: str) -> dict[str, Any]:
        """What a country's point says on hover: counts, the places they come from, the
        newest event, the lists that name its addresses and its commonest kinds of event.
        No addresses: the feed shows those."""
        ips = country_ips[code]
        types: Counter[str] = Counter()
        feeds: set[str] = set()
        for ip in ips:
            types.update(inbound_types[ip])
            feeds |= inbound_feeds[ip]
        cities = sorted(
            ((city, n) for (c, city), n in by_place.items() if c == code and city),
            key=lambda kv: (-kv[1], kv[0]),
        )
        return {
            "places": [city for city, _n in cities[:DETAIL_PLACES]],
            "events": sum(inbound[ip] for ip in ips),
            "addresses": len(ips),
            "blocked": sum(inbound_blocked[ip] for ip in ips),
            "listed": sum(inbound_listed_n[ip] for ip in ips),
            "lists": sorted(feeds)[:DETAIL_LISTS],
            "types": [t for t, _n in sorted(types.items(), key=lambda kv: (-kv[1], kv[0]))][
                :DETAIL_TYPES
            ],
            "last_at": max(inbound_last[ip] for ip in ips).isoformat() if ips else None,
        }

    def _country_point(code: str) -> tuple[float | None, float | None]:
        return _point(busiest_place.get(code), code)

    marked = []
    for code, n in ranked[:MARKED_COUNTRIES]:
        lat, lon = _country_point(code)
        marked.append(
            {
                "code": code,
                "name": names[code],
                "count": n,
                "listed": listed_country[code],
                "open": code in open_country,
                "look": code in look_country,
                "lat": lat,
                "lon": lon,
                **_xy(lat, lon),
                "detail": _detail(code),
            }
        )
    # An arc means "happening now": countries with an event in the last hour, and
    # countries with something to look at from any time of the day. Those come
    # first, then countries a list names, then the busiest. One
    # arc per country, from the country's own mark: an arc from another of its places
    # ended away from the mark (the United States).
    recent = now - ARC_RECENT
    eligible: dict[str, list[tuple[str, str | None]]] = defaultdict(list)
    for key in by_place:
        if key in look_place or max(inbound_last[ip] for ip in place_ips[key]) > recent:
            eligible[key[0]].append(key)
    arcs = []
    for code, keys in sorted(
        eligible.items(),
        key=lambda kv: (
            not any(k in look_place for k in kv[1]),
            not any(k in listed_place for k in kv[1]),
            -by_country[kv[0]],
            kv[0],
        ),
    )[:ARCS]:
        lat, lon = _country_point(code)
        arcs.append(
            {
                "country": code,
                "name": names.get(code, code),
                "lat": lat,
                "lon": lon,
                "count": by_country[code],
                "listed": any(k in listed_place for k in keys),
                "open": any(k in open_place for k in keys),
                "look": any(k in look_place for k in keys),
                **_xy(lat, lon),
                "detail": _detail(code),
            }
        )
    out = []
    for ip, n in sorted(outbound.items(), key=lambda kv: (-kv[1], kv[0]))[:OUTBOUND]:
        loc = located.get(ip)
        lat, lon = _point(loc, loc.country if loc else None)
        out.append(
            {
                "address": ip,
                "country": loc.country if loc else None,
                "city": loc.city if loc else None,
                "lat": lat,
                "lon": lon,
                **_xy(lat, lon),
                "count": n,
                "assets": sorted(outbound_assets[ip])[:3],
                "c2": outbound_c2[ip],
            }
        )

    # the point: configuration file, else the site's details page, else its country
    profile = runtime.settings_store.profile(site)
    site_lat, site_lon = profile.lat, profile.lon
    if site_lat is None and cfg is not None and cfg.country:
        site_lat, site_lon = _point(None, cfg.country)
    geo_status = geo.status() if geo is not None else None

    cells = hourly(levels, confidences, now)
    hours = [
        {
            "start": (since + timedelta(hours=h)).isoformat(),
            "events": per_hour[h],
            "level": cells[h].level,
            "unknown": cells[h].unknown,
        }
        for h in range(24)
    ]
    level_changes = [
        {
            "at": c.at.isoformat(),
            "from": c.old,
            "to": c.new,
            "reason": c.sentence,  # without who decided: no login on a wall screen
        }
        for c in levels
        if c.at > since
    ]
    stale = [x.config_ref for x in sources if x.status in ("stale", "error")]
    # "not on a list" means something only when a list is there and up to date: without
    # one every address is hostile and unconfirmed (silence is not safety)
    plugins = available_plugins()
    lists = any(
        x.status == "ok"
        and (cls := plugins.get(x.plugin_type)) is not None
        and cls.source_class == "ioc-feed"
        for x in sources
    )
    watched = _watched_tactics(sources) | catalogue_tactics
    return {
        "site": site,
        "site_label": profile.display_name or site,
        "timezone": profile.timezone or "UTC",
        "generated_at": now.isoformat(),
        "window_hours": 24,
        "state": {
            "level": state.level if state else None,
            "confidence": state.confidence if state else "unknown",
        },
        "counters": {
            "events": events,
            "addresses": len(addresses),
            "blocked": blocked,
            "not_blocked": not_blocked,
            "outcome_unknown": unknown,
            "correlation_hits": corr,
        },
        # the three questions the display leads with (ADR 0076): addresses, not events
        "questions": {
            "inside": len(inside),
            "look": len(look - inside),
            "knocking": len(knocks - look - inside),
            # whether a source reporting now would show an effect inside
            "inside_watched": any(
                x.status == "ok" and klasses.get(x.id) in SEES_INSIDE for x in sources
            ),
        },
        "map": {
            "available": bool(geo_status and geo_status["available"]),
            "month": geo_status["month"] if geo_status else None,
            "credit_url": geo_status["credit_url"] if geo_status else None,
            "partial": partial,
            "countries": countries,
            "marked": marked,
            "arcs": arcs,
            "outbound": out,
            "outbound_more": max(len(outbound) - OUTBOUND, 0),
            "lists": lists,
            "site": {
                "name": site,
                "label": profile.display_name or site,
                "lat": site_lat,
                "lon": site_lon,
                **_xy(site_lat, site_lon),
                "kev": len(kev),
                "decoys_touched": len(decoys),
            },
        },
        # watched: a source reporting now can name the tactic; otherwise a quiet cell
        # would read as calm where nobody is looking
        "tactics": [{"tactic": t, "count": tactics[t], "watched": t in watched} for t in TACTICS],
        "tactics_watched": len(watched),
        "rhythm": rhythm,
        "tactics_unmapped": unmapped,
        "timeline": {
            "hours": hours,
            "changes": level_changes,
            "sources": _marks(sources, starts, since, now),
        },
        # sources new this week: more is seen, which is not more happening
        "new_sources": [
            {"name": x.config_ref, "since": starts[x.id].isoformat(), "events": per_source[x.id]}
            for x in sources
            if x.id in starts
        ],
        "organisations": {
            "available": bool(orgs_status and orgs_status["available"]),
            "items": [
                {
                    "name": k,
                    "count": v,
                    "addresses": org_addresses[k],
                    "scanners": org_scanners[k],
                }
                for k, v in sorted(org_events.items(), key=lambda kv: (-kv[1], kv[0]))[
                    :ORGANISATIONS
                ]
            ],
        },
        "targets": [
            {"name": k, "count": v}
            for k, v in sorted(targets.items(), key=lambda kv: (-kv[1], kv[0]))[:TARGETS]
        ],
        "ports": [
            {"port": k, "count": v}
            for k, v in sorted(ports.items(), key=lambda kv: (-kv[1], int(kv[0])))[:PORTS]
        ],
        "sources": [
            {
                **_source(runtime, x, now),
                "events": per_source[x.id],
                "blocked": per_source_blocked[x.id],
            }
            for x in sources
        ],
        "stale_sources": stale,
        # which feed rows weigh on the level: late facts (a rise or a pattern comes after
        # its events), so they travel with the summary and the page marks its rows
        "feed_marks": {"raised": list(raised), "correlated": list(correlated)},
        # about seetact itself, apart from the attacks (ADR 0065): how many to look at
        "seetact_open": seetact_open,
    }


def _known(org: Organisation | None) -> Callable[[str], Organisation | None]:
    def answer(_ip: str) -> Organisation | None:
        return org

    return answer


# --- feed ------------------------------------------------------------------------------


def _cursor(e: Event) -> str:
    return f"{e.received_at.isoformat()}|{e.id}"


def parse_cursor(value: str) -> tuple[datetime, str]:
    at, sep, ident = value.partition("|")
    if not sep or not ident or len(ident) > 36:
        raise CursorError("bad cursor")
    try:
        when = datetime.fromisoformat(at)
    except ValueError as exc:
        raise CursorError("bad cursor") from exc
    return (when if when.tzinfo else when.replace(tzinfo=UTC)), ident


async def feed(runtime: Runtime, site: str, after: str | None) -> dict[str, Any]:
    site_id = runtime.site_ids[site]
    # a derived event is not an attack that just arrived (ADR 0054)
    # events about seetact itself are not attacks on the site's tools (ADR 0065): the
    # summary counts the ones not handled, apart
    q = select(Event).where(
        Event.site_id == site_id,
        Event.type.not_in(NOT_ATTACKS),
        Event.category != SELF_CATEGORY,
    )
    if after:
        at, ident = parse_cursor(after)
        q = q.where(or_(Event.received_at > at, and_(Event.received_at == at, Event.id > ident)))
    q = q.order_by(Event.received_at.desc(), Event.id.desc()).limit(FEED_LIMIT)
    # read before the session below (see _summary)
    blocking = await runtime.blocking.of(runtime.sessionmaker, [site_id])
    async with runtime.sessionmaker() as s:
        rows = list(await s.scalars(q))
        found = await s.execute(
            select(Source.id, Source.plugin_type).where(Source.site_id == site_id)
        )
        plugins = {source_id: plugin for source_id, plugin in found}
    labels = _tool_labels()
    klasses = _classes_of(runtime, site_id)
    geo = runtime.geoip
    indicators = runtime.ingest.indicators
    items = []
    for e in rows:
        outside = e.actor if e.actor and not e.actor_internal else e.peer
        # a CDN's address is not where the attack came from: no place, no arc (ADR 0070)
        proxy = _proxy_of(runtime, e.actor) if e.actor and not e.actor_internal else None
        loc = geo.lookup(outside) if geo is not None and outside and not proxy else None
        # the network of an outside actor, so the page can make neighbours one row
        inbound_actor = e.actor if e.actor and not e.actor_internal and not proxy else None
        if indicators.is_own(site_id, inbound_actor):
            inbound_actor = None  # the site's own address is nobody's neighbour
        org = organisation_of(runtime, site_id, inbound_actor)
        net = network_key(inbound_actor, _known(org)) if inbound_actor else None
        a = e.attributes or {}
        plugin = plugins.get(e.source_id, "")
        items.append(
            {
                "id": e.id,
                "received_at": e.received_at.isoformat(),
                "severity": e.severity,
                "band": severity_band(int(e.severity)),
                "category": e.category,
                "type": e.type,
                "short_type": short_type(e.type),
                "tool": labels.get(plugin) or tool_label(plugin or "?", None),
                "count": e.count,
                "actor": e.actor,
                "actor_internal": e.actor_internal,
                "peer": e.peer,
                "country": loc.country if loc else None,
                "city": loc.city if loc else None,
                "target": e.target,
                "outcome": shown_outcome(a, e.source_id, blocking),
                "reach": reach(
                    {
                        "category": e.category,
                        "type": e.type,
                        "severity": e.severity,
                        "actor": e.actor,
                        "actor_internal": e.actor_internal,
                        "source_class": klasses.get(e.source_id),
                        "attributes": a,
                        "outcome": outcome(a),
                    }
                ),
                "proxy": proxy,
                "organisation": org.label if org is not None else None,
                "network": net[0] if net is not None else None,
                "network_label": net[1] if net is not None else None,
                "scanner": _scanner_of(runtime, site_id, inbound_actor),
                "ioc": a.get("ioc_match") is True,
                "c2": a.get("c2_connection") is True,
                "dismissed": e.dismissed_at is not None,
                "expected": e.expected_by is not None,
            }
        )
    cursor = _cursor(rows[0]) if rows else (after or None)
    return {"site": site, "items": items, "cursor": cursor}
