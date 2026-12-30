# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The level engine in the running service (ADR 0022).

One ``Engine`` per site. Each step gathers what changed since the last one (source
definitions and freshness, new or escalated events, acknowledgements and
declared incidents), adds a tick, and for every input:

1. records it in ``engine_input`` (what the engine consumed, in order);
2. applies it;
3. persists what changed: signals, ``level_change`` and ``confidence_change`` on
   the site's hash chain (personal entities as vault tokens), ``site_state``.

All of a step commits in one transaction, under the site's chain lock, so the
input log and its consequences never disagree. A snapshot of the engine state is
written periodically; a restart loads it and re-applies the inputs recorded after
it, so there is no blind window and nothing is computed twice.
"""

from __future__ import annotations

import asyncio
import ipaddress
from collections import deque
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import asdict, dataclass, field, replace
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from teufelsberg.config import Settings
from teufelsberg.db.models import (
    ConfidenceChange,
    EngineInput,
    EngineSnapshot,
    Event,
    LevelChange,
    ScopedException,
    Signal,
    SiteState,
    Source,
    User,
)
from teufelsberg.engine.config import COUNT_VERSION, EngineConfig
from teufelsberg.engine.core import Engine, SourceView
from teufelsberg.engine.correlation.evaluator import Correlator
from teufelsberg.engine.correlation.rules import Rule
from teufelsberg.engine.correlation.zones import IPNetwork, asset_of, zone_of
from teufelsberg.engine.model import (
    MODEL_ATTRIBUTES,
    Acknowledge,
    Change,
    ConfidenceChanged,
    CorrelationRefreshed,
    CorrelationSaturated,
    EventDismissed,
    EventEscalated,
    EventRepeated,
    EventSeen,
    ExceptionAdded,
    ExceptionExpired,
    ExceptionRemoved,
    Freshness,
    IncidentDeclared,
    Input,
    LevelChanged,
    SignalAdded,
    SignalExpired,
    SignalRefreshed,
    SourceStatus,
    SourceUpdate,
    Tick,
)
from teufelsberg.engine.pipeline import CORRELATION_SOURCE, derived_inputs
from teufelsberg.engine.reach_count import ReachEngine, engine_of, engine_that_wrote
from teufelsberg.evidence import chain
from teufelsberg.evidence.writer import EvidenceWriter
from teufelsberg.logging import get_logger
from teufelsberg.machines import Machines, machines_of
from teufelsberg.notify.outbox import Outbox
from teufelsberg.outcome import outcome
from teufelsberg.plugins.registry import available_plugins
from teufelsberg.scoped_exceptions import audit_details
from teufelsberg.self_signals import CATEGORY as SELF_CATEGORY
from teufelsberg.self_signals import DECOY_USED
from teufelsberg.self_signals import ORIGIN as CORE_ORIGIN
from teufelsberg.vault import Kind, Vault

ESCALATION_MEMORY = timedelta(hours=25)  # longer than the largest dedup window (24 h)
INACTIVE = ("disabled", "retired")
SOURCES_COUNT = "sources"  # the count of ADR 0022, which its snapshots do not name
RECOUNT_MEMORY = timedelta(days=30)  # longer than any evidence weighs
STATUS: dict[str, SourceStatus] = {"ok": "ok", "stale": "stale", "error": "error"}
log = get_logger(__name__)


# --- input (de)serialization: the input log is replayed with the same objects -------------

KINDS: dict[str, type[Any]] = {
    "source": SourceUpdate,
    "event": EventSeen,
    "event_repeat": EventRepeated,
    "escalation": EventEscalated,
    "freshness": Freshness,
    "tick": Tick,
    "ack": Acknowledge,
    "incident": IncidentDeclared,
    "saturation": CorrelationSaturated,
    "dismiss": EventDismissed,
    "exception": ExceptionAdded,
    "exception_removed": ExceptionRemoved,
    "exception_expired": ExceptionExpired,
    "correlation_refresh": CorrelationRefreshed,
}
HumanInput = Acknowledge | IncidentDeclared | EventDismissed | ExceptionAdded | ExceptionRemoved
KIND_OF = {cls: name for name, cls in KINDS.items()}


def dump_input(inp: Input) -> tuple[str, dict[str, Any]]:
    data = asdict(inp)
    data["at"] = inp.at.isoformat()
    if isinstance(inp, ExceptionAdded):
        data["until"] = inp.until.isoformat()
        data["types"] = list(inp.types)
    return KIND_OF[type(inp)], data


def load_input(kind: str, payload: dict[str, Any]) -> Input:
    data = dict(payload)
    data["at"] = datetime.fromisoformat(data["at"])
    if "until" in data:
        data["until"] = datetime.fromisoformat(data["until"])
    for key in ("members", "event_ids", "types"):
        if key in data:
            data[key] = tuple(data[key])
    result: Input = KINDS[kind](**data)
    return result


# Where ``attributes.user`` comes from, in order: an account's SID (the same in every
# Windows event, where the name is not), an account or UPN in the vault (ADR 0034), an
# attempted name. All three are tokens or pseudonyms, never a clear value; a plugin's
# own ``user`` attribute is ignored, so a clear name cannot reach the engine that way.
USER_SOURCES = ("account_sid_pseudonym", "account_ref", "upn_ref", "username_pseudonym")


def engine_attributes(attributes: dict[str, Any]) -> dict[str, Any]:
    """The normalized attributes the engine sees, with ``user`` and ``blocked`` derived by
    the core."""
    derived = ("user", "blocked")
    out = {k: attributes[k] for k in MODEL_ATTRIBUTES if k in attributes and k not in derived}
    # whether the source stopped it, read the same way for every plugin; absent when the
    # source did not say (silence is not safety: never "blocked")
    found = outcome(attributes)
    if found is not None:
        out["blocked"] = found == "blocked"
    for key in USER_SOURCES:
        value = attributes.get(key)
        if isinstance(value, str) and value:
            out["user"] = value
            break
    return out


@dataclass
class Recount:
    """A site's evidence placed again by another count."""

    before: str
    after: str
    set_aside: list[str]  # signals that no longer weigh
    back: list[str]  # signals that weigh again


@dataclass
class SiteEngine:
    site_id: str
    engine: Engine
    correlator: Correlator
    seq: int = 0  # last recorded input
    event_cursor: datetime | None = None  # latest received_at consumed
    # id -> (severity, received_at, occurrences consumed)
    consumed: dict[str, tuple[int, datetime, int]] = field(default_factory=dict)
    last_at: datetime | None = None
    snapshot_at: datetime | None = None
    pending: list[Input] = field(default_factory=list)  # from the API
    # the count changed at this start (ADR 0076): recorded with the first step
    recounted: Recount | None = None


class EngineService:
    def __init__(
        self,
        sessionmaker: async_sessionmaker[AsyncSession],
        vault: Vault,
        settings: Settings,
        site_ids: dict[str, str],
        config: EngineConfig,
        rules: list[Rule] | None = None,
        outbox: Outbox | None = None,
    ) -> None:
        self.sessionmaker = sessionmaker
        self.outbox = outbox
        self.site_names = {v: k for k, v in site_ids.items()}
        self.vault = vault
        self.settings = settings
        self.site_ids = site_ids
        self.config = config
        self.rules = list(rules or [])
        # The most matches any loaded count rule needs: more repeats change nothing.
        self.max_count = max(
            [r.gte for r in self.rules if r.type in ("event_count", "value_count")] + [1]
        )
        self.version = config.version_hash
        self.sites: dict[str, SiteEngine] = {}
        self._lock = asyncio.Lock()
        self._classes = {name: p.source_class for name, p in available_plugins().items()}
        self._writer = EvidenceWriter(sessionmaker, vault)
        # Called after a step that raised the level to 4 or 5, with the signals of its
        # strongest contributions (the AI triage queues their episodes, ADR 0047). It
        # reads only: nothing it does can change the level.
        self.on_rise: Callable[[str, list[str]], Awaitable[None]] | None = None
        self._rises: list[tuple[str, list[str]]] = []

    # --- start ---------------------------------------------------------------------------------

    async def start(self) -> None:
        """Resume every site from its snapshot plus the inputs recorded after it."""
        async with self._lock, self.sessionmaker() as s:
            for site_id in sorted(self.site_ids.values()):
                self.sites[site_id] = await self._resume(s, site_id)

    async def _resume(self, s: AsyncSession, site_id: str) -> SiteEngine:
        snap = await s.get(EngineSnapshot, site_id)
        if snap is not None:
            if snap.config_version != self.version:
                log.info(
                    "engine_config_changed",
                    site=site_id,
                    previous=snap.config_version,
                    current=self.version,
                )
            engine = engine_that_wrote(snap.state).restore(self.config, snap.state)
            corr = snap.state.get("correlation")
            correlator = Correlator.restore(self.rules, corr) if corr else Correlator(self.rules)
            after = snap.input_seq
        else:
            engine = engine_of(self.config)(self.config)
            correlator, after = Correlator(self.rules), 0
        site = SiteEngine(site_id, engine, correlator, seq=after)
        rows = (
            await s.execute(
                select(EngineInput)
                .where(EngineInput.site_id == site_id, EngineInput.seq > after)
                .order_by(EngineInput.seq)
            )
        ).scalars()
        for row in rows:  # already persisted: re-apply, discard the outputs
            inp = load_input(row.kind, row.payload)
            engine.apply(inp)
            self._correlate(site, inp)  # hits were recorded as inputs of their own
            site.seq, site.last_at = row.seq, inp.at
        if site.last_at is None and snap is not None:
            site.last_at = snap.at
        # what the engine has already seen recently: avoids feeding an event twice
        lookback = timedelta(seconds=self.settings.engine.lookback_s)
        since = (site.last_at or datetime.now(UTC)) - ESCALATION_MEMORY - lookback
        recent = (
            await s.execute(
                select(EngineInput)
                .where(
                    EngineInput.site_id == site_id,
                    EngineInput.kind.in_(("event", "escalation", "event_repeat")),
                    EngineInput.at >= since,
                )
                .order_by(EngineInput.seq)
            )
        ).scalars()
        for row in recent:
            p = row.payload
            at = datetime.fromisoformat(p["at"])
            first, count = site.consumed.get(p["event_id"], (0, at, 1))[1:]
            if row.kind == "event_repeat":
                count = max(count, int(p["occurrence"]))
            else:
                first = at if row.kind == "event" else first
            site.consumed[p["event_id"]] = (int(p["severity"]), first, count)
            if row.kind == "event":
                at = datetime.fromisoformat(p["at"])
                site.event_cursor = max(site.event_cursor or at, at)
        site.snapshot_at = site.last_at
        before = (snap.state.get("count") if snap is not None else None) or SOURCES_COUNT
        if snap is not None and before != self.count:
            await self._recount(s, site, str(before))
        return site

    @property
    def count(self) -> str:
        return COUNT_VERSION if self.config.count == "reach" else SOURCES_COUNT

    async def _recount(self, s: AsyncSession, site: SiteEngine, before: str) -> None:
        """Go on with the count the configuration asks for (ADR 0076), from the state the
        other one left. The level does not move now: from the next step it rises at once
        or falls one level at a time, like after any other change."""
        old = site.engine
        weighed = set(old.state.signals)
        if self.config.count == "reach":
            since = (site.last_at or datetime.now(UTC)) - RECOUNT_MEMORY
            rows = await s.stream_scalars(
                select(EngineInput)
                .where(
                    EngineInput.site_id == site.site_id,
                    EngineInput.kind.in_(("event", "correlation_refresh")),
                    EngineInput.at >= since,
                )
                .order_by(EngineInput.seq)
                .execution_options(yield_per=500)
            )
            kept = weighed | set(getattr(old, "aside", {}))
            events: list[EventSeen] = []
            members: dict[str, tuple[str, ...]] = {}
            async for row in rows:
                if row.payload.get("event_id") not in kept:
                    continue
                inp = load_input(row.kind, row.payload)
                if isinstance(inp, EventSeen):
                    events.append(inp)
                elif isinstance(inp, CorrelationRefreshed):
                    members[inp.event_id] = inp.members
            machines = await machines_of(
                s, site.site_id, [x.entity for x in old.state.signals.values()]
            )
            site.engine = ReachEngine.adopt(old, events, members, machines.name_of)
        else:
            site.engine = Engine(self.config)
            site.engine.state = old.state
            site.engine.state.signals.update(getattr(old, "aside", {}))
        weighs = set(site.engine.state.signals)
        site.recounted = Recount(
            before, self.count, sorted(weighed - weighs), sorted(weighs - weighed)
        )
        site.snapshot_at = None  # written with the first step, so it happens once
        log.info(
            "level_count_changed",
            site=site.site_id,
            before=before,
            after=self.count,
            set_aside=len(site.recounted.set_aside),
        )

    async def _record_recount(self, s: AsyncSession, site: SiteEngine) -> None:
        done = site.recounted
        if done is None:
            return
        for i in range(0, len(done.set_aside), 500):
            await s.execute(delete(Signal).where(Signal.id.in_(done.set_aside[i : i + 500])))
        await self._writer.append_audit_in(
            s,
            chain_id=site.site_id,
            site_id=site.site_id,
            actor_type="system",
            actor_id="engine",
            action="level.count_changed",
            subject="level",
            details={
                "from": done.before,
                "to": done.after,
                "level": site.engine.level,
                "no_longer_weigh": len(done.set_aside),
                "weigh_again": len(done.back),
            },
        )

    # --- inputs from the API -------------------------------------------------------------------

    async def submit(self, site_id: str, inp: HumanInput) -> None:
        """Queue a human input and process it at once."""
        async with self._lock:
            self.sites[site_id].pending.append(inp)
        await self.step(inp.at)

    # --- one step ------------------------------------------------------------------------------

    async def step(self, now: datetime) -> None:
        async with self._lock:
            for site_id in sorted(self.sites):
                await self._step_site(self.sites[site_id], now)
            rises, self._rises = self._rises, []
        if self.on_rise is not None:  # after the commit, outside the engine's lock
            for site_id, signals in rises:
                try:
                    await self.on_rise(site_id, signals)
                except Exception:
                    log.exception("on_rise_failed", site=site_id)

    async def _step_site(self, site: SiteEngine, now: datetime) -> None:
        async with chain.chain_lock(site.site_id), self.sessionmaker.begin() as s:
            await self._record_recount(s, site)
            known = set(site.engine.state.sources)
            sources = await self._source_inputs(s, site, now)
            events = await self._event_inputs(s, site, now)
            if events:
                # Events keep their own time: a source the engine meets for the
                # first time is registered at the first event, so a backlog read at
                # start-up is applied as it happened instead of at the start time.
                first = min(e.at for e in events)
                sources = [
                    replace(x, at=min(x.at, first))
                    if isinstance(x, SourceUpdate) and x.source_id not in known
                    else x
                    for x in sources
                ]
            expired = await self._expire_exceptions(s, site, now)
            inputs: list[Input] = [*sources, *events, *site.pending, *expired]
            site.pending = []
            inputs.append(Tick(at=now))
            # oldest first; ties keep the order above (sources before their events)
            queue = deque(sorted(inputs, key=lambda i: i.at))
            while queue:
                inp = self._monotonic(site, queue.popleft())
                site.seq += 1
                kind, payload = dump_input(inp)
                s.add(
                    EngineInput(
                        site_id=site.site_id,
                        seq=site.seq,
                        at=inp.at,
                        kind=kind,
                        payload=payload,
                        config_version=self.version,
                    )
                )
                await self._persist(s, site, site.engine.apply(inp))
                if isinstance(inp, EventSeen) and inp.source_id != CORRELATION_SOURCE:
                    await self._mark_expected(s, site, inp)
                site.last_at = inp.at
                # correlation results are inputs too: logged, then applied, in order
                queue.extendleft(reversed(self._correlate(site, inp)))
            await self._site_state(s, site, now)
            if (
                site.snapshot_at is None
                or (now - site.snapshot_at).total_seconds() >= self.settings.engine.snapshot_every_s
            ):
                await self._snapshot(s, site, now)
        site.recounted = None  # committed

    async def _expire_exceptions(
        self, s: AsyncSession, site: SiteEngine, now: datetime
    ) -> list[Input]:
        """Exceptions past their expiry (ADR 0038): the row and its address go, the end is
        audited and notified, and the engine gets the input. The engine already ignored
        the exception from its expiry on, so the time of this step changes nothing."""
        rows = (
            await s.scalars(
                select(ScopedException).where(
                    ScopedException.site_id == site.site_id, ScopedException.expires_at <= now
                )
            )
        ).all()
        out: list[Input] = []
        for row in sorted(rows, key=lambda r: (r.expires_at, r.id)):
            source = await s.get(Source, row.source_id)
            name = source.config_ref if source else row.source_id
            await self._writer.append_audit_in(
                s,
                chain_id=site.site_id,
                site_id=site.site_id,
                actor_type="system",
                actor_id="engine",
                action="exception.expired",
                subject=f"exception:{row.id}",
                details=audit_details(row, name),
            )
            if self.outbox is not None:
                for n in self.outbox.exception_rows(
                    site.site_id,
                    self.site_names.get(site.site_id, site.site_id),
                    "expired",
                    now,
                    source=name,
                    actor=row.actor,
                    types=list(row.types),
                    target=row.target,
                    expires_at=row.expires_at,
                ):
                    s.add(n)
            await s.delete(row)
            out.append(ExceptionExpired(at=now, exception_id=row.id))
        return out

    @staticmethod
    async def _mark_expected(s: AsyncSession, site: SiteEngine, inp: EventSeen) -> None:
        """An event matched an exception: badge it and count the match (ADR 0038)."""
        exception_id = site.engine.expected_by(inp)
        if exception_id is None:
            return
        event = await s.get(Event, inp.event_id)
        if event is not None:
            event.expected_by = exception_id
        row = await s.get(ScopedException, exception_id)
        if row is not None:
            row.match_count += 1
            row.last_matched_at = max(row.last_matched_at or inp.at, inp.at)

    @staticmethod
    def _correlate(site: SiteEngine, inp: Input) -> list[Input]:
        return derived_inputs(site.engine, site.correlator, inp)

    def _monotonic(self, site: SiteEngine, inp: Input) -> Input:
        """Engine time never goes back: a late commit is applied at the current time."""
        if site.last_at is not None and inp.at < site.last_at:
            return replace(inp, at=site.last_at)
        return inp

    async def _source_inputs(self, s: AsyncSession, site: SiteEngine, now: datetime) -> list[Input]:
        out: list[Input] = []
        views = site.engine.state.sources
        if CORRELATION_SOURCE not in views:
            out.append(
                SourceUpdate(
                    at=now,
                    source_id=CORRELATION_SOURCE,
                    name="correlation",
                    klass="correlation",
                    virtual=True,
                )
            )
        rows = (await s.execute(select(Source).where(Source.site_id == site.site_id))).scalars()
        for row in sorted(rows, key=lambda r: r.id):
            if row.origin == CORE_ORIGIN:
                # seetact's own source (ADR 0065): a decoy is deception evidence, but the
                # source is no sensor: never confidence, corroboration or freshness
                if row.id not in views:
                    out.append(
                        SourceUpdate(
                            at=now,
                            source_id=row.id,
                            name=row.config_ref,
                            klass="deception",
                            virtual=True,
                            critical=False,
                        )
                    )
                continue
            scoring = (row.definition or {}).get("scoring") or {}
            klass = scoring.get("source_class") or self._classes.get(row.plugin_type, "generic")
            update = SourceUpdate(
                at=now,
                source_id=row.id,
                name=row.config_ref,
                klass=klass,
                active=row.status not in INACTIVE,
                dimension=scoring.get("dimension"),
                reliability=scoring.get("reliability"),
                critical=scoring.get("critical"),
            )
            view = views.get(row.id)
            if view is None or self._differs(view, update):
                out.append(update)
            status: SourceStatus = STATUS.get(row.status, "pending")
            if update.active and (view is None or view.status != status):
                out.append(Freshness(at=now, source_id=row.id, status=status))
        return out

    def _differs(self, view: SourceView, update: SourceUpdate) -> bool:
        cls = self.config.classes.get(update.klass) or self.config.classes["generic"]
        return (
            view.name != update.name
            or view.klass != (update.klass if update.klass in self.config.classes else "generic")
            or view.active != update.active
            or view.dimension != (update.dimension or cls.dimension)
            or view.reliability != (update.reliability or cls.reliability)
            or view.critical != (cls.critical if update.critical is None else update.critical)
        )

    def _networks(self, site_id: str) -> tuple[list[IPNetwork], list[IPNetwork]]:
        """The site's OT and internal networks, for the zone an event is received in."""
        name = self.site_names.get(site_id)
        for cfg in self.settings.sites:
            if cfg.name == name:
                return list(cfg.ot_networks), list(cfg.internal_networks)
        return [], []

    def _as_seen(
        self,
        ev: Event,
        networks: tuple[list[IPNetwork], list[IPNetwork]],
        machines: Machines | None,
    ) -> EventSeen:
        machine = machines.name_of(ev.target) if machines is not None and ev.target else None
        return EventSeen(
            at=ev.received_at,
            event_id=ev.id,
            source_id=ev.source_id,
            category=ev.category,
            type=ev.type,
            severity=ev.severity,
            actor=ev.actor,
            actor_internal=ev.actor_internal,
            target=ev.target,
            attributes=engine_attributes(ev.attributes or {}),
            zone=zone_of(asset_of(ev.actor, ev.actor_internal, ev.target), *networks),
            peer=ev.peer,
            machine=machine if machine != ev.target else None,
        )

    def _repeats(self, seen: EventSeen, ev: Event, consumed: int) -> list[Input]:
        """One input per occurrence dedup folded in since ``consumed``, at most as many as
        the highest count threshold of the loaded rules: more cannot change a count."""
        new = ev.count - consumed
        if new <= 0:
            return []
        first = max(consumed + 1, ev.count - self.max_count + 1)
        return [
            EventRepeated.of(seen, occurrence=n, at=ev.last_seen_at)
            for n in range(first, ev.count + 1)
        ]

    async def _event_inputs(self, s: AsyncSession, site: SiteEngine, now: datetime) -> list[Input]:
        lookback = timedelta(seconds=self.settings.engine.lookback_s)
        since = (site.event_cursor or (now - ESCALATION_MEMORY)) - lookback
        rows = (
            await s.execute(
                select(Event)
                .where(
                    Event.site_id == site.site_id,
                    or_(Event.received_at >= since, Event.last_seen_at >= since),
                    # events about seetact itself never move the level, except a used
                    # decoy (ADR 0065)
                    or_(Event.category != SELF_CATEGORY, Event.type == DECOY_USED),
                )
                .order_by(Event.received_at, Event.id)
            )
        ).scalars()
        out: list[Input] = []
        networks = self._networks(site.site_id)
        machines: Machines | None = None
        read = set()
        for ev in rows:
            read.add(ev.id)
            seen = site.consumed.get(ev.id)
            if ev.target and machines is None and (seen is None or ev.count > seen[2]):
                machines = await machines_of(s, site.site_id)  # what a person said (ADR 0053)
            if seen is None:
                first = self._as_seen(ev, networks, machines)
                out.append(first)
                out.extend(self._repeats(first, ev, 1))
                site.consumed[ev.id] = (ev.severity, ev.received_at, ev.count)
                site.event_cursor = max(site.event_cursor or ev.received_at, ev.received_at)
            else:
                severity, received, count = seen
                if ev.severity > severity:
                    out.append(
                        EventEscalated(at=ev.last_seen_at, event_id=ev.id, severity=ev.severity)
                    )
                if ev.count > count:
                    out.extend(self._repeats(self._as_seen(ev, networks, machines), ev, count))
                site.consumed[ev.id] = (max(ev.severity, severity), received, max(ev.count, count))
        horizon = now - ESCALATION_MEMORY
        # What this query returned is returned again until a newer event moves the cursor:
        # forgotten, it would be taken for a new event at the next step.
        site.consumed = {k: v for k, v in site.consumed.items() if v[1] >= horizon or k in read}
        return out

    # --- persistence ---------------------------------------------------------------------------

    async def _token(self, s: AsyncSession, site_id: str, value: str) -> str:
        try:
            ipaddress.ip_address(value)
            kind: Kind = "ip"
        except ValueError:
            kind = "hostname"
        return await self.vault.tokenize(s, site_id, kind, value)

    async def _contributions(
        self, s: AsyncSession, site_id: str, items: Iterable[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        out = []
        for c in items:
            c = dict(c)
            if c.pop("entity_personal", False):
                c["entity"] = await self._token(s, site_id, c["entity"])
            out.append(c)
        return out

    async def _persist(self, s: AsyncSession, site: SiteEngine, changes: list[Change]) -> None:
        sid = site.site_id
        for c in changes:
            if isinstance(c, SignalAdded):
                entity = await self._token(s, sid, c.entity) if c.entity_personal else c.entity
                s.add(
                    Signal(
                        id=c.event_id,
                        site_id=sid,
                        rule_id=f"class:{site.engine.state.sources[c.source_id].klass}"
                        if c.source_id in site.engine.state.sources
                        else "class:generic",
                        event_ids=[c.event_id],
                        score=c.score_milli,
                        created_at=c.at,
                        decay_half_life_s=c.half_life_s,
                        expires_at=c.expires_at,
                        source_id=None if c.source_id == CORRELATION_SOURCE else c.source_id,
                        dimension=c.dimension,
                        entity=entity[:255],
                    )
                )
            elif isinstance(c, SignalExpired):
                await s.execute(delete(Signal).where(Signal.id == c.event_id))
            elif isinstance(c, SignalRefreshed):
                stored = await s.get(Signal, c.event_id)
                if stored is not None:
                    stored.created_at, stored.expires_at = c.at, c.expires_at
            elif isinstance(c, LevelChanged | ConfidenceChanged) and self.outbox is not None:
                by = c.reason_params.get("by") if isinstance(c, LevelChanged) else None
                user = await s.get(User, by) if by else None
                who = user.login if user is not None and user.erased_at is None else None
                for row in self.outbox.rows(
                    sid,
                    self.site_names.get(sid, sid),
                    c,
                    level=site.engine.level,
                    confidence=site.engine.confidence,
                    who=who,
                ):
                    s.add(row)
            if isinstance(c, LevelChanged) and c.to_level >= 4 and c.to_level > (c.from_level or 0):
                ranked = [str(x["signal"]) for x in c.explanation.get("contributions", [])]
                self._rises.append((sid, ranked))
            if isinstance(c, LevelChanged):
                x = dict(c.explanation)
                contributions = await self._contributions(s, sid, x.pop("contributions"))
                await chain.append(
                    s,
                    LevelChange(
                        chain_id=sid,
                        site_id=sid,
                        from_level=c.from_level,
                        to_level=c.to_level,
                        at=c.at,
                        contributions=contributions,
                        reason_template=c.reason_template,
                        reason_params={**c.reason_params, "explanation": x},
                        config_version=self.version,
                    ),
                )
            elif isinstance(c, ConfidenceChanged):
                await chain.append(
                    s,
                    ConfidenceChange(
                        chain_id=sid,
                        site_id=sid,
                        from_state=c.from_state,
                        to_state=c.to_state,
                        at=c.at,
                        stale_source_ids=c.stale_source_ids,
                        reason_template=c.reason_template,
                        reason_params=c.reason_params,
                        config_version=self.version,
                    ),
                )

    async def _site_state(self, s: AsyncSession, site: SiteEngine, now: datetime) -> None:
        e = site.engine
        row = await s.get(SiteState, site.site_id)
        if row is None:
            row = SiteState(site_id=site.site_id)
            s.add(row)
        row.level = e.level
        row.confidence = e.confidence
        row.calibrating = e.calibrating
        row.acknowledgement_pending = e.state.latched and not e.state.acknowledged
        row.updated_at = now

    async def _snapshot(self, s: AsyncSession, site: SiteEngine, now: datetime) -> None:
        row = await s.get(EngineSnapshot, site.site_id)
        if row is None:
            row = EngineSnapshot(site_id=site.site_id)
            s.add(row)
        row.input_seq = site.seq
        row.at = site.last_at or now
        row.config_version = self.version
        row.state = {**site.engine.snapshot(), "correlation": site.correlator.snapshot()}
        site.snapshot_at = now

    # --- reads ---------------------------------------------------------------------------------

    def explain(self, site_id: str, now: datetime) -> dict[str, Any]:
        return self.sites[site_id].engine.explain(now)

    async def input_count(self, site_id: str) -> int:
        async with self.sessionmaker() as s:
            return int(
                await s.scalar(
                    select(func.count())
                    .select_from(EngineInput)
                    .where(EngineInput.site_id == site_id)
                )
                or 0
            )
