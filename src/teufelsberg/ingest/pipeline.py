# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The single accounting point (data-model.md "Ingestion pipeline").

For every occurrence, in this order: validate → rate state → normalize →
**dedup or aggregation, never both**. Every accepted occurrence ends up in
exactly one row's ``count``; nothing is silently dropped.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
from collections import Counter
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from teufelsberg.assets import AssetBook
from teufelsberg.config import IPNetwork
from teufelsberg.db.models import (
    Asset,
    EuvdMatch,
    Event,
    IngestWindow,
    InventoryItem,
    KevMatch,
    UnreadProgram,
)
from teufelsberg.hosts import DEFAULT_HOSTS, lookalike, normalize_host, recognised
from teufelsberg.ingest.indicators import IndicatorIndex, Match
from teufelsberg.ingest.raw import RawStore
from teufelsberg.ingest.sources import SourceRuntime
from teufelsberg.logging import get_logger
from teufelsberg.plugins.api import MAX_ATTRIBUTES_BYTES, EventIn, ObservationIn

MAX_SAMPLE_ACTORS = 20


MAX_CONTEXTS = 3


def _context(attributes: dict[str, Any], found: Match) -> None:
    """What the listing feeds say about the indicator (ADR 0052): at most three."""
    if found.contexts:
        attributes["ioc_context"] = [
            {"feed": feed, **context.dump()} for feed, context in found.contexts[:MAX_CONTEXTS]
        ]


@dataclass
class IngestResult:
    accepted: int = 0
    deduplicated: int = 0
    aggregated: int = 0
    rejected: int = 0
    filtered: int = 0  # syslog messages that were not security events (ADR 0032)
    not_recognised: int = 0  # syslog messages the plugin does not understand
    reasons: Counter[str] = field(default_factory=Counter)

    def public(self) -> dict[str, int]:
        d = asdict(self)
        d.pop("reasons")
        d.pop("filtered")  # syslog only; the HTTP response keeps its shape
        d.pop("not_recognised")
        return d


log = get_logger(__name__)


def peer_of(
    actor_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None,
    destination: str | None,
    networks: Sequence[IPNetwork],
) -> str | None:
    """The external address an event involved (ADR 0040): the actor when it is outside
    the site's networks, else the destination it reached when that is outside."""

    def outside(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        return not any(ip.version == n.version and ip in n for n in networks)

    if actor_ip is not None and outside(actor_ip):
        return actor_ip.compressed
    if destination is None:
        return None
    dest = ipaddress.ip_address(destination)  # validated by EventIn
    return dest.compressed if outside(dest) else None


def internal_destination(event: EventIn, networks: Sequence[IPNetwork]) -> EventIn:
    """An event whose plugin names no target, but whose destination is inside the site,
    was aimed at that machine: the destination is its target (an exploit on SMB or RDP
    names no host). An outside destination stays the peer (ADR 0040)."""
    if event.target is not None or event.destination is None:
        return event
    dest = ipaddress.ip_address(event.destination)  # validated by EventIn
    if not any(dest.version == n.version and dest in n for n in networks):
        return event
    return event.model_copy(update={"target": dest.compressed})


KNOWN_EXPLOITED_KEYS = ("known_exploited", "known_exploited_item")
FEED_CLASSES = frozenset({"vulnerability-feed", "exposure"})  # they report matches, not attacks


def vulnerable_item(
    target: str, items: Sequence[tuple[str, Sequence[Any] | None, Sequence[Any] | None]]
) -> str | None:
    """The id of the first item bound to ``target`` by a declared address or host name."""
    try:
        address: str | None = ipaddress.ip_address(target.strip()).compressed
    except ValueError:
        address = None
    name = normalize_host(target)
    for item_id, addresses, hostnames in items:
        if address is not None and address in {str(a) for a in addresses or ()}:
            return item_id
        if address is None and name in {normalize_host(str(h)) for h in hostnames or ()}:
            return item_id
    return None


def _normalize_actor(
    actor: str | None,
) -> tuple[str | None, ipaddress.IPv4Address | ipaddress.IPv6Address | None]:
    if actor is None:
        return None, None
    try:
        ip = ipaddress.ip_address(actor.strip())
    except ValueError:
        return actor.strip(), None
    return ip.compressed, ip


# Normalized attributes that change what an event means (field catalogue v1): two
# events differing in one of them are never merged by dedup, so a successful sign-in
# is never hidden inside a run of failures with the same type.
CORE_SUFFIXES = ("_ref", "_pseudonym")
# attributes only the core sets, on requested names: a plugin's are dropped
LOOKALIKE_ATTRIBUTES = ("lookalike_of", "lookalike_kind")


def _without_core_marks(event: EventIn) -> EventIn:
    if not any(k in event.attributes for k in LOOKALIKE_ATTRIBUTES):
        return event
    kept = {k: v for k, v in event.attributes.items() if k not in LOOKALIKE_ATTRIBUTES}
    return event.model_copy(update={"attributes": kept})


MEANING_ATTRIBUTES = (
    "outcome",
    "change",
    "sensor_state",
    "mfa",
    "decoy_credential",
    "c2_connection",
    "ioc_match",
    "transfer_tool",
    # a name like one of the site's domains is not the same finding as an invented one
    "lookalike_of",
    "lookalike_kind",
)


def _meaning(attributes: dict[str, Any]) -> str | None:
    present = {k: attributes[k] for k in MEANING_ATTRIBUTES if k in attributes}
    return json.dumps(present, sort_keys=True) if present else None


def _hash(*parts: str | None) -> str:
    return hashlib.sha256("\x1f".join(p or "" for p in parts).encode()).hexdigest()


def window_start(at: datetime) -> datetime:
    """Start of the hourly rollup window containing ``at`` (received_at, UTC)."""
    return at.replace(minute=0, second=0, microsecond=0)


async def _count_in_window(
    session: AsyncSession, src: SourceRuntime, received_at: datetime, result: IngestResult
) -> None:
    """Persist the counters in the same transaction as the rows (they survive a restart)."""
    if not (
        result.accepted
        or result.deduplicated
        or result.aggregated
        or result.rejected
        or result.filtered
        or result.not_recognised
    ):
        return
    start = window_start(received_at)
    row = await session.get(IngestWindow, (src.id, start))
    if row is None:
        row = IngestWindow(
            source_id=src.id,
            window_start=start,
            site_id=src.site_id,
            accepted=0,
            deduplicated=0,
            aggregated=0,
            rejected=0,
            filtered=0,
            not_recognised=0,
        )
        session.add(row)
    row.accepted += result.accepted
    row.deduplicated += result.deduplicated
    row.aggregated += result.aggregated
    row.rejected += result.rejected
    row.filtered += result.filtered
    row.not_recognised += result.not_recognised


MAX_PROGRAMS = 20  # names kept for a source and an hour; a device writes under a few dozen
OTHER_PROGRAMS = "other"
PROGRAMS_KEPT = timedelta(hours=25)


async def _count_programs(
    session: AsyncSession, src: SourceRuntime, received_at: datetime, unread: Mapping[str, int]
) -> None:
    """Whose lines were not understood, in the same transaction as the counters."""
    if not unread:
        return
    start = window_start(received_at)
    await session.execute(
        delete(UnreadProgram).where(
            UnreadProgram.source_id == src.id,
            UnreadProgram.window_start < received_at - PROGRAMS_KEPT,
        )
    )
    rows = {
        r.program: r
        for r in await session.scalars(
            select(UnreadProgram).where(
                UnreadProgram.source_id == src.id, UnreadProgram.window_start == start
            )
        )
    }
    for program, lines in sorted(unread.items()):
        name = program if program in rows or len(rows) < MAX_PROGRAMS else OTHER_PROGRAMS
        row = rows.get(name)
        if row is None:
            row = UnreadProgram(source_id=src.id, window_start=start, program=name, lines=0)
            session.add(row)
            rows[name] = row
        row.lines += lines


class IngestPipeline:
    def __init__(
        self,
        sessionmaker: async_sessionmaker[AsyncSession],
        sources: dict[str, SourceRuntime],
        raw: RawStore,
        pseudonymize: Callable[[str, str, str], str],
        tokenize: Callable[[AsyncSession, str, str], Awaitable[str]],
        assets: AssetBook | None = None,
        indicators: IndicatorIndex | None = None,
    ) -> None:
        self.sessionmaker = sessionmaker
        # The user's indicator lists (ADR 0040); only sources that are active match.
        self.indicators = indicators or IndicatorIndex(lambda name: name in sources)
        self.assets = assets  # layer 0 of the inventory (ADR 0035)
        self.sources = sources
        self.raw = raw
        self.pseudonymize = pseudonymize  # (site_id, name, value) -> stable keyed pseudonym
        self.tokenize = tokenize  # (session, site_id, value) -> vault token (ADR 0034)
        # site_id -> the site's own public addresses (ADR 0057), set by the settings
        self.own_addresses: dict[
            str, tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]
        ] = {}

    def _reject_reason(self, src: SourceRuntime, event: EventIn) -> str | None:
        if event.category not in src.categories:
            return "unknown_category"
        size = len(json.dumps(event.attributes, default=str).encode("utf-8"))
        if size > MAX_ATTRIBUTES_BYTES:
            return "attributes_too_large"
        return None

    async def process(
        self,
        source: SourceRuntime | str,
        events: Sequence[EventIn],
        *,
        raw: bytes | None,
        received_at: datetime,
        filtered: int = 0,
        unread: Mapping[str, int] | None = None,
        rejected: Counter[str] | None = None,
        observations: Sequence[ObservationIn] = (),
    ) -> IngestResult:
        """``source`` is the runtime resolved when the request was authenticated, so a
        source paused or retired meanwhile still finishes this request cleanly.

        ``filtered``, ``unread`` (program -> lines not understood) and ``rejected``
        carry what a syslog batch dropped before it became events, so the rollups count
        it (ADR 0032). ``observations`` update
        the inventory only (ADR 0035)."""
        src = source if isinstance(source, SourceRuntime) else self.sources[source]
        unread = unread or {}
        result = IngestResult(filtered=filtered, not_recognised=sum(unread.values()))
        for why, n in (rejected or {}).items():
            result.rejected += n
            result.reasons[why] += n
        raw_ref = self.raw.write(raw, received_at) if raw is not None and src.store_raw else None
        sightings: list[str | None] = []
        try:
            async with src.lock, self.sessionmaker.begin() as session:
                events = await self._requested_targets(session, src, events)
                events = [internal_destination(e, src.networks) for e in events]
                for event in events:
                    reason = self._reject_reason(src, event)
                    if reason:
                        result.rejected += 1
                        result.reasons[reason] += 1
                        continue
                    sightings += [_normalize_actor(event.actor)[0], event.target]
                    within_soft_limit = src.soft.hit(received_at)
                    if within_soft_limit:
                        deduped = await self._dedup_or_insert(
                            session, src, event, received_at, raw_ref
                        )
                        if deduped:
                            result.deduplicated += 1
                        else:
                            result.accepted += 1
                    else:
                        await self._aggregate(session, src, event, received_at)
                        result.aggregated += 1
                await _count_in_window(session, src, received_at, result)
                await _count_programs(session, src, received_at, unread)
        except BaseException:
            # Nothing references the file if the rows were not committed: no orphan
            # payload (personal data) left on disk.
            if raw_ref is not None:
                self.raw.delete(raw_ref)
            raise
        if self.assets is not None and (sightings or observations):
            try:
                await self.assets.record(
                    src.site_id,
                    src.networks,
                    received_at,
                    sightings=sightings,
                    observations=observations,
                )
            except Exception:  # the inventory must never cost an event
                log.exception("asset_record_failed", source=src.name)
        return result

    async def _requested_targets(
        self, session: AsyncSession, src: SourceRuntime, events: Sequence[EventIn]
    ) -> Sequence[EventIn]:
        """A host name the requester chose is the target only when the site recognises it
        (ADR 0022, "Entities"). Otherwise the event has no target and the name is kept as
        ``requested_host``, unverified: invented names add no entities and never look
        like assets. Without configured domains only the proxy's default host is moved."""
        events = [_without_core_marks(e) for e in events]
        if not src.plugin.targets_from_requests:
            return events
        hostnames: set[str] | None = None
        out: list[EventIn] = []
        for event in events:
            if event.target is None:
                out.append(event)
                continue
            name = normalize_host(event.target)
            if name in DEFAULT_HOSTS:
                keep = False
            elif not src.domains or recognised(name, src.domains, ()):
                keep = True
            else:
                if hostnames is None:
                    rows = await session.scalars(
                        select(Asset.hostname).where(
                            Asset.site_id == src.site_id, Asset.hostname.is_not(None)
                        )
                    )
                    hostnames = {normalize_host(h) for h in rows if h}
                    named = await session.execute(  # what a person said (ADR 0053)
                        select(Asset.other_names, Asset.serves).where(
                            Asset.site_id == src.site_id, Asset.declared_at.is_not(None)
                        )
                    )
                    for other_names, serves in named:
                        hostnames |= {*(other_names or []), *(serves or [])}
                keep = name in hostnames
            if keep:
                out.append(event)
            else:
                attributes = {
                    **event.attributes,
                    "requested_host": event.target,
                    "target_unverified": True,
                }
                # a name like one of the site's domains: the domain is the organisation's
                # own, not personal data; the kind is a closed set (level 0, PR B)
                similar = lookalike(name, src.domains) if src.domains else None
                if similar is not None:
                    attributes["lookalike_of"], attributes["lookalike_kind"] = similar
                out.append(event.model_copy(update={"target": None, "attributes": attributes}))
        return out

    async def _attributes(
        self, session: AsyncSession, src: SourceRuntime, event: EventIn
    ) -> dict[str, Any]:
        # The suffixes below are the core's own: a plugin cannot plant a token or a
        # pseudonym that would then be resolved or trusted (ADR 0034).
        attributes = {k: v for k, v in event.attributes.items() if not k.endswith(CORE_SUFFIXES)}
        for name, value in sorted(event.personal.items()):
            attributes[f"{name}_pseudonym"] = self.pseudonymize(src.site_id, name, value)
        for name, value in sorted(event.identity.items()):
            attributes[f"{name}_ref"] = await self.tokenize(session, src.site_id, value)
        return attributes

    async def _dedup_or_insert(
        self,
        session: AsyncSession,
        src: SourceRuntime,
        event: EventIn,
        received_at: datetime,
        raw_ref: str | None,
    ) -> bool:
        actor, ip = _normalize_actor(event.actor)
        attributes = await self._attributes(session, src, event)
        peer = peer_of(ip, event.destination, src.networks)
        actor_internal = ip is not None and any(ip in net for net in src.networks)
        self._match_indicators(src, attributes, actor, actor_internal, peer)
        await self._known_exploited(session, src, event.target, attributes)
        meaning = _meaning(attributes)
        # Two accounts are two findings: identity tokens are part of the key (ADR 0034).
        refs = sorted(f"{k}={v}" for k, v in attributes.items() if k.endswith("_ref"))
        # Two servers reached are two findings: the peer is part of the key.
        parts = (src.id, event.category, event.type, actor, event.target, *refs) + (
            (f"peer={peer}",) if peer and peer != actor else ()
        )
        key = _hash(*parts, meaning) if meaning else _hash(*parts)
        if src.cfg.dedup_window_s > 0:
            since = received_at - timedelta(seconds=src.cfg.dedup_window_s)
            existing = (
                await session.execute(
                    select(Event)
                    .where(
                        Event.dedup_key == key,
                        Event.aggregated.is_(False),
                        Event.last_seen_at >= since,
                        # never fold new activity into an event a person dismissed (ADR 0030)
                        Event.dismissed_at.is_(None),
                    )
                    .order_by(Event.last_seen_at.desc())
                    .limit(1)
                )
            ).scalar_one_or_none()
            if existing is not None:
                existing.count += 1
                existing.last_seen_at = max(existing.last_seen_at, received_at)
                existing.severity = max(existing.severity, event.severity)
                return True
        session.add(
            Event(
                site_id=src.site_id,
                source_id=src.id,
                observed_at=event.observed_at,
                received_at=received_at,
                last_seen_at=received_at,
                count=1,
                aggregated=False,
                category=event.category,
                type=event.type,
                severity=event.severity,
                actor=actor,
                actor_internal=actor_internal,
                target=event.target,
                peer=peer,
                attributes=attributes,
                dedup_key=key,
                config_version=src.config_version,
                raw_ref=raw_ref,
            )
        )
        await session.flush()
        return False

    def _match_indicators(
        self,
        src: SourceRuntime,
        attributes: dict[str, Any],
        actor: str | None,
        actor_internal: bool,
        peer: str | None,
    ) -> None:
        """Mark an event whose outside actor or peer an indicator feed lists (ADR 0040).
        A C2 list reached from inside is a C2 connection. The feeds' own events are
        theirs to mark; the keys below are the core's, never a plugin's."""
        attributes.pop("own_address", None)  # the core's mark, never a plugin's
        if actor is not None and not actor_internal and self.indicators.is_own(src.site_id, actor):
            # the site's own public address (ADR 0057): hairpin traffic or a check made
            # from outside with it; never matched against the lists as an attacker
            attributes["own_address"] = True
            actor_internal = True
        if src.plugin.source_class == "ioc-feed":
            return
        for key in ("ioc_feeds", "ioc_on", "ioc_context", "ioc_listed_at"):
            attributes.pop(key, None)
        if not self.indicators.has_lists(src.site_id):
            return
        # a CDN's or proxy's address reported as the actor is not the visitor (ADR 0070)
        if not actor_internal and not (actor is not None and self.indicators.proxy(actor)):
            found = self.indicators.match(src.site_id, actor)
            if found is not None:
                attributes.update(ioc_match=True, ioc_feeds=list(found.feeds), ioc_on="actor")
                _context(attributes, found)
                return
        if peer is not None and peer != actor:
            found = self.indicators.match(src.site_id, peer)
            if found is not None:
                attributes.update(ioc_match=True, ioc_feeds=list(found.feeds), ioc_on="peer")
                _context(attributes, found)
                if found.c2 and actor_internal:
                    attributes["c2_connection"] = True

    async def _known_exploited(
        self,
        session: AsyncSession,
        src: SourceRuntime,
        target: str | None,
        attributes: dict[str, Any],
    ) -> None:
        """Mark an event whose CVE is a known-exploited vulnerability (a KEV or EUVD match)
        of the inventory item it targets, bound by a declared address or host name. Only
        events naming a CVE cost a query; the keys are the core's, never a plugin's."""
        for key in KNOWN_EXPLOITED_KEYS:
            attributes.pop(key, None)
        cve = attributes.get("cve")
        if target is None or not isinstance(cve, str) or src.plugin.source_class in FEED_CLASSES:
            return
        items: list[Any] = []
        for match in (KevMatch, EuvdMatch):
            rows = await session.execute(
                select(InventoryItem.id, InventoryItem.addresses, InventoryItem.hostnames)
                .join(match, match.inventory_item_id == InventoryItem.id)
                .where(match.site_id == src.site_id, match.cve_id == cve)
            )
            items += rows.all()
        item = vulnerable_item(target, items)
        if item is not None:
            attributes["known_exploited"] = True
            attributes["known_exploited_item"] = item

    async def _aggregate(
        self, session: AsyncSession, src: SourceRuntime, event: EventIn, received_at: datetime
    ) -> None:
        minute = received_at.replace(second=0, microsecond=0)
        key = _hash("aggregate", src.id, event.category, event.type, minute.isoformat())
        actor, ip = _normalize_actor(event.actor)
        row = (
            await session.execute(
                select(Event).where(
                    Event.dedup_key == key,
                    Event.aggregated.is_(True),
                    Event.dismissed_at.is_(None),
                )
            )
        ).scalar_one_or_none()
        if row is None:
            attrs: dict[str, Any] = {
                "sample_actors": [actor] if actor else [],
                "internal_actors": 0,
            }
            if ip is not None and any(ip in net for net in src.networks):
                attrs["internal_actors"] = 1
            session.add(
                Event(
                    site_id=src.site_id,
                    source_id=src.id,
                    observed_at=event.observed_at,
                    received_at=received_at,
                    last_seen_at=received_at,
                    count=1,
                    aggregated=True,
                    category=event.category,
                    type=event.type,
                    severity=event.severity,
                    actor=None,
                    actor_internal=bool(attrs["internal_actors"]),
                    target=event.target,
                    attributes=attrs,
                    dedup_key=key,
                    config_version=src.config_version,
                    raw_ref=None,
                )
            )
            await session.flush()
            return
        row.count += 1
        row.last_seen_at = max(row.last_seen_at, received_at)
        row.severity = max(row.severity, event.severity)
        attrs = dict(row.attributes)  # reassign: JSON columns do not track in-place changes
        sample = list(attrs.get("sample_actors", []))
        if actor and actor not in sample and len(sample) < MAX_SAMPLE_ACTORS:
            sample.append(actor)
        attrs["sample_actors"] = sample
        if ip is not None and any(ip in net for net in src.networks):
            attrs["internal_actors"] = int(attrs.get("internal_actors", 0)) + 1
            row.actor_internal = True
        row.attributes = attrs
