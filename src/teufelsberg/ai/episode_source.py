# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""One episode (ADR 0037) read from the database for the triage (ADR 0047).

An episode is found from any of its events: back to its first event (the one whose id
names it), then forward while each event follows the previous one of the same actor and
site within 15 minutes. Events without an actor are episodes of their own. Beside the
events come their correlations, the guide of each rule, and the facts of each address:
internal or not, zone and criticality from the inventory, country from GeoIP for
external addresses. And what seetact already knows, as counts (``Context``): the actor's
earlier events, other addresses with the same types, earlier dismissals of these types,
whether an indicator list was there to match, and whether the episode raised the level.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select

from teufelsberg.ai.episode_input import (
    MAX_OTHER_EPISODES,
    MAX_VENDORS,
    CampaignFacts,
    CaseFacts,
    Context,
    Exposure,
    ListedContacts,
    Neighbours,
    OtherEpisode,
    TriageInput,
    build_input,
    episode_cves,
    episode_types,
    intel_state,
    scenario_facts,
)
from teufelsberg.assets import view
from teufelsberg.campaign_facts import campaigns_of, suspected
from teufelsberg.config import normalise_name
from teufelsberg.contacts import contacts, only_contacts
from teufelsberg.db.models import (
    CaseLink,
    EuvdMatch,
    Event,
    InventoryItem,
    KevMatch,
    LevelChange,
    Source,
)
from teufelsberg.episodes import GAP, episode_id, happened
from teufelsberg.events_api import _correlations_by_event, _public, _source_names
from teufelsberg.geoip import Organisation
from teufelsberg.i18n import _
from teufelsberg.machines import machines_of
from teufelsberg.neighbours import OVERLAP, network_key
from teufelsberg.network_context import organisation_of, proxy_of
from teufelsberg.precedents import MAX_COUNT, WAVE, precedents
from teufelsberg.runtime import Runtime

MAX_SPAN = timedelta(days=7)
MAX_SCAN = 5000  # events read on each side of the one asked for
MAX_NEIGHBOUR_ROWS = 2000  # events of other addresses read around the episode (ADR 0070)


@dataclass(frozen=True)
class Episode:
    id: str
    site_id: str
    first_event_id: str
    events: list[dict[str, Any]]  # oldest first, as the events API shows them
    correlations: dict[str, list[dict[str, Any]]]
    facts: dict[str, dict[str, Any]]
    guides: dict[str, str]
    context: Context = field(default_factory=Context)

    def triage_input(self) -> TriageInput:
        return build_input(
            self.events,
            correlations=self.correlations,
            facts=self.facts,
            guides=self.guides,
            context=self.context,
        )


async def _chain(runtime: Runtime, anchor: Event) -> list[Event]:
    """The events of the anchor's episode, oldest first."""
    if not anchor.actor:
        return [anchor]
    same = (Event.site_id == anchor.site_id, Event.actor == anchor.actor)
    async with runtime.sessionmaker() as s:
        before = await s.scalars(
            select(Event)
            .where(
                *same,
                Event.received_at <= anchor.received_at,
                Event.received_at >= anchor.received_at - MAX_SPAN,
            )
            .order_by(Event.received_at.desc(), Event.id.desc())
            .limit(MAX_SCAN)
        )
        after = await s.scalars(
            select(Event)
            .where(
                *same,
                Event.received_at >= anchor.received_at,
                Event.received_at <= anchor.received_at + MAX_SPAN,
            )
            .order_by(Event.received_at, Event.id)
            .limit(MAX_SCAN)
        )
        near = {e.id: e for e in (*before, *after, anchor)}

    def at(event: Event) -> datetime:
        return happened(event.received_at, event.observed_at)

    # by the time they happened, as the lists read them: a late event finds its place
    ordered = sorted(near.values(), key=lambda e: (at(e), e.id))
    here = next(i for i, e in enumerate(ordered) if e.id == anchor.id)
    start = end = here
    while start > 0 and at(ordered[start]) - at(ordered[start - 1]) <= GAP:
        start -= 1
    while end + 1 < len(ordered) and at(ordered[end + 1]) - at(ordered[end]) <= GAP:
        end += 1
    return ordered[start : end + 1]


def _head(chain: Sequence[Event]) -> Event:
    """The event that names the episode: the first to arrive (``episodes.head_id``)."""
    return min(chain, key=lambda e: (e.received_at, e.id))


def _arrived(chain: Sequence[Event]) -> tuple[datetime, datetime]:
    """The first and the last arrival, for what is looked up around the episode."""
    times = [e.received_at for e in chain]
    return min(times), max(times)


def _addresses(events: Sequence[dict[str, Any]]) -> set[str]:
    found: set[str] = set()
    for event in events:
        for name in ("actor", "target", "peer"):
            value = str(event.get(name) or "").strip()
            host = value
            if value.startswith("[") and "]:" in value:
                host = value[1:].partition("]:")[0]
            elif value.count(":") == 1:
                host = value.partition(":")[0]
            for candidate in (value, host):
                try:
                    found.add(ipaddress.ip_address(candidate).compressed)
                    break
                except ValueError:
                    continue
    return found


async def _facts(runtime: Runtime, site_id: str, addresses: set[str]) -> dict[str, dict[str, Any]]:
    names = {v: k for k, v in runtime.site_ids.items()}
    site = next((s for s in runtime.settings.sites if s.name == names.get(site_id)), None)
    networks = [*(site.internal_networks if site else []), *(site.ot_networks if site else [])]
    async with runtime.sessionmaker() as s:
        machines = await machines_of(s, site_id, addresses)
        assets = {a: held for a in addresses if (held := machines.get(a)) is not None}
        items = list(
            (await s.scalars(select(InventoryItem).where(InventoryItem.site_id == site_id))).all()
            if assets
            else []
        )
    facts: dict[str, dict[str, Any]] = {}
    for address in addresses:
        ip = ipaddress.ip_address(address)
        # a public address a person gave a device stays public (ADR 0053)
        if address in assets and (assets[address].ip == address or any(ip in n for n in networks)):
            v = view(assets[address], items, site, names.get(site_id), runtime.oui)
            facts[address] = {
                "internal": True,
                "zone": v["zone"],
                "criticality": v["criticality"],
                "serves_sites": len(assets[address].serves or []),
            }
        elif any(ip in net for net in networks):
            ot = site is not None and any(ip in net for net in site.ot_networks)
            facts[address] = {
                "internal": True,
                "zone": "ot" if ot else "internal",
                "criticality": "critical" if ot else "normal",
            }
        elif runtime.ingest.indicators.is_own(site_id, address):
            facts[address] = {"internal": False, "own_address": True}  # ADR 0057
        else:
            location = runtime.geoip.lookup(address) if runtime.geoip is not None else None
            facts[address] = {"internal": False, "network": await _network(runtime, address)}
            if location is not None:
                facts[address]["country"] = location.country
    return facts


async def _network(runtime: Runtime, address: str) -> dict[str, Any]:
    """Who announces an outside address, whether it is a research scanner or a CDN's
    (ADR 0070): "unknown" where a lookup is off or failed, never a guess."""
    org = runtime.organisations.organisation(address) if runtime.organisations else None
    found = await runtime.scanners.lookup(address) if runtime.scanners else None
    proxies = runtime.proxies
    proxy: Any = "unknown"
    if proxies is not None and proxies.ranges:
        op = proxies.operator_of(address)
        proxy = op.name if op is not None else False
    scanner: Any = "unknown"
    if found is not None and found.state == "scanner" and found.scanner is not None:
        scanner = found.scanner.operator
    elif found is not None and found.state == "none":
        scanner = False
    return {
        "asn": org.asn if org is not None else "unknown",
        "organisation": (org.name or "unknown") if org is not None else "unknown",
        "research_scanner": scanner,
        "proxy": proxy,
    }


async def _context(
    runtime: Runtime, chain: Sequence[Event], public: list[dict[str, Any]]
) -> Context:
    """The counts ``context_from`` computes in memory, from the database: each bounded."""
    first = _head(chain)
    site, actor = first.site_id, first.actor
    start, end = _arrived(chain)
    own = [e.id for e in chain]
    types = episode_types(public)
    async with runtime.sessionmaker() as s:
        before = await precedents(
            s, site, types=types, actor=actor, start=start, end=end, exclude_ids=own
        )
        changes = (
            await s.scalars(
                select(LevelChange)
                .where(
                    LevelChange.site_id == site,
                    LevelChange.at >= start,
                    LevelChange.at <= end + GAP,
                )
                .order_by(LevelChange.seq)
                .limit(MAX_COUNT)
            )
        ).all()
        scenarios = scenario_facts(public, runtime.scenarios.lookup) if runtime.scenarios else {}
        products, vendors, matched = await _inventory(s, site, episode_cves(public, scenarios))
        exposure = await exposure_seen(s, site)
    ids = set(own)
    raised = [
        lc.to_level
        for lc in changes
        if lc.to_level > (lc.from_level or 0)
        and any(c.get("signal") in ids for c in lc.contributions or [])
    ]
    first_seen_days = None
    if before.earlier_events and before.first_seen is not None:
        seen = before.first_seen
        seen = seen if seen.tzinfo else seen.replace(tzinfo=start.tzinfo)
        first_seen_days = (start - seen).days
    return Context(
        earlier_events=before.earlier_events,
        first_seen_days=first_seen_days,
        other_actors=before.other_actors,
        dismissed=before.dismissed,
        intel=intel_state(public, has_lists=runtime.ingest.indicators.has_lists(site)),
        level_raised=bool(raised),
        level_to=max(raised) if raised else None,
        inventory_products=products,
        inventory_vendors=vendors,
        cve_in_inventory={c: True for c in matched},
        lists=runtime.ingest.indicators.kinds(site),
        tools=tuple(
            sorted(
                {src.plugin.source_class for src in runtime.sources.values() if src.site_id == site}
            )
        ),
        exposure=exposure,
        scenarios=scenarios,
        site_domains=tuple(_domains(runtime, site)),
        neighbours=await _neighbours(runtime, chain, public),
        listed_contacts=await _listed_contacts(runtime, chain, public),
        case=await _case_facts(runtime, first),
        campaign=await _campaign_facts(runtime, first),
        maybe_related=await suspected(runtime, site, first.id),
    )


async def _case_facts(runtime: Runtime, first: Event) -> CaseFacts | None:
    """The case, not closed, that holds this episode (ADR 0071): its state and its other
    episodes, as kinds, outcomes and times; None when it is in no case."""
    from teufelsberg import cases
    from teufelsberg.outcome import outcome

    async with runtime.sessionmaker() as s:
        case = await cases.active_case_of(s, first.site_id, first.id)
        if case is None:
            return None
        refs = list(
            await s.scalars(
                select(CaseLink.ref)
                .where(
                    CaseLink.case_id == case.id,
                    CaseLink.kind == cases.EPISODE,
                    CaseLink.ref != first.id,
                )
                .order_by(CaseLink.added_at)
                .limit(MAX_OTHER_EPISODES)
            )
        )
        state, origin, created = case.state, case.origin, case.created_at
    others = []
    for ref in refs:
        head = await episode_head(runtime, ref)
        if head is None:
            continue
        found = {outcome(e.attributes or {}) for e in head.events}
        kind = next(iter(found)) if len(found) == 1 else "mixed"
        other = head.events[0]
        delta = happened(other.received_at, other.observed_at) - happened(
            first.received_at, first.observed_at
        )
        others.append(
            OtherEpisode(
                types=tuple(sorted({e.type for e in head.events})),
                outcome=kind,
                minutes=int(delta.total_seconds() // 60),
            )
        )
    created = created if created.tzinfo else created.replace(tzinfo=UTC)
    hours = int((datetime.now(UTC) - created).total_seconds() // 3600)
    return CaseFacts(state=state, origin=origin, hours_open=hours, others=tuple(others))


async def _campaign_facts(runtime: Runtime, first: Event) -> CampaignFacts | None:
    """The campaign that holds this episode (ADR 0077), as counts, kinds and times."""
    found = await campaigns_of(runtime, first.site_id, [first.id])
    if not found:
        return None
    c = found[0]
    here = happened(first.received_at, first.observed_at)

    def at(value: str) -> datetime:
        return datetime.fromisoformat(value)

    return CampaignFacts(
        episodes=c["episodes"],
        addresses=c["actor_count"],
        machines=len(c["machines"]),
        hours=int((at(c["last_seen_at"]) - at(c["first_seen_at"])).total_seconds() // 3600),
        outcome=c["outcome"],
        why=tuple(c["kinds"]),
        by_person=c["by_person"],
        others=tuple(
            OtherEpisode(
                types=tuple(m["types"]),
                outcome=m["outcome"],
                minutes=int((at(m["first_seen_at"]) - here).total_seconds() // 60),
                same_actor=m["actor"] == first.actor,
            )
            for m in c["members"]
            if m["first_event_id"] != first.id
        ),
    )


def _domains(runtime: Runtime, site_id: str) -> list[str]:
    names = {v: k for k, v in runtime.site_ids.items()}
    try:
        return runtime.settings_store.domains(names[site_id])
    except Exception:  # an unknown site in the store: no domains, never a failed input
        return []


async def exposure_seen(s: Any, site: str, now: datetime | None = None) -> Exposure | None:
    """What the site's exposure checks last read (ADR 0058), merged: None when the site
    has none. Their state holds ports and CVE ids per address digest, never an address."""
    rows = (
        await s.scalars(
            select(Source).where(
                Source.site_id == site,
                Source.plugin_type == "exposure-check",
                Source.status.not_in(("retired", "disabled")),
            )
        )
    ).all()
    if not rows:
        return None
    services: set[str] = set()
    cves: set[str] = set()
    kev: set[str] = set()
    addresses = 0
    last: datetime | None = None
    for row in rows:
        state = (row.plugin_state or {}).get("exposure")
        if not isinstance(state, dict) or not state.get("baseline"):
            continue
        hosts = state.get("hosts")
        if not isinstance(hosts, dict):
            continue
        for host in hosts.values():
            if not isinstance(host, dict):
                continue
            addresses += 1
            services.update(str(p) for p in host.get("p") or [])
            cves.update(str(c) for c in host.get("c") or [])
            kev.update(str(c) for c in host.get("k") or [])
        if row.last_success_at is not None:
            at = row.last_success_at
            at = at if at.tzinfo else at.replace(tzinfo=UTC)
            last = at if last is None or at > last else last
    if not addresses and last is None:
        return Exposure(read=False)
    days = ((now or datetime.now(UTC)) - last).days if last is not None else None
    return Exposure(
        addresses=addresses,
        services=tuple(sorted(services)),
        weaknesses=len(cves),
        kev_listed=len(kev),
        days_ago=days,
    )


async def _inventory(s: Any, site: str, cves: list[str]) -> tuple[int, tuple[str, ...], set[str]]:
    """The site's products, their vendors (normalised, the most common first) and which
    of the episode's CVEs a KEV or EUVD match ties to one of them."""
    products = int(await s.scalar(select(func.count()).where(InventoryItem.site_id == site)) or 0)
    counts: dict[str, int] = {}
    lowered = func.lower(InventoryItem.vendor)
    for vendor, n in (
        await s.execute(
            select(lowered, func.count()).where(InventoryItem.site_id == site).group_by(lowered)
        )
    ).all():
        name = normalise_name(str(vendor))
        counts[name] = counts.get(name, 0) + int(n)
    vendors = tuple(sorted(counts, key=lambda v: (-counts[v], v))[: MAX_VENDORS * 2])
    matched: set[str] = set()
    for match in (KevMatch, EuvdMatch):
        if cves:
            matched |= set(
                (
                    await s.scalars(
                        select(match.cve_id).where(match.site_id == site, match.cve_id.in_(cves))
                    )
                ).all()
            )
    return products, vendors, matched


@dataclass(frozen=True)
class EpisodeHead:
    """An episode named by any of its events, without the context the AI reads."""

    site_id: str
    first_event_id: str
    events: list[Event]


async def episode_head(runtime: Runtime, event_id: str) -> EpisodeHead | None:
    """The episode an event belongs to (ADR 0037), its events oldest first; None when
    there is no such event."""
    async with runtime.sessionmaker() as s:
        anchor = await s.get(Event, event_id)
    if anchor is None:
        return None
    chain = await _chain(runtime, anchor)
    return EpisodeHead(anchor.site_id, _head(chain).id, chain)


async def load_episode(runtime: Runtime, event_id: str) -> Episode | None:
    """The episode an event belongs to, or None when there is no such event."""
    async with runtime.sessionmaker() as s:
        anchor = await s.get(Event, event_id)
    if anchor is None:
        return None
    chain = await _chain(runtime, anchor)
    names = await _source_names(runtime)
    blocking = await runtime.blocking.of(runtime.sessionmaker, [anchor.site_id])
    events = [_public(runtime, e, names, blocking) for e in chain]
    found, _cut = await _correlations_by_event(runtime, {anchor.site_id}, *_arrived(chain))
    ids = {e.id for e in chain}
    correlations = {k: v for k, v in found.items() if k in ids}
    guides: dict[str, str] = {}
    for hits in correlations.values():
        for hit in hits:
            guide = runtime.guides.for_rule(hit["rule"])
            if guide is not None:
                guides[hit["rule"]] = _(guide.title) if guide.shipped else str(guide.title)
    return Episode(
        id=episode_id(_head(chain).id),
        site_id=anchor.site_id,
        first_event_id=_head(chain).id,
        events=events,
        correlations=correlations,
        facts=await _facts(runtime, anchor.site_id, _addresses(events)),
        guides=guides,
        context=await _context(runtime, chain, events),
    )


async def _listed_contacts(
    runtime: Runtime, chain: Sequence[Event], public: list[dict[str, Any]]
) -> ListedContacts | None:
    if not only_contacts(public):
        return None
    _start, end = _arrived(chain)
    found = await contacts(runtime, _head(chain).site_id, end - WAVE, end)
    return ListedContacts(found.devices, found.addresses, found.networks, found.more_networks)


async def _neighbours(
    runtime: Runtime, chain: Sequence[Event], public: list[dict[str, Any]]
) -> Neighbours | None:
    """Other outside addresses of the actor's network that did the same at the same time
    (ADR 0070, point 4): same organisation (else /24 or /48), within 10 minutes of the
    episode, sharing a target or a type. Counts only; the network by name, never a
    prefix."""
    first = _head(chain)
    start, end = _arrived(chain)
    site, actor = first.site_id, first.actor
    if not actor or first.actor_internal or runtime.ingest.indicators.is_own(site, actor):
        return None

    def org(ip: str) -> Organisation | None:
        return organisation_of(runtime, site, ip)

    mine = network_key(actor, org)
    if mine is None:
        return None
    types = set(episode_types(public))
    async with runtime.sessionmaker() as s:
        named = [e.get("target") for e in public]
        targets = (await machines_of(s, site, named)).all_names(named)
        rows = (
            await s.execute(
                select(Event.actor, Event.target, Event.type)
                .where(
                    Event.site_id == site,
                    Event.received_at >= start - OVERLAP,
                    Event.received_at <= end + OVERLAP,
                    Event.actor.is_not(None),
                    Event.actor != actor,
                    Event.actor_internal.is_(False),
                )
                .limit(MAX_NEIGHBOUR_ROWS)
            )
        ).all()
    same_target: set[str] = set()
    same_types: set[str] = set()
    for other, target, kind in rows:
        if not other or proxy_of(runtime, other) or runtime.ingest.indicators.is_own(site, other):
            continue
        if network_key(other, org) != mine:
            continue
        if target in targets:
            same_target.add(other)
        if kind in types:
            same_types.add(other)
    found = same_target | same_types
    return Neighbours(
        count=min(len(found), MAX_COUNT),
        network=mine[1] if mine[0].startswith("as") else "same /24 or /48",
        same_target=min(len(same_target), MAX_COUNT),
        same_types=min(len(same_types), MAX_COUNT),
    )
