# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Campaigns in the database (ADR 0077): reads the events that arrived, asks the rules
(:mod:`teufelsberg.campaigns`), keeps the answers, and records what a person decides.

A link the rules made is never undone by them: an episode does not leave a campaign
because the background changed. A person can take it out, and that stands.

What the rules need of the last seven days is held in memory, one :class:`Linker` for
each site, read again from the events at start. Nothing here reaches the alert level.
"""

from __future__ import annotations

import asyncio
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

import structlog
from sqlalchemy import delete, func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from teufelsberg.campaigns import RETURN, Facts, Linker, Reason, Verdict, facts_of
from teufelsberg.db.models import Campaign, CampaignEpisode, EpisodeRelation, Event, new_id
from teufelsberg.episodes import GAP, MAX_LATE, head_id, runs_of
from teufelsberg.i18n import _, ngettext
from teufelsberg.machines import Machines, key_of, machines_of
from teufelsberg.network_context import organisation_of, proxy_of, scanner_of

if TYPE_CHECKING:
    from teufelsberg.runtime import Runtime

log = structlog.get_logger(__name__)

SWEEP_S = 60.0
OVERLAP = timedelta(minutes=2)  # events are read again this long after they arrived
ACTORS_AT_ONCE = 200
MAX_ACTORS = 5_000
MAX_EVENTS = 20_000  # for one batch of addresses
MAX_RELATED = 3


class CampaignError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


def reason_text(reason: Reason) -> str:
    """Why two episodes are tied, in words."""
    values = ", ".join(str(v) for v in reason.get("values") or [])
    n = int(reason.get("count") or len(reason.get("values") or []) or 1)
    texts = {
        "person": _("what a person said"),
        "address": _("the same address, which came back"),
        "decoy": _("the same decoy credential"),
        "cve": _("the same vulnerability on the same machine ({values})").format(values=values),
        "account": _("the same account"),
        "network": _("the same network ({values})").format(values=values),
        "organisation": _("the same organisation ({values})").format(values=values),
        "techniques": ngettext("{n} technique in common", "{n} techniques in common", n).format(
            n=n
        ),
        "machine": _("the same machine, which few others reach"),
        "together": _("a start within seconds of each other"),
    }
    return texts.get(str(reason.get("kind")), str(reason.get("kind")))


def told(reasons: Iterable[Reason]) -> list[Reason]:
    return [{**r, "text": reason_text(r)} for r in reasons]


@dataclass
class _Site:
    linker: Linker = field(default_factory=Linker)
    cursor: datetime | None = None


class CampaignBook:
    def __init__(self, runtime: Runtime) -> None:
        self.runtime = runtime
        self._sites: dict[str, _Site] = {}
        self._lock = asyncio.Lock()

    def forget(self) -> None:
        """Read everything again: retention deleted, or a person changed the inventory."""
        self._sites.clear()

    # -- reading -------------------------------------------------------------------------

    async def _load(self, s: AsyncSession, site_id: str) -> Linker:
        linker = Linker()
        for c in await s.scalars(
            select(Campaign).where(Campaign.site_id == site_id, Campaign.merged_into.is_(None))
        ):
            linker.join(c.id, c.founder, c.founder)
            linker.campaigns[c.id].last = c.last_seen_at
        for e in await s.scalars(select(CampaignEpisode).where(CampaignEpisode.site_id == site_id)):
            held = linker.campaigns.get(e.campaign_id)
            if held is not None:
                held.members.add(e.ref)
                linker.campaign_of[e.ref] = e.campaign_id
        for r in await s.scalars(
            select(EpisodeRelation).where(
                EpisodeRelation.site_id == site_id, EpisodeRelation.state == "apart"
            )
        ):
            linker.apart.add(frozenset((r.ref, r.other)))
        linker.known_since = await s.scalar(
            select(func.min(Event.received_at)).where(
                Event.site_id == site_id, Event.category.not_in(("self", "correlation"))
            )
        )
        return linker

    async def _actors(self, s: AsyncSession, site_id: str, since: datetime) -> list[str]:
        rows = await s.scalars(
            select(Event.actor)
            .where(
                Event.site_id == site_id,
                Event.received_at >= since,
                Event.actor.is_not(None),
                Event.actor_internal.is_(False),
                Event.category.not_in(("self", "correlation")),
            )
            .group_by(Event.actor)
            .order_by(func.max(Event.received_at).desc())
            .limit(MAX_ACTORS)
        )
        found = [a for a in rows if a]
        indicators = self.runtime.ingest.indicators
        return [
            a
            for a in dict.fromkeys(found)
            if not indicators.is_own(site_id, a) and not proxy_of(self.runtime, a)
        ]

    async def _facts(
        self,
        s: AsyncSession,
        site_id: str,
        actors: Sequence[str],
        since: datetime,
        linker: Linker,
    ) -> list[Facts]:
        rows = list(
            await s.scalars(
                select(Event)
                .where(
                    Event.site_id == site_id,
                    Event.actor.in_(actors),
                    Event.received_at >= since,
                    Event.category.not_in(("self", "correlation")),
                )
                .order_by(Event.received_at.desc())
                .limit(MAX_EVENTS)
            )
        )
        machines = await machines_of(s, site_id, {e.target for e in rows if e.target})
        out = []
        for run in runs_of([_read(e) for e in rows]):
            facts = self._of_run(site_id, run, machines)
            if facts is None:
                continue
            if facts.start - since < GAP:
                # it may have begun before what was read: under the name it already has
                known = [
                    f
                    for f in linker.facts.values()
                    if f.actor == facts.actor and f.start <= facts.start <= f.end + GAP
                ]
                if not known:
                    continue
                facts = replace(facts, id=known[0].id, start=known[0].start)
            out.append(facts)
        return out

    def _of_run(
        self, site_id: str, run: Sequence[Mapping[str, Any]], machines: Machines
    ) -> Facts | None:
        return facts_of(
            run,
            head_id(run),
            machine=lambda t: _machine(machines, t),
            organisation=lambda a: organisation_of(self.runtime, site_id, a),
        )

    async def _founders(
        self, s: AsyncSession, site_id: str, linker: Linker, since: datetime
    ) -> None:
        """The episodes that began the campaigns still going, when they are older than what
        is read: new episodes are compared with them."""
        for campaign in linker.campaigns.values():
            if campaign.last is None or campaign.last < since:
                continue
            first = await s.get(Event, campaign.founder)
            if first is None or first.received_at >= since + GAP:
                continue
            rows = list(
                await s.scalars(
                    select(Event)
                    .where(
                        Event.site_id == site_id,
                        Event.actor == first.actor,
                        Event.received_at >= first.received_at,
                        Event.received_at <= first.received_at + MAX_LATE,
                    )
                    .order_by(Event.received_at)
                    .limit(1000)
                )
            )
            machines = await machines_of(s, site_id, {e.target for e in rows if e.target})
            for run in runs_of([_read(e) for e in rows]):
                if any(e["id"] == first.id for e in run):
                    facts = self._of_run(site_id, run, machines)
                    if facts is not None:
                        linker.add(replace(facts, id=first.id))

    # -- the sweep -----------------------------------------------------------------------

    async def sweep(self, now: datetime | None = None) -> None:
        now = now or datetime.now(UTC)
        for site_id in list(self.runtime.site_ids.values()):
            async with self._lock:
                await self._site(site_id, now)

    async def _site(self, site_id: str, now: datetime) -> None:
        held = self._sites.get(site_id)
        horizon = now - RETURN - MAX_LATE
        async with self.runtime.sessionmaker() as s:
            if held is None:
                held = _Site(await self._load(s, site_id))
                await self._founders(s, site_id, held.linker, horizon)
            since = horizon if held.cursor is None else held.cursor - OVERLAP
            actors = await self._actors(s, site_id, since)
            changed: list[Facts] = []
            for i in range(0, len(actors), ACTORS_AT_ONCE):
                part = actors[i : i + ACTORS_AT_ONCE]
                for facts in await self._facts(s, site_id, part, horizon, held.linker):
                    old = held.linker.facts.get(facts.id)
                    if old is not None and replace(facts, scanner=old.scanner) == old:
                        continue
                    held.linker.add(replace(facts, scanner=old.scanner if old else False))
                    changed.append(facts)
        answers: list[tuple[Facts, Verdict]] = []
        new: dict[str, str] = {}  # campaign → founder, begun in this sweep
        for facts in sorted(changed, key=lambda f: (f.start, f.id)):
            if facts.id in held.linker.campaign_of:
                continue
            verdict = await self._verdict(site_id, held.linker, facts.id)
            if verdict.partner is not None:
                pair = sorted(
                    (held.linker.facts[facts.id], held.linker.facts[verdict.partner]),
                    key=lambda f: (f.start, f.id),
                )
                campaign, founder = new_id(), pair[0].id
                new[campaign] = founder
                for f in pair:
                    held.linker.join(campaign, founder, f.id)
            elif verdict.campaign is not None:
                held.linker.join(
                    verdict.campaign,
                    held.linker.campaigns[verdict.campaign].founder,
                    facts.id,
                )
            answers.append((facts, verdict))
        await self._keep(site_id, held.linker, changed, answers, new, now)
        for episode in [f.id for f in held.linker.facts.values() if f.end < now - RETURN]:
            if episode not in {c.founder for c in held.linker.campaigns.values()}:
                held.linker.drop(episode)
        held.cursor = now
        self._sites[site_id] = held

    async def _verdict(self, site_id: str, linker: Linker, episode: str) -> Verdict:
        """The rules' answer, once it is known whether the addresses it is about to tie
        are research scanners: their names are looked up only then."""
        verdict = linker.consider(episode)
        core = verdict.partner or (
            linker.campaigns[verdict.campaign].founder if verdict.campaign else None
        )
        if core is None or linker.facts[core].actor == linker.facts[episode].actor:
            return verdict
        found = False
        for i in (episode, core):
            facts = linker.facts[i]
            answer = await scanner_of(self.runtime, site_id, facts.actor)
            if not facts.scanner and answer.scanner is not None:
                linker.add(replace(facts, scanner=True))
                found = True
        return linker.consider(episode) if found else verdict

    async def _keep(
        self,
        site_id: str,
        linker: Linker,
        changed: Sequence[Facts],
        answers: Sequence[tuple[Facts, Verdict]],
        new: dict[str, str],
        now: datetime,
    ) -> None:
        touched = {c for f in changed if (c := linker.campaign_of.get(f.id)) is not None}
        if not touched and not any(v.suspected for _f, v in answers):
            return
        async with self.runtime.sessionmaker.begin() as s:
            for campaign, founder in new.items():
                f = linker.facts[founder]
                s.add(
                    Campaign(
                        id=campaign,
                        site_id=site_id,
                        founder=founder,
                        first_seen_at=f.start,
                        last_seen_at=f.end,
                        created_at=now,
                    )
                )
            await s.flush()
            for facts, verdict in answers:
                joined = linker.campaign_of.get(facts.id)
                refs = [r for r in (facts.id, verdict.partner) if r is not None]
                if joined is not None and (verdict.campaign or verdict.partner):
                    for ref in refs:
                        # the one that began it has no reason of its own
                        why = [] if ref == new.get(joined) else list(verdict.reasons)
                        s.add(
                            CampaignEpisode(
                                ref=ref,
                                campaign_id=joined,
                                site_id=site_id,
                                reasons=why,
                                added_at=now,
                            )
                        )
                    await _settle(s, linker.campaigns[joined].members, refs)
                await _suspect(s, site_id, linker, facts.id, verdict, now)
            for campaign in touched:
                spans = [
                    linker.facts[m]
                    for m in linker.campaigns[campaign].members & linker.facts.keys()
                ]
                row = await s.get(Campaign, campaign)
                if row is not None and spans:
                    row.first_seen_at = min(row.first_seen_at, *(f.start for f in spans))
                    row.last_seen_at = max(row.last_seen_at, *(f.end for f in spans))

    # -- what a person decides -----------------------------------------------------------

    async def same(self, site_id: str, a: str, b: str, by: str) -> str:
        """Two episodes are one story: one campaign from now on. Returns its id."""
        if a == b:
            raise CampaignError(422, "an episode is not related to itself")
        now = datetime.now(UTC)
        async with self._lock:
            async with self.runtime.sessionmaker.begin() as s:
                held = {
                    e.ref: e.campaign_id
                    for e in await s.scalars(
                        select(CampaignEpisode).where(CampaignEpisode.ref.in_((a, b)))
                    )
                }
                times = {
                    i: at
                    for i, at in (
                        await s.execute(
                            select(Event.id, Event.received_at).where(Event.id.in_((a, b)))
                        )
                    ).all()
                }
                if len(times) < 2:
                    raise CampaignError(404, "no such episode")
                if len(held) == 2 and held[a] == held[b]:
                    return held[a]
                if len(held) == 2:
                    rows = {
                        c.id: c
                        for c in await s.scalars(
                            select(Campaign).where(Campaign.id.in_(held.values()))
                        )
                    }
                    kept, gone = sorted(rows.values(), key=lambda c: (c.first_seen_at, c.id))
                    await s.execute(
                        update(CampaignEpisode)
                        .where(CampaignEpisode.campaign_id == gone.id)
                        .values(campaign_id=kept.id)
                    )
                    await s.execute(
                        update(Campaign)
                        .where(Campaign.merged_into == gone.id)
                        .values(merged_into=kept.id)
                    )
                    gone.merged_into = kept.id
                    kept.last_seen_at = max(kept.last_seen_at, gone.last_seen_at)
                    campaign = kept.id
                else:
                    first = min((a, b), key=lambda i: (times[i], i))
                    campaign = next(iter(held.values()), "")
                    if not campaign:
                        campaign = new_id()
                        s.add(
                            Campaign(
                                id=campaign,
                                site_id=site_id,
                                founder=first,
                                first_seen_at=times[first],
                                last_seen_at=max(times.values()),
                                created_at=now,
                                created_by=by,
                            )
                        )
                        await s.flush()
                    for ref in (a, b):
                        if ref not in held:
                            s.add(
                                CampaignEpisode(
                                    ref=ref,
                                    campaign_id=campaign,
                                    site_id=site_id,
                                    reasons=[{"kind": "person"}],
                                    added_at=now,
                                    added_by=by,
                                )
                            )
                members = set(
                    await s.scalars(
                        select(CampaignEpisode.ref).where(CampaignEpisode.campaign_id == campaign)
                    )
                )
                await _settle(s, members | {a, b}, (a, b), apart=True)
            self._sites.pop(site_id, None)
        return campaign

    async def not_related(self, site_id: str, a: str, b: str, by: str) -> None:
        """Two episodes have nothing to do with each other: never said again."""
        async with self._lock:
            async with self.runtime.sessionmaker.begin() as s:
                held = list(
                    await s.scalars(
                        select(CampaignEpisode.campaign_id).where(CampaignEpisode.ref.in_((a, b)))
                    )
                )
                if len(held) == 2 and held[0] == held[1]:
                    raise CampaignError(409, "both are in one campaign: take one out of it")
                await _set_apart(s, site_id, a, b, by)
            self._sites.pop(site_id, None)

    async def take_out(self, campaign_id: str, episode: str, by: str) -> bool:
        """An episode does not belong: out, and the rules do not put it back. Returns
        whether a campaign is left; one episode alone is not one."""
        async with self._lock:
            async with self.runtime.sessionmaker.begin() as s:
                row = await s.get(Campaign, campaign_id)
                member = await s.get(CampaignEpisode, episode)
                if row is None or member is None or member.campaign_id != campaign_id:
                    raise CampaignError(404, "not in this campaign")
                await s.delete(member)
                await s.flush()
                rest = await _in_order(s, campaign_id)
                for other in {row.founder, *rest[:20]} - {episode}:
                    await _set_apart(s, row.site_id, episode, other, by)
                left = await _refound(s, row, rest)
            self._sites.pop(row.site_id, None)
        return left


async def _in_order(s: AsyncSession, campaign_id: str) -> list[str]:
    return list(
        await s.scalars(
            select(CampaignEpisode.ref)
            .join(Event, Event.id == CampaignEpisode.ref)
            .where(CampaignEpisode.campaign_id == campaign_id)
            .order_by(Event.received_at, Event.id)
        )
    )


async def _refound(s: AsyncSession, row: Campaign, rest: Sequence[str]) -> bool:
    """After episodes left: the earliest that is left becomes the one others are compared
    with. A campaign of one episode, or none, goes."""
    if len(rest) >= 2:
        if row.founder not in rest:
            row.founder = rest[0]
        return True
    await s.execute(delete(CampaignEpisode).where(CampaignEpisode.campaign_id == row.id))
    await s.execute(
        delete(Campaign).where(or_(Campaign.id == row.id, Campaign.merged_into == row.id))
    )
    return False


async def _settle(
    s: AsyncSession, members: Collection[str], refs: Collection[str], apart: bool = False
) -> None:
    """Episodes of one campaign are no longer suspected of being related; what a person
    set apart goes only when a person joins them."""
    states = ("suspected", "apart") if apart else ("suspected",)
    for ref in refs:
        others = sorted(members)
        for i in range(0, len(others), 400):
            part = others[i : i + 400]
            await s.execute(
                delete(EpisodeRelation).where(
                    EpisodeRelation.state.in_(states),
                    or_(
                        (EpisodeRelation.ref == ref) & EpisodeRelation.other.in_(part),
                        (EpisodeRelation.other == ref) & EpisodeRelation.ref.in_(part),
                    ),
                )
            )


async def _suspect(
    s: AsyncSession,
    site_id: str,
    linker: Linker,
    episode: str,
    verdict: Verdict,
    now: datetime,
) -> None:
    mine = linker.campaign_of.get(episode)
    for other, why in verdict.suspected:
        if mine is not None and linker.campaign_of.get(other) == mine:
            continue
        pair = tuple(sorted((episode, other)))
        known = await s.scalar(
            select(EpisodeRelation.id).where(
                EpisodeRelation.ref == pair[0], EpisodeRelation.other == pair[1]
            )
        )
        if known is None:
            s.add(
                EpisodeRelation(
                    site_id=site_id,
                    ref=pair[0],
                    other=pair[1],
                    state="suspected",
                    reasons=list(why),
                    created_at=now,
                )
            )
            await s.flush()


async def _set_apart(s: AsyncSession, site_id: str, a: str, b: str, by: str) -> None:
    pair = tuple(sorted((a, b)))
    row = await s.scalar(
        select(EpisodeRelation).where(
            EpisodeRelation.ref == pair[0], EpisodeRelation.other == pair[1]
        )
    )
    if row is None:
        row = EpisodeRelation(site_id=site_id, ref=pair[0], other=pair[1], reasons=[])
        s.add(row)
    row.state, row.decided_by = "apart", by
    await s.flush()


async def purge(s: AsyncSession, ids: Sequence[str], site_id: str) -> None:
    """With the events retention deletes: their episodes leave the campaigns."""
    touched: set[str] = set()
    for i in range(0, len(ids), 500):
        part = list(ids[i : i + 500])
        touched |= set(
            await s.scalars(
                select(CampaignEpisode.campaign_id).where(CampaignEpisode.ref.in_(part))
            )
        )
        await s.execute(delete(CampaignEpisode).where(CampaignEpisode.ref.in_(part)))
        await s.execute(
            delete(EpisodeRelation).where(
                or_(EpisodeRelation.ref.in_(part), EpisodeRelation.other.in_(part))
            )
        )
    for campaign_id in sorted(touched):
        row = await s.get(Campaign, campaign_id)
        if row is not None and row.site_id == site_id:
            await _refound(s, row, await _in_order(s, campaign_id))


def _machine(machines: Machines, target: str) -> str:
    device = machines.get(target)
    return device.id if device is not None and device.name else key_of(target)


def _read(e: Event) -> dict[str, Any]:
    return {
        "id": e.id,
        "source": e.source_id,
        "observed_at": e.observed_at.isoformat(),
        "received_at": e.received_at.isoformat(),
        "type": e.type,
        "actor": e.actor,
        "actor_internal": e.actor_internal,
        "target": e.target,
        "attributes": e.attributes or {},
        "expected": e.expected_by is not None,
        "dismissed": e.dismissed_at is not None,
    }


# -- what the API and the pages read ------------------------------------------------------


async def places_of(
    s: AsyncSession, refs: Sequence[str]
) -> tuple[dict[str, dict[str, Any]], dict[str, list[dict[str, Any]]]]:
    """For episodes: the campaign each is in and why, and what each may be related to."""
    refs = [r for r in dict.fromkeys(refs) if r]
    campaigns: dict[str, dict[str, Any]] = {}
    related: dict[str, list[dict[str, Any]]] = {}
    for i in range(0, len(refs), 400):
        part = refs[i : i + 400]
        sizes: dict[str, int] = dict(
            (
                await s.execute(
                    select(CampaignEpisode.campaign_id, func.count())
                    .where(
                        CampaignEpisode.campaign_id.in_(
                            select(CampaignEpisode.campaign_id).where(CampaignEpisode.ref.in_(part))
                        )
                    )
                    .group_by(CampaignEpisode.campaign_id)
                )
            ).all()
        )
        for e in await s.scalars(select(CampaignEpisode).where(CampaignEpisode.ref.in_(part))):
            campaigns[e.ref] = {
                "id": e.campaign_id,
                "episodes": sizes.get(e.campaign_id, 1),
                "why": told(e.reasons or []),
            }
        mine = set(part)
        for r in await s.scalars(
            select(EpisodeRelation)
            .where(
                EpisodeRelation.state == "suspected",
                or_(EpisodeRelation.ref.in_(part), EpisodeRelation.other.in_(part)),
            )
            .order_by(EpisodeRelation.created_at.desc())
        ):
            for one, other in ((r.ref, r.other), (r.other, r.ref)):
                if one in mine:
                    related.setdefault(one, []).append(
                        {"episode": other, "why": told(r.reasons or [])}
                    )
    for rows in related.values():
        rows.sort(key=lambda x: -len(x["why"]))
        del rows[MAX_RELATED:]
    return campaigns, related
