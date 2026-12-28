# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Campaigns: which episodes belong to one story, and why (ADR 0077).

Pure rules, no database: :class:`Linker` is given the facts of each episode and says
which campaign it joins, or which other episodes it may be related to. Written rules, no
learning, no score: every tie is a reason a person can read.

One **strong** reason is enough:

- ``address``: the same address, back within seven days;
- ``decoy``, ``cve``, ``account``: the same decoy credential, the same CVE on the same
  machine, the same account, within a day.

Two **medium** reasons within a day are too: ``network`` (the same /24 or /48) or
``organisation``, ``techniques`` (at least two in common), ``machine``, ``together``
(they began within seconds, as one tool saw it).

What keeps strangers apart:

- **Only what is rare ties.** A trait that several other networks already showed before
  is what the Internet does, not what one actor does. It is measured on what came before,
  so that a campaign that starts today does not make its own marks common.
- **A young memory proves nothing rare:** then every network seen so far counts.
- **No chains.** An episode is compared with the one that began the campaign, not with the
  last that joined; only an address already in it needs no other proof.
- **Research scanners** are tied by their address alone.

One medium reason within a day, or two within seven, is a *suspected* relation: said on
both episodes, and nothing more. ``organisation``, ``machine`` and ``together``
never say it alone: many strangers rent from one provider, everybody reaches the one public
server of a small site, and in a busy hour some strangers arrive in the same second.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from teufelsberg.episodes import happened_at
from teufelsberg.neighbours import network_key

RETURN = timedelta(days=7)
NEAR = timedelta(hours=24)
TOGETHER = timedelta(seconds=5)
MIN_TECHNIQUES = 2
COMMON_NETWORKS = 5  # other networks that showed a trait before: it is not one actor's
BASELINE = timedelta(days=2)  # how much memory before the last day makes a trait's rarity known
CROWD = 50  # networks in all: background, even when it began today
MAX_SUSPECTED = 3
MAX_MEMBERS = 500

STRONG = ("address", "decoy", "cve", "account")
MEDIUM = ("network", "organisation", "techniques", "machine", "together")
# The tactics that say only that someone looked around
LOOKING = frozenset({"reconnaissance", "discovery", "resource-development"})
ACCOUNT_KEYS = ("account_sid_pseudonym", "account_ref", "upn_ref", "username_pseudonym", "user")

Trait = tuple[str, str]
Reason = dict[str, Any]


@dataclass(frozen=True)
class Facts:
    """What the rules read of an episode with an outside actor."""

    id: str  # the episode's first event (``episodes.head_id``)
    actor: str
    start: datetime
    end: datetime
    network: str  # its /24 or /48
    organisation: str | None = None  # a key such as ``as64500``
    organisation_name: str | None = None
    scanner: bool = False
    techniques: frozenset[str] = frozenset()
    machines: frozenset[str] = frozenset()
    cves: frozenset[str] = frozenset()
    accounts: frozenset[str] = frozenset()
    decoys: frozenset[str] = frozenset()
    began: tuple[tuple[str, datetime], ...] = ()  # per source, its first event

    @property
    def crowd(self) -> str:
        """Who counts as one when asking how many showed a trait."""
        return self.organisation or self.network

    def traits(self) -> set[Trait]:
        out: set[Trait] = {("network", self.network)}
        if self.organisation:
            out.add(("organisation", self.organisation))
        out |= {("technique", t) for t in self.techniques}
        out |= {("machine", m) for m in self.machines}
        out |= {("cve", f"{c} {m}") for c in self.cves for m in self.machines}
        out |= {("account", a) for a in self.accounts}
        out |= {("decoy", d) for d in self.decoys}
        return out


def technique_of(event: Mapping[str, Any]) -> str | None:
    """One name for what an event says was tried; None when it only looked around."""
    a = event.get("attributes") or {}
    if a.get("attack_tactic") in LOOKING:
        return None
    for name in ("scenario", "signature_id"):
        if a.get(name) not in (None, ""):
            return f"{name}:{a[name]}"[:200]
    return str(event.get("type") or "")[:200] or None


def facts_of(
    events: Sequence[Mapping[str, Any]],
    head: str,
    *,
    machine: Any = None,
    organisation: Any = None,
    scanner: bool = False,
) -> Facts | None:
    """The facts of an episode from its events; None when its actor has no public
    network. ``machine`` maps a target to its machine's key, ``organisation`` an address
    to who announces it."""
    actor = str(events[0].get("actor") or "")
    net = network_key(actor, lambda _ip: None)
    if net is None or any(e.get("actor_internal") for e in events):
        return None
    org = organisation(actor) if organisation is not None else None
    techniques: set[str] = set()
    machines: set[str] = set()
    cves: set[str] = set()
    accounts: set[str] = set()
    decoys: set[str] = set()
    began: dict[str, datetime] = {}
    for e in events:
        if e.get("expected") or e.get("dismissed"):
            continue
        a = e.get("attributes") or {}
        at = happened_at(e)
        source = str(e.get("source") or "")
        began[source] = min(at, began.get(source, at))
        if (technique := technique_of(e)) is not None:
            techniques.add(technique)
        if e.get("target"):
            machines.add(str(machine(e["target"]) if machine is not None else e["target"]))
        if isinstance(a.get("cve"), str) and a["cve"]:
            cves.add(a["cve"])
        account = next((str(a[k]) for k in ACCOUNT_KEYS if isinstance(a.get(k), str)), None)
        if account:
            (decoys if a.get("decoy_credential") is True else accounts).add(account)
    times = [happened_at(e) for e in events]
    return Facts(
        id=head,
        actor=actor,
        start=min(times),
        end=max(times),
        network=net[1],
        organisation=f"as{org.asn}" if org is not None else None,
        organisation_name=org.label if org is not None else None,
        scanner=scanner,
        techniques=frozenset(techniques),
        machines=frozenset(machines),
        cves=frozenset(cves),
        accounts=frozenset(accounts),
        decoys=frozenset(decoys),
        began=tuple(sorted(began.items())),
    )


@dataclass
class Campaign:
    id: str
    founder: str
    members: set[str] = field(default_factory=set)
    last: datetime | None = None


@dataclass(frozen=True)
class Verdict:
    """What the rules say of one episode. ``campaign`` or ``partner`` (an episode in no
    campaign, to begin one with), or neither."""

    campaign: str | None = None
    partner: str | None = None
    reasons: tuple[Reason, ...] = ()
    suspected: tuple[tuple[str, tuple[Reason, ...]], ...] = ()  # (episode, why)


class Linker:
    """The episodes of one site in the last seven days, and their campaigns."""

    def __init__(self, known_since: datetime | None = None) -> None:
        self.facts: dict[str, Facts] = {}
        self.campaigns: dict[str, Campaign] = {}
        self.campaign_of: dict[str, str] = {}
        self.apart: set[frozenset[str]] = set()  # pairs a person said are not related
        self.known_since = known_since
        self._having: dict[Trait, set[str]] = defaultdict(set)
        self._actors: dict[str, set[str]] = defaultdict(set)

    # -- what is known -------------------------------------------------------------------

    def add(self, facts: Facts) -> None:
        self.drop(facts.id)
        self.facts[facts.id] = facts
        self._actors[facts.actor].add(facts.id)
        for trait in facts.traits():
            self._having[trait].add(facts.id)
        if self.known_since is None or facts.start < self.known_since:
            self.known_since = facts.start
        campaign = self.campaigns.get(self.campaign_of.get(facts.id, ""))
        if campaign is not None:
            campaign.last = max(campaign.last or facts.end, facts.end)

    def drop(self, episode: str) -> None:
        old = self.facts.pop(episode, None)
        if old is None:
            return
        self._actors[old.actor].discard(episode)
        if not self._actors[old.actor]:
            del self._actors[old.actor]
        for trait in old.traits():
            self._having[trait].discard(episode)
            if not self._having[trait]:
                del self._having[trait]

    def join(self, campaign: str, founder: str, episode: str) -> None:
        held = self.campaigns.setdefault(campaign, Campaign(campaign, founder))
        held.members.add(episode)
        self.campaign_of[episode] = campaign
        facts = self.facts.get(episode)
        if facts is not None:
            held.last = max(held.last or facts.end, facts.end)

    # -- the rules -----------------------------------------------------------------------

    def common(self, trait: Trait, at: datetime, within: Collection[str] = ()) -> bool:
        """Whether others showed ``trait`` so often that it names nobody. ``within``: the
        episodes being compared, which do not count against themselves."""
        since = self.known_since
        known = since is not None and at - NEAR - since >= BASELINE
        early: set[str] = set()
        every: set[str] = set()
        for i in self._having.get(trait, ()):
            f = self.facts[i]
            # one organisation's own addresses say how large it is; else who shows it
            who = f.network if trait[0] == "organisation" else f.crowd
            counts = who not in early and (not known or f.start < at - NEAR)
            if (not counts and who in every) or i in within:
                continue
            every.add(who)
            if counts:
                early.add(who)
            if len(early) >= COMMON_NETWORKS or len(every) >= CROWD:
                return True
        return False

    def reasons(
        self, a: Facts, b: Facts, gap: timedelta, within: Collection[str]
    ) -> tuple[list[Reason], list[Reason]]:
        """(strong, medium) reasons why ``a`` and ``b`` may be one story."""
        at = max(a.start, b.start)

        def rare(kind: str, values: Iterable[str]) -> list[str]:
            return sorted(v for v in values if not self.common((kind, v), at, within))

        strong: list[Reason] = []
        medium: list[Reason] = []
        if a.actor == b.actor:
            strong.append({"kind": "address", "values": [a.actor]})
        if a.scanner or b.scanner:
            return strong, []
        if gap <= NEAR:
            if found := rare("decoy", a.decoys & b.decoys):
                strong.append({"kind": "decoy", "count": len(found)})
            on = {f"{c} {m}" for c in a.cves & b.cves for m in a.machines & b.machines}
            if found := rare("cve", on):
                cves = sorted({v.partition(" ")[0] for v in found})
                strong.append({"kind": "cve", "values": cves})
            if a.actor != b.actor and (found := rare("account", a.accounts & b.accounts)):
                strong.append({"kind": "account", "count": len(found)})
        if a.network == b.network:
            medium.append({"kind": "network", "values": [a.network]})
        elif a.organisation is not None and rare(
            "organisation", {a.organisation} & {b.organisation or ""}
        ):
            medium.append(
                {"kind": "organisation", "values": [a.organisation_name or a.organisation]}
            )
        shared = rare("technique", a.techniques & b.techniques)
        if len(shared) >= MIN_TECHNIQUES:
            medium.append({"kind": "techniques", "values": shared[:10]})
        same = a.machines & b.machines
        if (
            rare("machine", same)
            and rare("technique", a.techniques)
            and rare("technique", b.techniques)
        ):
            medium.append({"kind": "machine", "values": rare("machine", same)[:3]})
        if same and a.actor != b.actor:
            began = dict(b.began)
            if any(s in began and abs(t - began[s]) <= TOGETHER for s, t in a.began):
                medium.append({"kind": "together"})
        return strong, medium

    def _related(self, f: Facts) -> set[str]:
        """The episodes, or the ones that began a campaign, worth comparing with ``f``:
        those of its address, and those that share something rare. What is common can
        still tie to a campaign, whose own episodes may be what made it common."""
        found = {self._key(i) for i in self._actors.get(f.actor, ())}
        founders = {c.founder for c in self.campaigns.values()}
        for trait in f.traits():
            ids = self._having.get(trait, set())
            if trait[0] != "network" and self.common(trait, f.start, (f.id,)):
                found |= founders & ids
            else:
                found |= {self._key(i) for i in ids}
        found.discard(f.id)
        return found & self.facts.keys()

    def _key(self, episode: str) -> str:
        """The episode others are compared with: the one that began its campaign."""
        campaign = self.campaigns.get(self.campaign_of.get(episode, ""))
        return campaign.founder if campaign is not None else episode

    def consider(self, episode: str) -> Verdict:
        """What the rules say of an episode in no campaign. The earliest campaign that
        fits wins, so the answer does not depend on what else fits."""
        f = self.facts[episode]
        fits: list[tuple[int, datetime, str, bool, tuple[Reason, ...]]] = []
        suspected: list[tuple[int, timedelta, str, tuple[Reason, ...]]] = []
        mine = self._actors.get(f.actor, set())
        parted = {i for pair in self.apart if episode in pair for i in pair}
        for key in self._related(f):
            campaign = self.campaigns.get(self.campaign_of.get(key, ""))
            core = self.facts[key]
            members = campaign.members if campaign is not None else {key}
            if parted and (key in parted or not parted.isdisjoint(members)):
                continue
            last = (campaign.last if campaign is not None else None) or core.end
            gap = max(f.start - last, core.start - f.end, timedelta(0))
            if gap > RETURN:
                continue
            strong, medium = self.reasons(f, core, gap, members | {episode})
            if not strong and not mine.isdisjoint(members):
                strong = [{"kind": "address", "values": [f.actor]}]
            why = tuple([*strong, *medium])
            full = len(members) >= MAX_MEMBERS
            if not full and (strong or (len(medium) >= 2 and gap <= NEAR)):
                rank = 0 if strong else 1
                # an outcome that is the same whichever is read first
                fits.append((rank, core.start, key, campaign is not None, why))
            elif len(medium) >= 2 or (gap <= NEAR and _tells(medium)):
                suspected.append((-len(medium), gap, key, why))
        fits.sort(key=lambda x: (x[0], not x[3], x[1], x[2]))
        suspected.sort(key=lambda x: (x[0], x[1], x[2]))
        also = [(-9, timedelta(0), key, why) for _r, _s, key, _c, why in fits[1:]]
        told = tuple((key, why) for _n, _g, key, why in [*also, *suspected][:MAX_SUSPECTED])
        if not fits:
            return Verdict(suspected=told)
        _rank, _start, key, in_campaign, why = fits[0]
        if in_campaign:
            return Verdict(campaign=self.campaign_of[key], reasons=why, suspected=told)
        return Verdict(partner=key, reasons=why, suspected=told)


def _tells(medium: Sequence[Reason]) -> bool:
    return any(r["kind"] in ("network", "techniques") for r in medium)
