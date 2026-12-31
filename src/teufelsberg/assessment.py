# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""What a person needs to judge an episode, gathered in one place (ADR 0060, 0071).

The questions a triage asks, answered by code from what seetact already holds: no model
is asked, nothing leaves seetact and nothing is stored. Values are clear, for who reads
the site; accounts stay the pseudonyms and vault tokens they are (ADR 0034). An answer
that is missing says why, because silence is not safety: no list connected is not "on no
list", an empty inventory is not "not affected". One question that fails is reported as
failed and never hides the others.
"""

from __future__ import annotations

import logging
from collections import Counter
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

from sqlalchemy import func, or_, select

from teufelsberg.ai.checks import (
    AliasBook,
    AliasParams,
    CheckContext,
    CveParams,
    asset,
    intel,
    site_exposure,
    vulnerability,
)
from teufelsberg.ai.checks import SiteParams as NoParams
from teufelsberg.ai.episode_input import episode_cves, scenario_facts
from teufelsberg.contacts import contacts, only_contacts
from teufelsberg.db.models import Case, CaseLink, Event, InventoryItem, Source
from teufelsberg.machines import machines_of
from teufelsberg.named_products import named, rules_of
from teufelsberg.neighbours import network_key
from teufelsberg.network_context import organisation_of
from teufelsberg.plugins.registry import available_plugins

if TYPE_CHECKING:
    from teufelsberg.ai.episode_source import Episode
    from teufelsberg.runtime import Runtime

log = logging.getLogger(__name__)

SCHEMA = "teufelsberg.assessment/1"
QUESTIONS = ("seen_before", "lists", "group", "concerns")
AROUND = timedelta(hours=24)  # other addresses are looked for this long before and after
MAX_ROWS = 5000
TOP = 10
MAX_CVES = 5
MAX_TARGETS = 5
MAX_CASES = 5
MAX_PEERS = 20  # addresses a device reached, looked up on the lists


def _aware(at: datetime) -> datetime:
    return at if at.tzinfo else at.replace(tzinfo=UTC)


async def on_lists(
    runtime: Runtime, site_id: str, addresses: Sequence[str], now: datetime
) -> dict[str, Any]:
    """The indicator lists that name these addresses now, and how current the lists are."""
    async with runtime.sessionmaker() as s:
        sources = (
            await s.execute(
                select(Source.config_ref, Source.plugin_type, Source.status).where(
                    Source.site_id == site_id,
                    Source.status.not_in(("retired", "disabled")),
                )
            )
        ).all()
    plugins = available_plugins()
    feeds = {
        str(name): status
        for name, kind, status in sources
        if (cls := plugins.get(kind)) is not None and cls.source_class == "ioc-feed"
    }
    out: dict[str, Any] = {
        "checked": sorted(runtime.ingest.indicators.kinds(site_id)),
        # a list that stopped updating may not know the address yet
        "not_current": sorted(n for n, status in feeds.items() if status != "ok"),
        "listed": [],
        "c2": False,
        "context": [],
    }
    book = AliasBook()
    checks = CheckContext(runtime, site_id, book, now=now)
    for address in addresses:
        alias = book.address(address)
        assert alias is not None
        found = await intel(checks, AliasParams(alias=alias))
        if found.get("listed"):
            out["listed"] += [{**entry, "address": address} for entry in found["lists"]]
            out["c2"] = out["c2"] or bool(found.get("c2"))
            out["context"] += found.get("context", [])
    return out


class _Reader:
    def __init__(self, runtime: Runtime, episode: Episode, now: datetime) -> None:
        self.runtime, self.episode, self.now = runtime, episode, now
        self.site_id = episode.site_id
        self.ids = {str(e["id"]) for e in episode.events}
        self.actor: str | None = episode.events[0].get("actor")
        self.inside = any(e.get("actor_internal") is True for e in episode.events)
        self.first = min(_aware(datetime.fromisoformat(e["received_at"])) for e in episode.events)
        self.last = max(_aware(datetime.fromisoformat(e["last_seen_at"])) for e in episode.events)
        self.book = AliasBook()
        self.checks = CheckContext(runtime, self.site_id, self.book, now=now)
        self.days = runtime.settings_store.retention().events_days

    async def seen_before(self) -> dict[str, Any]:
        """Earlier events of the address, and the cases that held one of its episodes."""
        if not self.actor:
            return {"actor": False}
        async with self.runtime.sessionmaker() as s:
            rows = (
                await s.execute(
                    select(Event.id, Event.type, Event.count, Event.received_at)
                    .where(
                        Event.site_id == self.site_id,
                        Event.actor == self.actor,
                        Event.received_at < self.first,
                        Event.received_at >= self.now - timedelta(days=self.days),
                    )
                    .order_by(Event.received_at)
                    .limit(MAX_ROWS)
                )
            ).all()
            found = (
                await s.execute(
                    select(
                        Case.id, Case.title, Case.state, Case.outcome, Case.reason, Case.created_at
                    )
                    .join(CaseLink, CaseLink.case_id == Case.id)
                    .join(Event, Event.id == CaseLink.ref)
                    .where(
                        Case.site_id == self.site_id,
                        CaseLink.kind == "episode",
                        Event.site_id == self.site_id,
                        Event.actor == self.actor,
                        CaseLink.ref.not_in(sorted(self.ids)),
                    )
                    .distinct()
                    .order_by(Case.created_at.desc())
                    .limit(MAX_CASES)
                )
            ).all()
        earlier = [r for r in rows if r[0] not in self.ids]
        types: Counter[str] = Counter()
        for _id, kind, count, _at in earlier:
            types[kind] += count
        return {
            "actor": True,
            "days": self.days,
            "events": sum(types.values()),
            "types": dict(types.most_common(TOP)),
            "first_at": _aware(earlier[0][3]).isoformat() if earlier else None,
            "last_at": _aware(earlier[-1][3]).isoformat() if earlier else None,
            "cases": [
                {
                    "id": i,
                    "title": title,
                    "state": state,
                    "outcome": outcome,
                    "reason": reason,
                    "created_at": _aware(at).isoformat(),
                }
                for i, title, state, outcome, reason, at in found
            ],
        }

    async def lists(self) -> dict[str, Any]:
        """The indicator lists that name the outside address now: the actor, or the
        addresses a device of the site reached. An inside address is on no list by
        nature, so looking it up would only reassure."""
        looked_up, side = self._outside()
        found = await on_lists(self.runtime, self.site_id, looked_up[:MAX_PEERS], self.now)
        return {
            **found,
            "actor": bool(looked_up),  # there is an outside address to look up
            "side": side,
            "addresses": len(looked_up),
            "not_looked_up": max(0, len(looked_up) - MAX_PEERS),
        }

    def _outside(self) -> tuple[list[str], str]:
        def own(address: str) -> bool:
            return self.runtime.ingest.indicators.is_own(self.site_id, address)

        if self.actor and not self.inside and not own(self.actor):
            return [self.actor], "actor"
        peers = dict.fromkeys(str(e["peer"]) for e in self.episode.events if e.get("peer"))
        return [p for p in peers if p != self.actor and not own(p)], "peer"

    async def group(self) -> dict[str, Any]:
        """Who else did the same in the day before and after, and the patterns."""
        patterns = {
            hit["rule"]: hit["title"] for hits in self.episode.correlations.values() for hit in hits
        }
        types = sorted({str(e["type"]) for e in self.episode.events})[:50]
        targets = sorted({str(e["target"]) for e in self.episode.events if e.get("target")})[:50]
        async with self.runtime.sessionmaker() as s:
            machines = await machines_of(s, self.site_id, targets)
            targets = sorted(machines.all_names(targets))  # one machine, all its names
            same = [Event.type.in_(types), *([Event.target.in_(targets)] if targets else [])]
            rows = (
                await s.execute(
                    select(Event.actor, Event.type, func.sum(Event.count), Event.actor_internal)
                    .where(
                        Event.site_id == self.site_id,
                        Event.actor.is_not(None),
                        Event.actor != (self.actor or ""),
                        Event.received_at >= self.first - AROUND,
                        Event.received_at <= self.last + AROUND,
                        or_(*same),
                    )
                    .group_by(Event.actor, Event.type, Event.actor_internal)
                    .limit(MAX_ROWS)
                )
            ).all()
        did_same: Counter[str] = Counter()
        same_target: set[str] = set()
        inside: set[str] = set()
        for actor, kind, count, internal in rows:
            if kind in types:
                if internal:
                    inside.add(str(actor))
                did_same[str(actor)] += int(count)
            else:
                same_target.add(str(actor))

        def label(address: str) -> str | None:
            org = organisation_of(self.runtime, self.site_id, address)
            return org.label if org is not None else None

        orgs = self.runtime.organisations
        own_network = network_key(self.actor, orgs.organisation if orgs else lambda _ip: None)
        neighbours = [
            a
            for a in did_same
            if own_network is not None
            and network_key(a, orgs.organisation if orgs else lambda _ip: None) == own_network
        ]
        reached = None
        if only_contacts(self.episode.events):
            reached = asdict(
                await contacts(self.runtime, self.site_id, self.first - AROUND, self.last + AROUND)
            )
        return {
            "inside": self.inside,
            "same_kind_inside": len(inside),
            "reached": reached,
            "hours": int(AROUND.total_seconds() // 3600),
            "same_kind": len(did_same),
            "same_target": len(same_target - set(did_same)),
            "same_network": len(neighbours),
            "addresses": [
                {
                    "address": a,
                    "events": n,
                    "network": label(a),
                    "same_network": a in neighbours,
                }
                for a, n in did_same.most_common(TOP)
            ],
            "patterns": [{"rule": r, "title": t} for r, t in sorted(patterns.items())],
        }

    async def concerns(self) -> dict[str, Any]:
        """Whether what was aimed at is known here, and whether it is vulnerable."""
        scenarios = (
            scenario_facts(self.episode.events, self.runtime.scenarios.lookup)
            if self.runtime.scenarios
            else {}
        )
        cves = episode_cves(self.episode.events, scenarios)[:MAX_CVES]
        async with self.runtime.sessionmaker() as s:
            declared = (
                await s.scalars(select(InventoryItem).where(InventoryItem.site_id == self.site_id))
            ).all()
        rules = rules_of(self.episode.events)
        targets = []
        for name in sorted({str(e["target"]) for e in self.episode.events if e.get("target")})[
            :MAX_TARGETS
        ]:
            alias = self.book.address(name)
            # a name that is neither an address nor a host name has no device to look up
            looked_up = alias is not None and alias.rpartition("-")[0] in ("ip", "host")
            held = (
                await asset(self.checks, AliasParams(alias=str(alias)))
                if looked_up
                else {"known": False}
            )
            targets.append({"target": name, **held})
        async with self.runtime.sessionmaker() as s:
            machines = await machines_of(s, self.site_id, [t["target"] for t in targets])
        for t in targets:
            device = machines.get(t["target"])
            t["device"] = device.name if device is not None else None
            t["served_by"] = [a.name for a in machines.behind(t["target"]) if a.name]
        return {
            "products": len(declared),
            # what the rules that matched say, and the declared products they name
            "rules": rules,
            "named": named(rules, declared)[:TOP],
            "cves": [await vulnerability(self.checks, CveParams(cve=c)) for c in cves],
            "targets": targets,
            "exposure": await site_exposure(self.checks, NoParams()),
        }


async def assess(runtime: Runtime, episode: Episode, now: datetime) -> dict[str, Any]:
    """The answers for one episode; a question that failed is ``{"failed": True}``."""
    reader = _Reader(runtime, episode, now)
    asked: dict[str, Callable[[], Awaitable[dict[str, Any]]]] = {
        q: getattr(reader, q) for q in QUESTIONS
    }
    answers: dict[str, Any] = {}
    for question, ask in asked.items():
        try:
            answers[question] = await ask()
        except Exception:
            log.exception("assessment question failed", extra={"question": question})
            answers[question] = {"failed": True}
    return {
        "schema": SCHEMA,
        "episode": episode.id,
        "first_event_id": episode.first_event_id,
        "at": now.isoformat(),
        "actor": reader.actor,
        "answers": answers,
    }
