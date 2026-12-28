# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The checks an AI investigation may ask for (ADR 0060, point 3).

A closed catalogue of read-only queries on what seetact already holds for one site.
The model names a check and gives its parameters: aliases from the investigation
(``ip-1``, ``host-2``, ``account-1``) and closed values, never free text. The result
speaks in the same aliases. An address, host or account that the investigation has not
met yet gets the next alias, so no clear value is ever returned.

Every check:
- reads only the site it was asked for;
- reads no further back than event retention keeps, and says how many days it covered;
- is bounded in rows read and in the size of its result.

A request the catalogue does not allow (an unknown check or alias, an alias of the
wrong kind, a parameter out of range) gives an error result with a snake_case code,
which the model sees and which counts towards the investigation's limits.
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections import Counter
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Annotated, Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import or_, select

from teufelsberg.ai.episode_input import (
    ACCOUNT_NAMES,
    ACCOUNT_SUFFIXES,
    SITE_EXPOSURE,
    _exposure,
    _ioc_context,
    _split,
)
from teufelsberg.ai.episode_source import exposure_seen
from teufelsberg.assets import view
from teufelsberg.db.models import (
    Asset,
    EpssScore,
    EuvdMatch,
    Event,
    InventoryItem,
    IocIndicator,
    KevMatch,
    Source,
)
from teufelsberg.display_data import short_type
from teufelsberg.events_api import _correlations_by_event
from teufelsberg.geoip import Organisation
from teufelsberg.hosts import recognised
from teufelsberg.machines import machines_of
from teufelsberg.neighbours import network_key

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

    from teufelsberg.config import RetentionSettings, Settings
    from teufelsberg.engine.correlation.rules import Rule
    from teufelsberg.ingest.indicators import IndicatorIndex

MAX_ROWS = 5000  # events read by one check
MAX_RESULT_BYTES = 4000  # a result as sent, JSON
TOP = 10  # entries of a ranking
MAX_DAYS = 90
MAX_ACCOUNT_DAYS = 30
MAX_HOURS = 72
MAX_CHECKS_PER_ROUND = 4

ALIAS = r"^(?:ip|host|account|other)-[1-9][0-9]{0,3}$"
CVE = r"^CVE-[0-9]{4}-[0-9]{4,7}$"

Alias = Annotated[str, Field(pattern=ALIAS)]


class CheckError(Exception):
    """A request the catalogue does not allow; ``code`` is what the model sees."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


# --- aliases ----------------------------------------------------------------------------


@dataclass
class AliasBook:
    """The investigation's aliases: those of the triage input, then new ones as checks
    meet new values. Clear values stay in memory, as for the triage."""

    clear: dict[str, str] = field(default_factory=dict)  # alias -> clear value
    _by_value: dict[tuple[str, str], str] = field(default_factory=dict)
    _counts: dict[str, int] = field(default_factory=dict)

    @classmethod
    def of(cls, aliases: Mapping[str, str]) -> AliasBook:
        book = cls()
        for alias, value in aliases.items():
            kind, _sep, number = alias.rpartition("-")
            if not number.isdigit():
                continue
            book.clear[alias] = value
            book._by_value[(kind, value)] = alias
            book._counts[kind] = max(book._counts.get(kind, 0), int(number))
        return book

    def value(self, alias: str, kinds: tuple[str, ...]) -> tuple[str, str]:
        """(kind, clear value) of an alias the investigation knows, of one of ``kinds``."""
        if alias not in self.clear:
            raise CheckError("unknown_alias")
        kind = alias.rpartition("-")[0]
        if kind not in kinds:
            raise CheckError("wrong_alias_kind")
        return kind, self.clear[alias]

    def alias(self, kind: str, value: str) -> str:
        key = (kind, value)
        if key not in self._by_value:
            self._counts[kind] = self._counts.get(kind, 0) + 1
            alias = f"{kind}-{self._counts[kind]}"
            self._by_value[key] = alias
            self.clear[alias] = value
        return self._by_value[key]

    def address(self, value: str | None) -> str | None:
        """The alias of an address field's value, without its port; None for none."""
        if not value:
            return None
        kind, canonical, _port = _split(str(value))
        return self.alias(kind, canonical)


class _Indicators(Protocol):
    @property
    def indicators(self) -> IndicatorIndex: ...


class _Rules(Protocol):
    @property
    def rules(self) -> list[Rule]: ...


class _Retention(Protocol):
    def retention(self) -> RetentionSettings: ...
    def domains(self, site: str) -> list[str]: ...


class CheckSource(Protocol):
    """What the checks read: the product's ``Runtime``, or the scenario world of
    ``seetact ai eval --role investigation`` (``teufelsberg.ai.eval_world``)."""

    @property
    def sessionmaker(self) -> async_sessionmaker[AsyncSession]: ...
    @property
    def site_ids(self) -> Mapping[str, str]: ...
    @property
    def settings(self) -> Settings: ...
    @property
    def ingest(self) -> _Indicators: ...
    @property
    def engine_service(self) -> _Rules | None: ...
    @property
    def settings_store(self) -> _Retention: ...


@dataclass
class CheckContext:
    runtime: CheckSource
    site_id: str
    aliases: AliasBook
    now: datetime = field(default_factory=lambda: datetime.now(UTC))

    def window(self, days: float) -> tuple[datetime, int]:
        """The start of a window of ``days`` days, cut at event retention, and the
        whole days it covers."""
        kept = self.runtime.settings_store.retention().events_days
        span = min(days, kept)
        return self.now - timedelta(days=span), int(span)


# --- parameters -------------------------------------------------------------------------


class _Params(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class HistoryParams(_Params):
    alias: Alias
    days: int = Field(default=30, ge=1, le=MAX_DAYS)


class AccountParams(_Params):
    alias: Alias
    days: int = Field(default=7, ge=1, le=MAX_ACCOUNT_DAYS)


class AliasParams(_Params):
    alias: Alias


class CorrelationParams(_Params):
    alias: Alias
    days: int = Field(default=7, ge=1, le=30)


class RelatedParams(_Params):
    alias: Alias
    hours: int = Field(default=24, ge=1, le=MAX_HOURS)


class SiteParams(_Params):
    """No parameter: the check is about the site itself."""


class CveParams(_Params):
    cve: Annotated[str, Field(pattern=CVE)]


# --- helpers ----------------------------------------------------------------------------


def _day(at: datetime) -> str:
    return at.date().isoformat()


def _top(counter: Counter[str], n: int = TOP) -> dict[str, int]:
    return dict(sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))[:n])


def _named(ctx: CheckContext, counts: Counter[str], n: int = TOP) -> dict[str, int]:
    """The ``n`` most frequent addresses, by alias; only they get one, so the alias table
    does not grow with every address a long history met."""
    return {
        alias: count
        for value, count in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:n]
        if (alias := ctx.aliases.address(value)) is not None
    }


def _canonical(value: str | None) -> str | None:
    if not value:
        return None
    return _split(str(value))[1]


def _target_matches(column: Any, value: str) -> Any:
    """The target field holds the value alone or with a port."""
    return or_(column == value, column.startswith(value + ":", autoescape=True))


def _same_address(stored: str | None, value: str) -> bool:
    if not stored:
        return False
    _kind, canonical, _port = _split(stored)
    return canonical == value


async def _events(ctx: CheckContext, *conditions: Any, since: datetime) -> list[Event]:
    async with ctx.runtime.sessionmaker() as s:
        rows = (
            await s.scalars(
                select(Event)
                .where(Event.site_id == ctx.site_id, Event.received_at >= since, *conditions)
                .order_by(Event.received_at.desc(), Event.id.desc())
                .limit(MAX_ROWS + 1)
            )
        ).all()
    return list(rows)


def _summary(events: list[Event], covered: int) -> dict[str, Any]:
    """What a history says in counts: occurrences, days active, by type, dismissals."""
    cut = len(events) > MAX_ROWS
    events = events[:MAX_ROWS]
    types: Counter[str] = Counter()
    dismissed: Counter[str] = Counter()
    days: set[str] = set()
    expected = 0
    for e in events:
        types[short_type(e.type)] += e.count
        days.add(_day(e.received_at))
        if e.dismissed_at is not None:
            dismissed[e.dismissed_category or "other"] += e.count
        if e.expected_by is not None:
            expected += e.count
    out: dict[str, Any] = {
        "covers_days": covered,
        "events": sum(e.count for e in events),
        "active_days": len(days),
        "by_type": _top(types),
    }
    if events:
        out["first_seen"] = _day(events[-1].received_at)
        out["last_seen"] = _day(events[0].received_at)
    if dismissed:
        out["dismissed"] = _top(dismissed)
    if expected:
        out["expected"] = expected
    if cut:
        out["truncated"] = True
    return out


# --- roles: which checks fit which entity ---------------------

Role = Literal[
    "external_address",
    "internal_address",
    "site_address",
    "site_domain",
    "host",
    "account",
    "other",
]
ACTORS = frozenset({"external_address", "internal_address"})
ADDRESSES = frozenset({"external_address", "internal_address", "site_address"})
RECEIVERS = frozenset({"internal_address", "site_address", "site_domain", "host"})


async def role_of(ctx: CheckContext, alias: str) -> Role:
    """What an alias stands for on this site: an external, internal or own public
    address, one of the site's domains, another host, an account."""
    if alias not in ctx.aliases.clear:
        raise CheckError("unknown_alias")
    kind = alias.rpartition("-")[0]
    value = ctx.aliases.clear[alias]
    if kind == "account":
        return "account"
    if kind == "host":
        names = {v: k for k, v in ctx.runtime.site_ids.items()}
        try:
            domains = ctx.runtime.settings_store.domains(names[ctx.site_id])
        except Exception:  # no domains known: an ordinary host
            domains = []
        return "site_domain" if recognised(value, domains, ()) else "host"
    if kind != "ip":
        return "other"
    if ctx.runtime.ingest.indicators.is_own(ctx.site_id, value):
        return "site_address"
    names = {v: k for k, v in ctx.runtime.site_ids.items()}
    site = next((s for s in ctx.runtime.settings.sites if s.name == names.get(ctx.site_id)), None)
    ip = ipaddress.ip_address(value)
    if site is not None and any(ip in net for net in (*site.internal_networks, *site.ot_networks)):
        return "internal_address"
    async with ctx.runtime.sessionmaker() as s:
        known = await s.scalar(
            select(Asset.id).where(Asset.site_id == ctx.site_id, Asset.ip == value).limit(1)
        )
    return "internal_address" if known is not None else "external_address"


# --- the checks -------------------------------------------------------------------------


async def actor_history(ctx: CheckContext, p: HistoryParams) -> dict[str, Any]:
    """The events an address caused on the site."""
    _kind, value = ctx.aliases.value(p.alias, ("ip",))
    since, covered = ctx.window(p.days)
    events = await _events(ctx, Event.actor == value, since=since)
    out = _summary(events, covered)
    targets: Counter[str] = Counter()
    for e in events[:MAX_ROWS]:
        alias = ctx.aliases.address(e.target)
        if alias is not None:
            targets[alias] += e.count
    if targets:
        out["by_target"] = _top(targets)
    return out


async def target_history(ctx: CheckContext, p: HistoryParams) -> dict[str, Any]:
    """The events aimed at an internal address or host of the site."""
    _kind, value = ctx.aliases.value(p.alias, ("ip", "host"))
    since, covered = ctx.window(p.days)
    events = await _events(ctx, _target_matches(Event.target, value), since=since)
    out = _summary(events, covered)
    actors: Counter[str] = Counter()
    for e in events[:MAX_ROWS]:
        actor = _canonical(e.actor)
        if actor is not None:
            actors[actor] += e.count
    out["actors"] = len(actors)
    if actors:
        out["by_actor"] = _named(ctx, actors)
    if len(actors) > TOP:
        out["other_actors"] = len(actors) - TOP
    return out


def _accounts(attributes: Mapping[str, Any]) -> set[str]:
    return {
        str(v)
        for k, v in attributes.items()
        if (k in ACCOUNT_NAMES or k.endswith(ACCOUNT_SUFFIXES)) and v not in (None, "")
    }


async def account_activity(ctx: CheckContext, p: AccountParams) -> dict[str, Any]:
    """Authentication events that name an account (its pseudonym or vault token, as the
    triage saw it): outcomes, by day and by source address."""
    _kind, value = ctx.aliases.value(p.alias, ("account",))
    since, covered = ctx.window(p.days)
    events = await _events(ctx, Event.category == "authentication", since=since)
    cut = len(events) > MAX_ROWS
    mine = [e for e in events[:MAX_ROWS] if value in _accounts(e.attributes or {})]
    outcomes: Counter[str] = Counter()
    days: Counter[str] = Counter()
    sources: Counter[str] = Counter()
    for e in mine:
        outcome = (e.attributes or {}).get("outcome")
        outcomes[outcome if outcome in ("success", "failure") else "other"] += e.count
        days[_day(e.received_at)] += e.count
        source = _canonical(e.actor)
        if source is not None:
            sources[source] += e.count
    out: dict[str, Any] = {
        "covers_days": covered,
        "events": sum(e.count for e in mine),
        "by_outcome": _top(outcomes),
        "by_day": dict(sorted(days.items())[-TOP:]),
        "by_source_address": _named(ctx, sources),
    }
    if cut:
        out["truncated"] = True
    return out


async def asset(ctx: CheckContext, p: AliasParams) -> dict[str, Any]:
    """The device behind an internal address or host name: zone, criticality, how it is
    known and the products it runs, with the catalogue matches of each."""
    kind, value = ctx.aliases.value(p.alias, ("ip", "host"))
    out: dict[str, Any] = {}
    if await role_of(ctx, p.alias) == "site_domain":
        # one of the site's own domains: what the site serves, and the device it is
        # reached on when a person said so (ADR 0053)
        out = {"site_domain": True}
        async with ctx.runtime.sessionmaker() as s:
            seen = await exposure_seen(s, ctx.site_id, ctx.now)
        if seen is not None and seen.read:
            out["site_services"] = _exposure(seen).get("services", [])
        async with ctx.runtime.sessionmaker() as s:
            if (await machines_of(s, ctx.site_id)).get(value) is None:
                return out
    names = {v: k for k, v in ctx.runtime.site_ids.items()}
    site = next((s for s in ctx.runtime.settings.sites if s.name == names.get(ctx.site_id)), None)
    column = Asset.ip if kind == "ip" else Asset.hostname
    async with ctx.runtime.sessionmaker() as s:
        found = (await machines_of(s, ctx.site_id, [value])).get(value) or (
            await s.scalars(
                select(Asset).where(Asset.site_id == ctx.site_id, column == value).limit(1)
            )
        ).first()
        if found is None:
            return {"known": False}
        items = list(
            await s.scalars(select(InventoryItem).where(InventoryItem.site_id == ctx.site_id))
        )
        v = view(found, items, site, names.get(ctx.site_id), None)
        ids = [i["id"] for i in v["products"]]
        kev = Counter(
            (
                await s.scalars(
                    select(KevMatch.inventory_item_id).where(KevMatch.inventory_item_id.in_(ids))
                )
            ).all()
        )
        euvd = Counter(
            (
                await s.scalars(
                    select(EuvdMatch.inventory_item_id).where(EuvdMatch.inventory_item_id.in_(ids))
                )
            ).all()
        )
    # no name, host name, address or MAC: a person wrote the name, the rest is personal
    return {
        **out,
        "known": True,
        "origin": v["origin"],
        "zone": v["zone"],
        "criticality": v["criticality"],
        "criticality_basis": v["criticality_basis"],
        "seen_via": sorted(v["seen_via"])[:5],
        "first_seen": v["first_seen_at"][:10],
        "last_seen": v["last_seen_at"][:10],
        "products": [
            {
                "vendor": i["vendor"][:60],
                "product": i["product"][:60],
                "version_known": bool(i["version"]),
                "kev_matches": kev.get(i["id"], 0),
                "euvd_matches": euvd.get(i["id"], 0),
            }
            for i in v["products"][:TOP]
        ],
    }


async def site_exposure(ctx: CheckContext, p: SiteParams) -> dict[str, Any]:
    """What the site's exposure check (ADR 0058) last saw on the site's own public
    addresses: services and counts, as the triage input gives them. Never an actor's."""
    async with ctx.runtime.sessionmaker() as s:
        seen = await exposure_seen(s, ctx.site_id, ctx.now)
    if seen is None:
        return {"exposure_check": False, "about": SITE_EXPOSURE}
    out = _exposure(seen)
    read = out.pop("read")
    if "read_days_ago" in out:
        out["read_days_ago"] = out.pop("read_days_ago")
    return {"exposure_check": True, **({} if read else {"read": False}), **out}


async def intel(ctx: CheckContext, p: AliasParams) -> dict[str, Any]:
    """The indicator lists that name an address now, what each holds and says, and
    since when its entry is there."""
    _kind, value = ctx.aliases.value(p.alias, ("ip",))
    index = ctx.runtime.ingest.indicators
    if index.is_own(ctx.site_id, value):
        return {"own_address": True}
    if not index.has_lists(ctx.site_id):
        return {"lists": "none_active"}
    match = index.match(ctx.site_id, value)
    if match is None:
        return {"listed": False, "lists_checked": len(index.kinds(ctx.site_id))}
    kinds = index.kinds(ctx.site_id)
    since: dict[str, str] = {}
    network = ipaddress.ip_network(value)
    async with ctx.runtime.sessionmaker() as s:
        rows = (
            await s.execute(
                select(Source.config_ref, IocIndicator.added_at)
                .join(Source, Source.id == IocIndicator.source_id)
                .where(IocIndicator.site_id == ctx.site_id, IocIndicator.value == str(network))
                .limit(TOP)
            )
        ).all()
    for name, added in rows:
        since[str(name)] = _day(added)
    contexts = _ioc_context(
        [{"feed": feed, **c.dump()} for feed, c in match.contexts]  # bounded, structured
    )
    out: dict[str, Any] = {
        "listed": True,
        "lists": [
            {
                "feed": f,
                "holds": kinds.get(f, "malicious"),
                **({"since": since[f]} if f in since else {}),
            }
            for f in match.feeds[:TOP]
        ],
        "c2": match.c2,
    }
    if contexts:
        out["context"] = contexts
    return out


async def correlations(ctx: CheckContext, p: CorrelationParams) -> dict[str, Any]:
    """The correlation hits that took in an event of the address or host, by rule."""
    _kind, value = ctx.aliases.value(p.alias, ("ip", "host"))
    since, covered = ctx.window(p.days)
    mine = await _events(
        ctx, or_(Event.actor == value, _target_matches(Event.target, value)), since=since
    )
    ids = {e.id for e in mine[:MAX_ROWS]}
    found, cut = await _correlations_by_event(ctx.runtime, {ctx.site_id}, since, ctx.now)
    rules: Counter[str] = Counter()
    tactics: dict[str, str] = {}
    engine = ctx.runtime.engine_service
    known = {r.id: r for r in (engine.rules if engine else [])}
    for event_id, hits in found.items():
        if event_id not in ids:
            continue
        for hit in hits:
            rules[hit["rule"]] += 1
            rule = known.get(hit["rule"])
            if rule is not None and rule.attack_tactic:
                tactics[hit["rule"]] = rule.attack_tactic
    out: dict[str, Any] = {
        "covers_days": covered,
        "rules": [
            {"rule": r, "events": n, **({"tactic": tactics[r]} if r in tactics else {})}
            for r, n in _top(rules).items()
        ],
    }
    if cut or len(mine) > MAX_ROWS:
        out["truncated"] = True
    return out


async def related_actors(ctx: CheckContext, p: RelatedParams) -> dict[str, Any]:
    """Other addresses that, in the hours before now, caused the same types of event as
    this one, or aimed at the same targets."""
    _kind, value = ctx.aliases.value(p.alias, ("ip",))
    since = ctx.now - timedelta(hours=p.hours)
    own = await _events(ctx, Event.actor == value, since=since)
    types = {e.type for e in own[:MAX_ROWS]}
    targets = {e.target for e in own[:MAX_ROWS] if e.target}
    if not types:
        return {"hours": p.hours, "own_events": 0}
    others = await _events(
        ctx,
        Event.actor.is_not(None),
        Event.actor != value,
        or_(Event.type.in_(sorted(types)[:50]), Event.target.in_(sorted(targets)[:50])),
        since=since,
    )
    same_type: Counter[str] = Counter()
    same_target: Counter[str] = Counter()
    for e in others[:MAX_ROWS]:
        actor = _canonical(e.actor)
        if actor is None:
            continue
        if e.type in types:
            same_type[actor] += e.count
        if e.target in targets:
            same_target[actor] += e.count

    # neighbours of the same network (ADR 0070, point 4): same organisation, else /24
    orgs = getattr(ctx.runtime, "organisations", None)  # none in the eval world

    def org(ip: str) -> Organisation | None:
        return orgs.organisation(ip) if orgs is not None else None

    mine = network_key(value, org)
    same_network: Counter[str] = Counter()
    if mine is not None:
        for actor in set(same_type) | set(same_target):
            if network_key(actor, org) == mine:
                same_network[actor] = max(same_type[actor], same_target[actor])
    out: dict[str, Any] = {
        "hours": p.hours,
        "own_events": sum(e.count for e in own[:MAX_ROWS]),
        "same_type_actors": len(same_type),
        "same_target_actors": len(same_target),
        "by_same_type": _named(ctx, same_type),
        "by_same_target": _named(ctx, same_target),
    }
    if mine is not None:
        # one block, so that the network's name is never read as the network of the
        # addresses counted above: those are of any network. The organisation's name; a
        # prefix would be an address in clear: never given.
        out["same_network"] = {
            "network": mine[1] if mine[0].startswith("as") else "same /24 or /48",
            "actors": len(same_network),
            "by": _named(ctx, same_network),
        }
    if len(own) > MAX_ROWS or len(others) > MAX_ROWS:
        out["truncated"] = True
    return out


async def vulnerability(ctx: CheckContext, p: CveParams) -> dict[str, Any]:
    """What the site's catalogues say about a CVE: the products it matched, whether KEV
    or EUVD lists it for them, and its EPSS score."""
    cve = p.cve.upper()
    async with ctx.runtime.sessionmaker() as s:
        kev = (
            await s.execute(
                select(KevMatch.inventory_item_id, KevMatch.basis, KevMatch.version_certain).where(
                    KevMatch.site_id == ctx.site_id, KevMatch.cve_id == cve
                )
            )
        ).all()
        euvd = (
            await s.execute(
                select(EuvdMatch.inventory_item_id, EuvdMatch.version_certain).where(
                    EuvdMatch.site_id == ctx.site_id, EuvdMatch.cve_id == cve
                )
            )
        ).all()
        epss = (
            await s.execute(
                select(EpssScore.epss, EpssScore.percentile, EpssScore.score_date)
                .where(EpssScore.site_id == ctx.site_id, EpssScore.cve_id == cve)
                .limit(1)
            )
        ).first()
        ids = {r[0] for r in kev} | {r[0] for r in euvd}
        items = {
            i.id: i
            for i in (
                await s.scalars(select(InventoryItem).where(InventoryItem.id.in_(sorted(ids))))
            ).all()
        }
    products = []
    for item_id in sorted(
        ids, key=lambda i: (items[i].vendor, items[i].product) if i in items else ("", "")
    ):
        item = items.get(item_id)
        if item is None:
            continue
        k = next((r for r in kev if r[0] == item_id), None)
        e = next((r for r in euvd if r[0] == item_id), None)
        products.append(
            {
                "vendor": item.vendor[:60],
                "product": item.product[:60],
                "kev": k is not None,
                "euvd": e is not None,
                "version_certain": bool((k and k[2]) or (e and e[1])),
                "exposed": item.exposed,
            }
        )
    out: dict[str, Any] = {"cve": cve, "matched_products": products[:TOP]}
    if epss is not None:
        out["epss"] = {"score": round(float(epss[0]), 4), "percentile": round(float(epss[1]), 4)}
    return out


# --- the catalogue ----------------------------------------------------------------------


Runner = Callable[[CheckContext, Any], Awaitable[dict[str, Any]]]


@dataclass(frozen=True)
class Check:
    params: type[_Params]
    run: Runner
    describes: str  # for the model's instructions
    fits: frozenset[str] = frozenset()  # the roles its alias may have; empty: no alias


CATALOGUE: dict[str, Check] = {
    "actor_history": Check(
        HistoryParams,
        actor_history,
        "alias, days 1-90: the events the address caused, by type, target, day; "
        "for an address that acts (external or internal)",
        ACTORS | {"site_address"},
    ),
    "target_history": Check(
        HistoryParams,
        target_history,
        "alias, days 1-90: the events aimed at it, by type and actor (the ten most active "
        "named, the rest counted); for what receives events: an internal address, one of "
        "the site's own addresses or domains, a host",
        RECEIVERS,
    ),
    "account_activity": Check(
        AccountParams,
        account_activity,
        "alias, days 1-30: authentication outcomes by day and source address; for an account",
        frozenset({"account"}),
    ),
    "asset": Check(
        AliasParams,
        asset,
        "alias: zone, criticality, products and their matches of the device behind it, or "
        "what one of the site's domains serves; for an internal address, a host or a site "
        "domain, never an external actor",
        frozenset({"internal_address", "host", "site_domain"}),
    ),
    "site_exposure": Check(
        SiteParams,
        site_exposure,
        "no parameter: the services the exposure check last saw on the site's own public "
        "addresses; the organisation's, never an actor's",
    ),
    "intel": Check(
        AliasParams,
        intel,
        "alias: the indicator lists that name it, since when; for an address",
        ADDRESSES,
    ),
    "correlations": Check(
        CorrelationParams,
        correlations,
        "alias, days 1-30: correlation rules that took in its events; for an address or host",
        ADDRESSES | {"site_domain", "host"},
    ),
    "related_actors": Check(
        RelatedParams,
        related_actors,
        "alias, hours 1-72: other addresses with the same types or targets, of any "
        "network (the ten most active named), and, in same_network, those of the alias's "
        "own network (organisation or /24); for an address that acts (external or internal)",
        ACTORS,
    ),
    "vulnerability": Check(
        CveParams, vulnerability, "cve: the site's products it matched, KEV, EUVD, EPSS"
    ),
}

Name = Literal[
    "actor_history",
    "target_history",
    "account_activity",
    "asset",
    "site_exposure",
    "intel",
    "correlations",
    "related_actors",
    "vulnerability",
]


def _fit(result: dict[str, Any]) -> dict[str, Any]:
    """The result within ``MAX_RESULT_BYTES``: longest lists and rankings cut first."""
    out = dict(result)
    while len(json.dumps(out, separators=(",", ":"))) > MAX_RESULT_BYTES:
        sized = [
            (len(json.dumps(v)), k)
            for k, v in out.items()
            if isinstance(v, (list, dict)) and len(v) > 1
        ]
        if not sized:
            return {"error": "result_too_large"}
        _size, key = max(sized)
        value = out[key]
        half = max(1, len(value) // 2)
        out[key] = value[:half] if isinstance(value, list) else dict(list(value.items())[:half])
        out["truncated"] = True
    return out


_CODE = re.compile(r"^[a-z][a-z0-9_]{0,40}$")


async def run_check(ctx: CheckContext, name: str, params: Any) -> dict[str, Any]:
    """The result of one check as the model will see it: never raises for a request
    the model made; an error is a result with a snake_case ``error`` code."""
    check = CATALOGUE.get(name) if isinstance(name, str) else None
    if check is None:
        return {"error": "unknown_check"}
    if not isinstance(params, Mapping):
        return {"error": "invalid_parameters"}
    try:
        parsed = check.params.model_validate(dict(params))
    except ValidationError:
        return {"error": "invalid_parameters"}
    alias = getattr(parsed, "alias", None)
    if check.fits and isinstance(alias, str):
        try:
            role = await role_of(ctx, alias)
        except CheckError as e:
            return {"error": e.code}
        if role not in check.fits:
            # refused before it reads anything: an empty answer would read as a finding
            return {
                "error": "not_applicable",
                "role": role,
                "use": [n for n, c in CATALOGUE.items() if role in c.fits],
            }
    try:
        result = await check.run(ctx, parsed)
    except CheckError as e:
        return {"error": e.code if _CODE.match(e.code) else "check_failed"}
    return _fit(result)
