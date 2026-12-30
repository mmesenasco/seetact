# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""What the triage model reads (ADR 0047, point 4): built by code from an episode.

Only normalized fields leave: category, type, severity, times, outcome, the source's
name and class, correlations with their guide titles, counts, the facts of each address,
attributes from a fixed allowlist whose values look like enums, and the structured context
of a matched threat-intelligence indicator (feed, confidence, labels, linked names; never its
free-text title), the name and class of the detection rule an IDS matched (without
addresses or host names, bounded: ``ids_rule``), and what seetact already knows about the
episode as counts and states:
the actor's earlier events, other addresses with the same types, earlier dismissals of
these types by category, whether an indicator list matched or was there to match, and
whether the episode raised the level. Addresses, host
names and accounts become aliases (``ip-1``, ``host-1``, ``account-1``); anything else
in an address field becomes ``other-N``. Plugin free text, raw payloads and a person's
dismissal reason never leave. The input is bounded: at most 40 events (the most severe
and the correlated first) and 24 KB.

Aliases are assigned in a fixed order, so the same events give the same input: the
mapping back to clear values is never stored, only rebuilt from the events while they
exist (their retention applies).
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal

from teufelsberg.episodes import combined_outcome, happened_at
from teufelsberg.hosts import DEFAULT_HOSTS, recognised
from teufelsberg.plugins.api import redact_ips
from teufelsberg.plugins.eve import CONTACT, REPUTATION
from teufelsberg.precedents import HISTORY, MAX_COUNT, WAVE

SCHEMA = "teufelsberg.triage-input/11"
MAX_EVENTS = 40
MAX_BYTES = 24 * 1024

# The normalized attributes collectors declare (``normalized_attributes``), without
# ``user``, which becomes an account alias, plus flags the core sets.
ATTRIBUTES = frozenset(
    {
        "actor_request",
        "attack_tactic",
        "c2_connection",
        "change",
        "cve",
        "decoy_credential",
        "exposed",
        "ioc_match",
        "ioc_on",
        "kev_listed",
        "known_exploited",
        "lookalike_kind",
        "mfa",
        "outcome",
        "sensor_state",
        "transfer_tool",
        "target_unverified",
        "simulated",
    }
)
# flags sent only when true: false is what an event is unless it says otherwise
DEFAULT_FALSE = frozenset({"simulated"})
ACCOUNT_SUFFIXES = ("_pseudonym", "_ref")
ACCOUNT_NAMES = frozenset({"user"})

ENUM = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
NAME = re.compile(r"^[A-Za-z0-9 ._()/&+-]{1,64}$")
MAX_CONTEXTS = 3
CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
TYPE = re.compile(r"^[A-Za-z0-9_.:/-]{1,80}$")
HOST = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$"
)
ZONES = frozenset({"internal", "ot", "exposed", "unknown"})
CRITICALITIES = frozenset({"low", "normal", "high", "critical"})
COUNTRY = re.compile(r"^[A-Z]{2}$")
DISMISSALS = re.compile(r"^[a-z_]{1,30}$")
MAX_SOURCE = 64
MAX_TYPES = 20  # the episode's types the context looks for
MAX_VENDORS = 20  # inventory vendor names sent
MAX_CVES = 5  # the episode's CVEs checked against the inventory
SCENARIO = re.compile(r"^[a-z0-9_.-]{1,40}/[A-Za-z0-9_.-]{1,80}$")  # a CrowdSec scenario
TACTIC = re.compile(r"^[a-z-]{1,30}$")
MAX_SCENARIO_LABEL = 80
MAX_RULE_NAME = 120
MAX_RULE_CLASS = 60
# host names inside a rule's name, "evil .example" as rule writers defang it included
NAME_IN_TEXT = re.compile(
    r"(?<![\w.])(?:[A-Za-z0-9_-]+(?: ?\.)){1,8}[A-Za-z][A-Za-z0-9-]*(?![\w-])"
)
LINK_IN_TEXT = re.compile(r"\S*(?:://|@|\bwww\.)\S*", re.IGNORECASE)
# what looks like a host name and is a file or a product
FILES = frozenset(
    {
        *("asp", "aspx", "cfg", "cgi", "conf", "dll", "env", "exe", "htm", "html", "ini"),
        *("js", "json", "jsp", "log", "php", "txt", "xml"),
    }
)
PRODUCTS = frozenset({"asp.net"})
MAX_SCENARIO_TEXT = 240  # characters of the catalogue's description sent
PRINTABLE = re.compile(r"[^\x20-\x7e\u00a0-\u024f]")
Intel = Literal["match", "no_match", "no_lists"]


@dataclass(frozen=True)
class Neighbours:
    """Other outside addresses of the actor's network that did the same at the same time
    (ADR 0070, point 4): counts, and the network by name or as "same /24 or /48"."""

    count: int
    network: str
    same_target: int
    same_types: int


@dataclass(frozen=True)
class ListedContacts:
    """Devices of the site that reached addresses a rule's public list names, in the 24
    hours up to the episode's end: counts, and the organisations by name."""

    devices: int
    addresses: int
    networks: tuple[str, ...] = ()
    more_networks: int = 0


@dataclass(frozen=True)
class OtherEpisode:
    """Another episode of the same case (ADR 0071): its kinds and outcome, and when it
    started relative to this one. Never an actor, a target or a person's words."""

    types: tuple[str, ...]
    outcome: str | None  # blocked | not_blocked | mixed | None (not said)
    minutes: int  # minutes from this episode's start (negative: before)
    same_actor: bool | None = None  # said for the episodes of a campaign


@dataclass(frozen=True)
class CaseFacts:
    """The case the episode is in (ADR 0071): its state and its other episodes. The
    title, the question and the notes are a person's words and are not sent."""

    state: str
    origin: str  # person | level
    hours_open: int
    others: tuple[OtherEpisode, ...] = ()


@dataclass(frozen=True)
class CampaignFacts:
    """The campaign the episode is in (ADR 0077): counts, the kinds of reasons that tie
    its episodes, and the other episodes. No address, no value of a reason."""

    episodes: int
    addresses: int
    machines: int
    hours: int  # from the first event of the campaign to the last
    outcome: str | None
    why: tuple[str, ...] = ()
    by_person: bool = False
    others: tuple[OtherEpisode, ...] = ()


@dataclass(frozen=True)
class Context:
    """What seetact already knows about an episode, sent as counts and states only.

    ``earlier_events``: events (with their repeats) of the same actor on the site in the
    30 days before the episode (None: no actor); ``first_seen_days``: days since the
    earliest of them;
    ``other_actors``: other addresses with any of the episode's types in the 24 hours up
    to its end; ``dismissed``: earlier events of these types dismissed, by category;
    ``intel``: an indicator list matched, was there and did not, or there is none;
    ``level_raised`` / ``level_to``: whether the episode raised the level, and to what;
    ``inventory_products``: products in the site's inventory (None: not looked at);
    ``inventory_vendors``: their vendors, normalised, the most common first;
    ``cve_in_inventory``: for a CVE of the episode, whether a vulnerability catalogue
    matched it to a product of the inventory.
    """

    earlier_events: int | None = None
    first_seen_days: int | None = None
    other_actors: int | None = None
    dismissed: Mapping[str, int] = field(default_factory=dict)
    intel: Intel | None = None
    level_raised: bool | None = None
    level_to: int | None = None
    inventory_products: int | None = None
    inventory_vendors: tuple[str, ...] = ()
    cve_in_inventory: Mapping[str, bool] = field(default_factory=dict)
    # the site's indicator lists and what each holds (malicious | c2); only those that
    # matched an event of the episode are sent
    lists: Mapping[str, str] = field(default_factory=dict)
    # the source classes the site has (edge-detection, honeypot...): the checks stay
    # within what the person can look at
    tools: tuple[str, ...] = ()
    # what the exposure check (ADR 0058) last saw on the site's public addresses: None
    # when the site has none; ``Exposure(read=False)`` when it has not read yet
    exposure: Exposure | None = None
    # CrowdSec scenarios of the episode, as the scenario catalogue describes them
    # (ADR 0056): name -> label, description, ATT&CK tactics, CVEs
    scenarios: Mapping[str, ScenarioFacts] = field(default_factory=dict)
    # the site's own domains (``sites[].domains``): a host under one of them is the
    # site's, not an unknown device
    site_domains: tuple[str, ...] = ()
    # neighbours of the actor's network (ADR 0070): None when not worked out
    neighbours: Neighbours | None = None
    listed_contacts: ListedContacts | None = None  # episodes of such contacts only
    # the case the episode is in (ADR 0071): None when it is in none
    case: CaseFacts | None = None
    # the campaign it is in, and how many episodes it may be related to (ADR 0077)
    campaign: CampaignFacts | None = None
    maybe_related: int = 0


@dataclass(frozen=True)
class ScenarioFacts:
    label: str | None = None
    description: str | None = None
    tactics: tuple[str, ...] = ()
    cves: tuple[str, ...] = ()


def _plain(value: str | None, limit: int) -> str | None:
    """Catalogue text for the model: printable Latin characters only, bounded."""
    if not value:
        return None
    text = " ".join(PRINTABLE.sub(" ", value).split())
    if not text:
        return None
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def _scenario(name: Any, scenarios: Mapping[str, ScenarioFacts]) -> dict[str, Any] | None:
    if not isinstance(name, str) or not SCENARIO.match(name):
        return None
    known = scenarios.get(name)
    out: dict[str, Any] = {"name": name}
    if known is None:
        out["in_catalogue"] = False
        return out
    label = _plain(known.label, MAX_SCENARIO_LABEL)
    description = _plain(known.description, MAX_SCENARIO_TEXT)
    if label:
        out["label"] = label
    if description:
        out["description"] = description
    tactics = [t for t in known.tactics if TACTIC.match(t)][:4]
    if tactics:
        out["tactics"] = tactics
    out["cves"] = [c for c in known.cves if CVE.match(c)][:MAX_CVES]
    return out


def _rule_text(value: Any, limit: int, clear: Sequence[str]) -> str | None:
    """A detection rule's own words for the model: the rule set wrote them, or the
    organisation did for its own rules, so addresses, host names, accounts and links go."""
    text = _plain(value[:500], 500) if isinstance(value, str) else None
    if text is None:
        return None

    def name(match: re.Match[str]) -> str:
        found = match.group(0)
        last = found.rsplit(".", 1)[-1].lower()
        return found if last in FILES or found.lower() in PRODUCTS else "<name>"

    text = NAME_IN_TEXT.sub(name, LINK_IN_TEXT.sub("<link>", redact_ips(text)))
    for known in clear:
        text = re.sub(re.escape(known), "<name>", text, flags=re.IGNORECASE)
    return _plain(text, limit)


def _ids_rule(event: Mapping[str, Any], clear: Sequence[str]) -> dict[str, Any] | None:
    """The rule an intrusion detection engine matched: its name, class and id, and
    whether it looks at the sender's address only."""
    raw = event.get("attributes") or {}
    sid = raw.get("signature_id")
    name = _rule_text(raw.get("signature"), MAX_RULE_NAME, clear)
    if name is None or not isinstance(sid, int) or isinstance(sid, bool):
        return None
    out: dict[str, Any] = {"name": name, "id": sid}
    klass = _rule_text(raw.get("category"), MAX_RULE_CLASS, clear)
    if klass:
        out["class"] = klass
    if str(event.get("type") or "").endswith(f".{REPUTATION}"):
        out["address_only"] = True
        out["listed"] = "actor"
    elif str(event.get("type") or "").endswith(f".{CONTACT}"):
        out["address_only"] = True
        out["listed"] = "peer"
    return out


@dataclass(frozen=True)
class Exposure:
    """The exposure check's last good read, as counts and ``port/transport`` keys only:
    no address, no product text (ADR 0058)."""

    read: bool = True
    addresses: int = 0
    services: tuple[str, ...] = ()
    weaknesses: int = 0
    kev_listed: int = 0
    days_ago: int | None = None


LIST_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
SERVICE = re.compile(r"^\d{1,5}/(tcp|udp)$")
MAX_SERVICES = 30  # exposure services sent
TOOL = re.compile(r"^[a-z][a-z0-9-]{0,39}$")


def episode_cves(
    events: Sequence[Mapping[str, Any]], scenarios: Mapping[str, ScenarioFacts] | None = None
) -> list[str]:
    """The CVEs the episode's events name, and those their CrowdSec scenarios are about,
    in time order, at most five."""
    found: list[str] = []
    for ev in sorted(events, key=lambda ev: (_at(ev), str(ev["id"]))):
        attributes = ev.get("attributes") or {}
        named = [attributes.get("cve")]
        known = (scenarios or {}).get(str(attributes.get("scenario") or ""))
        if known is not None:
            named.extend(known.cves)
        for cve in named:
            if isinstance(cve, str) and CVE.match(cve) and cve not in found:
                found.append(cve)
    return found[:MAX_CVES]


def scenario_facts(
    events: Sequence[Mapping[str, Any]], lookup: Callable[[str], Any]
) -> dict[str, ScenarioFacts]:
    """The catalogue's entries for the episode's CrowdSec scenarios (``lookup``: a
    scenario catalogue's ``lookup``; anything without the fields is left out)."""
    out: dict[str, ScenarioFacts] = {}
    for ev in events:
        name = (ev.get("attributes") or {}).get("scenario")
        if not isinstance(name, str) or not SCENARIO.match(name) or name in out:
            continue
        found = lookup(name)
        if found is None:
            continue
        out[name] = ScenarioFacts(
            label=getattr(found, "label", None),
            description=getattr(found, "description", None),
            tactics=tuple(getattr(found, "tactics", ()) or ()),
            cves=tuple(getattr(found, "cves", ()) or ()),
        )
    return out


def intel_state(events: Sequence[Mapping[str, Any]], *, has_lists: bool) -> Intel:
    """``match`` when an event of the episode matched an indicator list; otherwise
    ``no_match`` when the site has an active list, ``no_lists`` when it has none."""
    if any((ev.get("attributes") or {}).get("ioc_match") is True for ev in events):
        return "match"
    return "no_match" if has_lists else "no_lists"


def episode_types(events: Sequence[Mapping[str, Any]]) -> list[str]:
    """The episode's types, as the context looks for them: the most frequent first."""
    counts: dict[str, int] = {}
    for ev in events:
        counts[str(ev.get("type") or "")] = counts.get(str(ev.get("type") or ""), 0) + 1
    ranked = sorted((t for t in counts if t), key=lambda t: (-counts[t], t))
    return ranked[:MAX_TYPES]


def context_from(
    episode: Sequence[Mapping[str, Any]],
    others: Iterable[Mapping[str, Any]],
    *,
    has_lists: bool,
    level_raised: bool | None = None,
    level_to: int | None = None,
    inventory_products: int | None = None,
    inventory_vendors: tuple[str, ...] = (),
    cve_in_inventory: Mapping[str, bool] | None = None,
    tools: tuple[str, ...] = (),
    scenarios: Mapping[str, ScenarioFacts] | None = None,
) -> Context:
    """The context from events in memory (``seetact ai eval``); the database path
    (``episode_source``) counts the same with queries. ``others`` may hold the
    episode's own events: they are left out."""
    ordered = sorted(episode, key=lambda ev: (_at(ev), str(ev["id"])))
    start, end = _at(ordered[0]), _at(ordered[-1])
    own = {str(ev["id"]) for ev in ordered}
    actor = ordered[0].get("actor")
    types = set(episode_types(ordered))
    earlier: list[datetime] = []
    repeats = 0
    actors: set[str] = set()
    dismissed: dict[str, int] = {}
    for ev in others:
        if str(ev["id"]) in own:
            continue
        at = _at(ev)
        if actor and ev.get("actor") == actor and start - HISTORY <= at < start:
            earlier.append(at)
            repeats += int(ev.get("count") or 1)
        if ev.get("type") in types:
            other = ev.get("actor")
            if other and other != actor and end - WAVE <= at <= end:
                actors.add(str(other))
            mark = ev.get("dismissed")
            if mark and start - HISTORY <= at <= end:
                category = str(mark.get("category") or "") if isinstance(mark, dict) else ""
                dismissed[category] = dismissed.get(category, 0) + 1
    return Context(
        earlier_events=repeats if actor else None,
        first_seen_days=(start - min(earlier)).days if earlier else None,
        other_actors=len(actors),
        dismissed=dismissed,
        intel=intel_state(ordered, has_lists=has_lists),
        level_raised=level_raised,
        level_to=level_to,
        inventory_products=inventory_products,
        inventory_vendors=inventory_vendors,
        cve_in_inventory=dict(cve_in_inventory or {}),
        tools=tools,
        scenarios=dict(scenarios or {}),
    )


def _context(context: Context, events: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """The context as the episode carries it: capped counts, checked categories."""
    out: dict[str, Any] = {}
    if context.earlier_events is not None:
        history: dict[str, Any] = {"earlier_events_30d": min(context.earlier_events, MAX_COUNT)}
        if context.earlier_events and context.first_seen_days is not None:
            history["first_seen_days_ago"] = max(0, min(context.first_seen_days, 9999))
        out["history"] = history
    if context.other_actors is not None:
        out["other_actors_same_type_24h"] = min(context.other_actors, MAX_COUNT)
    seen = context.listed_contacts
    if seen is not None:
        out["listed_contacts_24h"] = {
            "devices": min(seen.devices, MAX_COUNT),
            "addresses": min(seen.addresses, MAX_COUNT),
            "networks": [n for n in map(_org_name, seen.networks) if n],
            "more_networks": min(seen.more_networks, MAX_COUNT),
        }
    dismissed = {
        k: min(v, MAX_COUNT)
        for k, v in sorted(context.dismissed.items())
        if DISMISSALS.match(k) and v > 0
    }
    if dismissed:
        out["dismissed_same_type_30d"] = dismissed
    if context.intel is not None:
        out["intel"] = context.intel
    if context.level_raised is not None:
        level: dict[str, Any] = {"raised": context.level_raised}
        if context.level_raised and context.level_to is not None:
            level["to"] = int(context.level_to)
        out["level"] = level
    if context.inventory_products is not None:
        inventory: dict[str, Any] = {"products": min(context.inventory_products, MAX_COUNT)}
        vendors = [v for v in context.inventory_vendors if NAME.match(v)][:MAX_VENDORS]
        if vendors:
            inventory["vendors"] = vendors
        out["inventory"] = inventory
    # always said, empty included: the model must not name a CVE that is not here
    cves = episode_cves(events, context.scenarios)
    if context.inventory_products:
        out["cves"] = [
            {"cve": c, "in_inventory": bool(context.cve_in_inventory.get(c))} for c in cves
        ]
    else:
        out["cves"] = [{"cve": c} for c in cves]
    matched = {
        str(f)
        for ev in events
        for f in ((ev.get("attributes") or {}).get("ioc_feeds") or [])
        if isinstance(f, str)
    }
    lists = {
        name: kind
        for name, kind in sorted(context.lists.items())
        if name in matched and LIST_NAME.match(name) and kind in ("malicious", "c2")
    }
    if lists:
        out["intel_lists"] = lists
    tools = sorted({t for t in context.tools if TOOL.match(t)})[:MAX_TYPES]
    if tools:
        out["tools"] = tools
    if context.exposure is not None:
        out["site_exposure"] = _exposure(context.exposure)
    nb = context.neighbours
    if nb is not None:
        out["neighbours"] = {
            "count": min(nb.count, MAX_COUNT),
            "network": _org_name(nb.network) or "unknown",
            "same_target": min(nb.same_target, MAX_COUNT),
            "same_types": min(nb.same_types, MAX_COUNT),
        }
    if context.case is not None:
        out["case"] = _case(context.case)
    if context.campaign is not None:
        out["campaign"] = _campaign(context.campaign)
    if context.maybe_related:
        out["maybe_related_episodes"] = min(context.maybe_related, MAX_COUNT)
    notes = _notes(context, events, out)
    if notes:
        out["notes"] = notes
    return out


MAX_OTHER_EPISODES = 10
MAX_MINUTES = 90 * 24 * 60  # a case or a campaign may go back for weeks
CASE_STATES = frozenset({"draft", "open", "contained"})


# Why episodes are tied (``campaigns.STRONG`` and ``MEDIUM``), for the model
TIES = {
    "person": "a person joined them",
    "address": "the same address came back",
    "decoy": "the same decoy credential",
    "cve": "the same vulnerability on the same machine",
    "account": "the same account",
    "network": "the same network",
    "organisation": "the same organisation",
    "techniques": "techniques in common",
    "machine": "a machine few others reach",
    "together": "they began within seconds",
}


def _campaign(c: CampaignFacts) -> dict[str, Any]:
    near = sorted(c.others, key=lambda o: (abs(o.minutes), o.minutes))[:MAX_OTHER_EPISODES]
    return {
        "episodes": min(c.episodes, MAX_COUNT),
        "addresses": min(c.addresses, MAX_COUNT),
        "machines": min(c.machines, MAX_COUNT),
        "hours": max(0, min(c.hours, MAX_COUNT)),
        "outcome": c.outcome
        if c.outcome in ("blocked", "not_blocked", "seen", "mixed")
        else "not said",
        "tied_by": [TIES[k] for k in c.why if k in TIES],
        "joined_by": "a person" if c.by_person else "seetact's written rules",
        "nearest_episodes": [
            {**_other(o), "same_address": bool(o.same_actor)}
            for o in sorted(near, key=lambda o: o.minutes)
        ],
    }


def _other(o: OtherEpisode) -> dict[str, Any]:
    return {
        "types": sorted({t for t in o.types if TYPE.match(t)})[:MAX_TYPES],
        "outcome": o.outcome
        if o.outcome in ("blocked", "not_blocked", "seen", "mixed")
        else "not said",
        "minutes_from_this_one": max(-MAX_MINUTES, min(o.minutes, MAX_MINUTES)),
    }


def _case(case: CaseFacts) -> dict[str, Any]:
    others = sorted(case.others, key=lambda o: o.minutes)[:MAX_OTHER_EPISODES]
    return {
        "state": case.state if case.state in CASE_STATES else "open",
        "opened_by": "seetact, when the level rose" if case.origin == "level" else "a person",
        "hours_open": min(max(case.hours_open, 0), MAX_COUNT),
        "other_episodes": [_other(o) for o in others],
    }


def _notes(
    context: Context, events: Sequence[Mapping[str, Any]], said: Mapping[str, Any]
) -> list[str]:
    """What the fields above say, in sentences, for the facts models most often missed:
    written by code from counts, never from event text."""
    notes: list[str] = []
    if context.earlier_events is not None:
        n = min(context.earlier_events, MAX_COUNT)
        if n == 0:
            notes.append("The actor had no earlier event on this site in the last 30 days.")
        else:
            days = said.get("history", {}).get("first_seen_days_ago")
            since = f", the first {days} days before this episode" if days is not None else ""
            notes.append(
                f"The actor had {n} earlier events on this site in the last 30 days{since}."
            )
    if context.other_actors is not None:
        n = min(context.other_actors, MAX_COUNT)
        notes.append(
            "No other address sent the same kind of event in the last 24 hours."
            if n == 0
            else f"{n} other address{'es' if n != 1 else ''} sent the same kind of event "
            "in the last 24 hours."
        )
    if any(_said(ev) == "seen" for ev in events):
        notes.append(
            "The outcome 'seen' is from a tool that only watches: it cannot block, and it "
            "does not know what the next tool or the target did."
        )
    if events and all(str(ev.get("type") or "").endswith(f".{REPUTATION}") for ev in events):
        notes.append(
            "Every rule matched on the sender's address only: these events say who "
            "knocked, not what was sent."
        )
    if events and all(str(ev.get("type") or "").endswith(f".{CONTACT}") for ev in events):
        notes.append(
            "A device of the organisation opened the connection, and the rule matched on "
            "the address that answered: the listed side is the peer, not the actor, and "
            "nothing is said of what was sent."
        )
        if context.intel == "no_match":
            notes.append(
                "None of the organisation's own indicator lists names that address: the "
                "rule's list may be out of date or too broad."
            )
    seen = said.get("listed_contacts_24h")
    if seen:
        whose = ", ".join(seen["networks"]) or "networks not known"
        notes.append(
            f"In the last 24 hours {seen['devices']} "
            f"device{'s' if seen['devices'] != 1 else ''} of the organisation reached "
            f"{seen['addresses']} such address{'es' if seen['addresses'] != 1 else ''} "
            f"({whose})."
        )
    sides = {(ev.get("attributes") or {}).get("ioc_on") for ev in events}
    if "actor" in sides:
        notes.append("A listed address was the actor: the activity came in from it.")
    if "peer" in sides:
        notes.append("An internal host reached a listed address: the activity went out to it.")
    if context.inventory_products == 0:
        notes.append(
            "The inventory is empty: seetact cannot tell whether the organisation runs an "
            "affected product."
        )
    if not said.get("cves"):
        notes.append("No CVE is named by these events or their scenarios.")
    case = said.get("case")
    if case:
        n = len(case["other_episodes"])
        notes.append(
            "A person is handling this as a case"
            if case["opened_by"] == "a person"
            else "seetact opened a draft case when the level rose; nobody has opened it yet"
            if case["state"] == "draft"
            else "This is part of a case a person opened"
        )
        notes[-1] += (
            f", with {n} other episode{'s' if n != 1 else ''}: read them together." if n else "."
        )
    story = said.get("campaign")
    if story:
        whose = "one address" if story["addresses"] == 1 else f"{story['addresses']} addresses"
        notes.append(
            f"This episode is one of {story['episodes']} of a campaign, from {whose} over "
            f"{story['hours']} hours, tied by: {', '.join(story['tied_by']) or 'not said'}. "
            "It says that someone comes back, not that they got in."
        )
    if said.get("maybe_related_episodes"):
        n = said["maybe_related_episodes"]
        notes.append(
            f"It may be related to {n} other episode{'s' if n != 1 else ''}, not enough to "
            "join them: do not read them as one story."
        )
    nb = said.get("neighbours")
    if nb and nb["count"]:
        notes.append(
            f"{nb['count']} other address{'es' if nb['count'] != 1 else ''} of the same "
            f"network ({nb['network']}) did the same at the same time: one source scanning "
            "from several addresses, not several attackers."
        )
    return notes


# whose the exposure is, said where the model reads it (otherwise a
# model may ask whether the actor meant to expose the site's own ports)
SITE_EXPOSURE = "the organisation's own public services, not an actor's"


def _exposure(seen: Exposure) -> dict[str, Any]:
    if not seen.read:
        return {"about": SITE_EXPOSURE, "read": False}
    services = sorted(
        {s for s in seen.services if SERVICE.match(s)},
        key=lambda s: (int(s.split("/")[0]), s),
    )
    out: dict[str, Any] = {
        "about": SITE_EXPOSURE,
        "read": True,
        "public_addresses": min(seen.addresses, MAX_COUNT),
        "services": services[:MAX_SERVICES],
        "weaknesses": min(seen.weaknesses, MAX_COUNT),
        "kev_listed": min(seen.kev_listed, MAX_COUNT),
    }
    if seen.days_ago is not None:
        out["read_days_ago"] = max(0, min(seen.days_ago, 9999))
    return out


@dataclass(frozen=True)
class TriageInput:
    """The input as sent, its hash, what an answer may cite, and the clear values
    behind the aliases (kept in memory only)."""

    payload: dict[str, Any]
    text: str
    sha256: str
    refs: frozenset[str]
    event_ids: tuple[str, ...]
    aliases: dict[str, str] = field(repr=False)


def _at(event: Mapping[str, Any]) -> datetime:
    return happened_at(event)


def _said(event: Mapping[str, Any]) -> str | None:
    """What the source did: ``seen`` when it only watches, so it could not have blocked."""
    value = event.get("outcome")
    return value if value in ("blocked", "not_blocked", "seen") else None


def _split(value: str) -> tuple[str, str, str | None]:
    """(kind, canonical value, port) for a value of an address field."""
    text = value.strip()
    try:
        return "ip", ipaddress.ip_address(text).compressed, None
    except ValueError:
        pass
    if text.startswith("[") and "]:" in text:  # [2001:db8::1]:443
        host, _, port = text[1:].partition("]:")
        try:
            if port.isdigit():
                return "ip", ipaddress.ip_address(host).compressed, port
        except ValueError:
            pass
    elif text.count(":") == 1:  # 192.0.2.1:443 or host:443
        host, _, port = text.partition(":")
        if port.isdigit():
            try:
                return "ip", ipaddress.ip_address(host).compressed, port
            except ValueError:
                if HOST.match(host):
                    return "host", host.lower().rstrip("."), port
    if HOST.match(text.rstrip(".")):
        return "host", text.lower().rstrip("."), None
    return "other", text, None


class _Aliases:
    def __init__(self) -> None:
        self.by_value: dict[tuple[str, str], str] = {}
        self.clear: dict[str, str] = {}
        self.kinds: dict[str, str] = {}
        self.counts: dict[str, int] = {}

    def _name(self, kind: str, value: str) -> str:
        key = (kind, value)
        if key not in self.by_value:
            self.counts[kind] = self.counts.get(kind, 0) + 1
            alias = f"{kind}-{self.counts[kind]}"
            self.by_value[key] = alias
            self.clear[alias] = value
            self.kinds[alias] = kind
        return self.by_value[key]

    def address(self, value: Any) -> str | None:
        if value is None or value == "":
            return None
        kind, canonical, port = _split(str(value))
        alias = self._name(kind, canonical)
        return f"{alias}:{port}" if port else alias

    def account(self, value: Any) -> str:
        return self._name("account", str(value))


def _attribute(name: str, value: Any) -> Any:
    """The value to send, or None to leave it out."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value if abs(value) < 10**9 else None
    if not isinstance(value, str):
        return None
    if name == "cve":
        return value if CVE.match(value) else None
    return value if ENUM.match(value) else None


def _ioc_context(value: Any) -> list[dict[str, Any]] | None:
    """The indicator context the core wrote (ADR 0052), reduced to structured fields."""
    if not isinstance(value, list):
        return None
    out: list[dict[str, Any]] = []
    for item in value[:MAX_CONTEXTS]:
        if not isinstance(item, Mapping) or not ENUM.match(str(item.get("feed") or "")):
            continue
        entry: dict[str, Any] = {"feed": str(item["feed"])}
        confidence = item.get("confidence")
        if type(confidence) is int and 0 <= confidence <= 100:
            entry["confidence"] = confidence
        for key, pattern, limit in (("labels", ENUM, 8), ("names", NAME, 5)):
            values = item.get(key)
            if isinstance(values, list):
                kept = [v for v in values[:limit] if isinstance(v, str) and pattern.match(v)]
                if kept:
                    entry[key] = kept
        out.append(entry)
    return out or None


def _facts(
    kind: str, raw: Mapping[str, Any] | None, clear: str = "", domains: Sequence[str] = ()
) -> dict[str, Any]:
    out: dict[str, Any] = {"kind": kind}
    if clear in DEFAULT_HOSTS:
        out["proxy_default_host"] = True  # requests to the proxy itself, not to a site
    if kind == "host" and domains and recognised(clear, domains, ()):
        out["site_domain"] = True
    if kind != "ip" or not raw:
        return out
    internal = raw.get("internal")
    if isinstance(internal, bool):
        out["internal"] = internal
    if raw.get("own_address") is True:  # the site's own public address (ADR 0057)
        out["own_address"] = True
        return out
    if internal is True:
        sites = raw.get("serves_sites")
        if type(sites) is int and sites > 0:
            out["proxy_for_sites"] = min(sites, MAX_COUNT)
        if raw.get("zone") in ZONES:
            out["zone"] = raw["zone"]
        if raw.get("criticality") in CRITICALITIES:
            out["criticality"] = raw["criticality"]
    elif internal is False:
        country = raw.get("country")
        if isinstance(country, str) and COUNTRY.match(country):
            out["country"] = country
        network = _network_facts(raw.get("network"))
        if network is not None:
            out["network"] = network
    return out


_ORG_TEXT = re.compile(r"[^\w .,&()'/+-]")
SCANNERS = frozenset({"Censys", "Shodan"})  # the operators of data/research_scanners.yaml
PROXIES = frozenset({"Cloudflare"})  # proxy_ranges.OPERATORS


def _org_name(value: Any) -> str | None:
    """An organisation's name as DB-IP gives it: third-party text, so only plain
    characters, one line, at most 100."""
    if not isinstance(value, str):
        return None
    text = " ".join(_ORG_TEXT.sub("", " ".join(value.split())).split())[:100]
    return text or None


def _network_facts(raw: Any) -> dict[str, Any] | None:
    """Who announces an outside address (ADR 0070): each field a checked value, or
    "unknown" where seetact could not tell; never free text from a tool."""
    if not isinstance(raw, Mapping):
        return None
    asn = raw.get("asn")
    org = raw.get("organisation")
    scanner = raw.get("research_scanner")
    proxy = raw.get("proxy")
    return {
        "asn": asn
        if isinstance(asn, int) and not isinstance(asn, bool) and 0 < asn < 2**32
        else "unknown",
        "organisation": (_org_name(org) if org != "unknown" else None) or "unknown",
        "research_scanner": scanner if scanner in SCANNERS or scanner is False else "unknown",
        "proxy": proxy if proxy in PROXIES or proxy is False else "unknown",
    }


def _priority(
    events: Sequence[Mapping[str, Any]], correlations: Mapping[str, Sequence[Any]]
) -> list[Mapping[str, Any]]:
    """Most severe first, the correlated before the rest, then the newest."""
    return sorted(
        events,
        key=lambda ev: (
            -int(ev.get("severity") or 0),
            0 if correlations.get(str(ev["id"])) else 1,
            -_at(ev).timestamp(),
            str(ev["id"]),
        ),
    )


def _payload(
    events: Sequence[Mapping[str, Any]],
    chosen: Sequence[Mapping[str, Any]],
    correlations: Mapping[str, Sequence[Mapping[str, Any]]],
    facts: Mapping[str, Mapping[str, Any]],
    guides: Mapping[str, str],
    context: Context,
) -> tuple[dict[str, Any], _Aliases]:
    aliases = _Aliases()
    ordered = sorted(events, key=lambda ev: (_at(ev), str(ev["id"])))
    start, end = _at(ordered[0]), _at(ordered[-1])
    actor = aliases.address(ordered[0].get("actor"))
    sent: list[dict[str, Any]] = []
    for n, ev in enumerate(sorted(chosen, key=lambda ev: (_at(ev), str(ev["id"]))), 1):
        item: dict[str, Any] = {
            "ref": f"e{n}",
            "at_s": int((_at(ev) - start).total_seconds()),
            "category": str(ev.get("category") or "other")[:40],
            "type": str(ev["type"]) if TYPE.match(str(ev.get("type") or "")) else "other",
            "severity": int(ev.get("severity") or 0),
            "count": int(ev.get("count") or 1),
        }
        said = _said(ev)
        if said is not None:
            item["outcome"] = said
        for name in ("actor", "target", "peer"):
            alias = aliases.address(ev.get(name))
            if alias is not None and not (name == "peer" and alias == item.get("actor")):
                item[name] = alias  # a peer that is the actor adds nothing
        raw = ev.get("attributes") or {}
        if "target" not in item and raw.get("target_unverified") is True:
            # what was asked for, in kind only: the name itself is the requester's choice
            item["target_kind"] = (
                "proxy_default_host"
                if raw.get("requested_host") in DEFAULT_HOSTS
                else "unrecognised_name"
            )
        attributes: dict[str, Any] = {}
        accounts: dict[str, str] = {}
        for name, value in sorted((ev.get("attributes") or {}).items()):
            if name in ACCOUNT_NAMES or name.endswith(ACCOUNT_SUFFIXES):
                if value not in (None, ""):
                    label = name.removesuffix("_pseudonym").removesuffix("_ref")
                    accounts[label] = aliases.account(value)
            elif name == "ioc_context":
                ioc = _ioc_context(value)
                if ioc is not None:
                    attributes[name] = ioc
            elif name in ATTRIBUTES:
                kept = _attribute(name, value)
                if kept is not None and not (name in DEFAULT_FALSE and kept is False):
                    attributes[name] = kept
        if attributes:
            item["attributes"] = attributes
        scenario = _scenario(raw.get("scenario"), context.scenarios)
        if scenario is not None:
            item["scenario"] = scenario
        port = raw.get("dest_port")
        if type(port) is int and 0 < port < 65536:
            item["target_port"] = port
            if context.exposure is not None and context.exposure.read:
                item["port_is_public"] = f"{port}/tcp" in context.exposure.services or (
                    f"{port}/udp" in context.exposure.services
                )
        if accounts:
            item["accounts"] = accounts
        rules = sorted({str(h["rule"]) for h in correlations.get(str(ev["id"]), [])})
        if rules:
            item["rules"] = rules
        dismissed = ev.get("dismissed")
        if dismissed:
            category = str(dismissed.get("category") or "") if isinstance(dismissed, dict) else ""
            item["dismissed"] = category if DISMISSALS.match(category) else True
        if ev.get("expected"):
            item["expected"] = True
        item["_source"] = (str(ev.get("source") or ""), str(ev.get("source_class") or ""))
        sent.append(item)
    # a source name the admin wrote may hold an address or a name: then send the class
    clear_values = [v for v in aliases.clear.values() if len(v) >= 3]
    by_ref = sorted(chosen, key=lambda ev: (_at(ev), str(ev["id"])))
    for item, ev in zip(sent, by_ref, strict=True):
        matched = _ids_rule(ev, clear_values)
        if matched is not None:
            item["ids_rule"] = matched
        name, klass = item.pop("_source")
        if name and len(name) <= MAX_SOURCE and not any(v in name for v in clear_values):
            item["source"] = name
        elif klass:
            item["source"] = klass[:MAX_SOURCE]
        if klass:
            item["source_class"] = klass[:MAX_SOURCE]
    patterns: dict[str, dict[str, Any]] = {}
    for ev in ordered:
        for hit in correlations.get(str(ev["id"]), []):
            rule = str(hit["rule"])
            entry = {"rule": rule, "title": str(hit.get("title") or rule)[:120]}
            if guides.get(rule):
                entry["guide"] = str(guides[rule])[:120]
            patterns.setdefault(rule, entry)
    counted = [ev for ev in ordered if not ev.get("expected")]
    episode: dict[str, Any] = {
        "started_at": start.isoformat(),
        "duration_s": int((end - start).total_seconds()),
        "events": len(ordered),
        "count": sum(int(ev.get("count") or 1) for ev in ordered),
        "max_severity": max(int(ev.get("severity") or 0) for ev in ordered),
        "outcome": combined_outcome([_said(ev) for ev in counted]),
        "expected": sum(1 for ev in ordered if ev.get("expected")),
        "dismissed": sum(1 for ev in ordered if ev.get("dismissed")),
        "events_sent": len(sent),
        "events_omitted": len(ordered) - len(sent),
        "correlations": list(patterns.values()),
    }
    if actor is not None:
        episode["actor"] = actor
    episode.update(_context(context, ordered))
    actor_facts = facts.get(aliases.clear[actor]) if actor is not None else None
    proxy = ((actor_facts or {}).get("network") or {}).get("proxy")
    if isinstance(proxy, str) and proxy in PROXIES:
        # a CDN's address reported as the actor (ADR 0070): not the attacker
        episode["actor_is_proxy"] = True
    entities = {
        alias: _facts(
            kind,
            facts.get(aliases.clear[alias]) if kind == "ip" else None,
            aliases.clear[alias],
            context.site_domains,
        )
        for alias, kind in aliases.kinds.items()
    }
    return {
        "schema": SCHEMA,
        "episode": episode,
        "events": sent,
        "entities": entities,
    }, aliases


def _text(payload: Mapping[str, Any]) -> str:
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def build_input(
    events: Sequence[Mapping[str, Any]],
    *,
    correlations: Mapping[str, Sequence[Mapping[str, Any]]] | None = None,
    facts: Mapping[str, Mapping[str, Any]] | None = None,
    guides: Mapping[str, str] | None = None,
    context: Context | None = None,
    max_events: int = MAX_EVENTS,
    max_bytes: int = MAX_BYTES,
) -> TriageInput:
    """The triage input for the events of one episode (as the events API shows them).

    ``correlations``: event id -> the patterns it was part of (``rule``, ``title``);
    ``facts``: clear address -> ``internal``, ``zone``, ``criticality``, ``country``;
    ``guides``: rule id -> the title of its response guide;
    ``context``: what seetact already knows about the episode (``Context``).
    """
    if not events:
        raise ValueError("an episode has at least one event")
    correlations = correlations or {}
    facts = facts or {}
    guides = guides or {}
    context = context or Context()
    ranked = _priority(events, correlations)
    keep = min(max_events, len(ranked))
    while True:
        payload, aliases = _payload(events, ranked[:keep], correlations, facts, guides, context)
        text = _text(payload)
        if len(text.encode()) <= max_bytes or keep <= 1:
            break
        keep -= 1
    chosen = sorted(ranked[:keep], key=lambda ev: (_at(ev), str(ev["id"])))
    refs = frozenset(
        [item["ref"] for item in payload["events"]] + list(aliases.clear),
    )
    return TriageInput(
        payload=payload,
        text=text,
        sha256=hashlib.sha256(text.encode()).hexdigest(),
        refs=refs,
        event_ids=tuple(str(ev["id"]) for ev in chosen),
        aliases=dict(aliases.clear),
    )
