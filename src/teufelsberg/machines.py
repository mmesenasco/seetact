# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""One machine, one name (ADR 0053, amended 2026-12-26).

One tool names a server by its address, another by the site its reverse proxy publishes.
A person says which names and addresses are one device (``other_names``), and which sites
a device serves from behind a proxy (``serves``). The links are used when events are
read and when the level weighs them (ADR 0076), and never written on an event.

A site published by a reverse proxy belongs to the proxy: that is the machine a visitor
reached. The server behind it is named beside it, never in its place.

Only what a person said, and the device's own address, make a link. A host name a device
gave itself (DHCP) does not: it would let the device pass for another one.

:func:`proposals` finds names that several addresses reached within a minute or two of another
one, as different tools saw it. It proposes; a person confirms.
"""

from __future__ import annotations

import ipaddress
from collections import defaultdict
from collections.abc import Callable, Collection, Iterable, Mapping, MutableMapping, Sequence
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from teufelsberg.db.models import Asset, Event, NamePairRefused
from teufelsberg.episodes import happened
from teufelsberg.hosts import DEFAULT_HOSTS

WINDOW = timedelta(days=7)
TOGETHER_S = 60
MIN_ACTORS = 3
# The next best address must have at most this share of the best one's: an address that
# sweeps the network touches every machine in the same minute
MAX_SECOND = 0.5
MAX_ROWS = 20_000
MAX_PROPOSALS = 10


def key_of(name: Any) -> str:
    """A name as two tools would agree on it: an address in short form, without a port;
    a host name in lower case."""
    text = str(name or "").strip()
    host = text
    if text.startswith("[") and "]" in text:
        host = text[1:].partition("]")[0]
    elif text.count(":") == 1:
        host = text.partition(":")[0]
    try:
        return ipaddress.ip_address(host).compressed
    except ValueError:
        return host.rstrip(".").lower()


def _is_address(key: str) -> bool:
    try:
        ipaddress.ip_address(key)
    except ValueError:
        return False
    return True


class Machines:
    """The devices of one site that a person named, by every name they answer to."""

    def __init__(self, assets: Iterable[Asset]) -> None:
        self.by_name: dict[str, Asset] = {}
        self._behind: dict[str, list[Asset]] = defaultdict(list)
        assets = sorted(assets, key=lambda a: (a.first_seen_at, a.id))
        for a in assets:
            if a.ip and a.declared_at is not None:
                self.by_name.setdefault(key_of(a.ip), a)
        for a in assets:
            for name in a.other_names or []:
                self.by_name.setdefault(key_of(name), a)
            for name in a.serves or []:
                self._behind[key_of(name)].append(a)
        for a in assets:  # a device nobody named, last: a person's word comes first
            if a.ip:
                self.by_name.setdefault(key_of(a.ip), a)

    def get(self, name: Any) -> Asset | None:
        return self.by_name.get(key_of(name)) if name else None

    def name_of(self, name: Any) -> str | None:
        """The one name of the device ``name`` belongs to: its address, else the first name
        a person gave it. None for a device nobody knows."""
        asset = self.get(name)
        return None if asset is None else asset.ip or next(iter(asset.other_names or []), None)

    def behind(self, name: Any) -> list[Asset]:
        """The devices that serve a site from behind the machine it is reached on."""
        machine = self.get(name)
        return [a for a in self._behind.get(key_of(name), []) if a is not machine]

    def all_names(self, names: Iterable[Any]) -> set[str]:
        """``names``, and every other name of the same machines."""
        found: set[str] = set()
        for name in names:
            if not name:
                continue
            found.add(str(name))
            asset = self.get(name)
            if asset is not None:
                found |= {str(n) for n in (asset.ip, *(asset.other_names or [])) if n}
        return found

    def places(self, targets: Sequence[Any]) -> list[dict[str, Any]]:
        """The named devices behind ``targets``, each with the names it was reached by."""
        out: dict[str, dict[str, Any]] = {}
        for t in targets:
            asset = self.get(t)
            if asset is None or not asset.name:
                continue
            place = out.setdefault(asset.id, {"id": asset.id, "name": asset.name, "targets": []})
            if t not in place["targets"]:
                place["targets"].append(t)
        return list(out.values())

    def served(self, targets: Sequence[Any]) -> list[dict[str, Any]]:
        """The sites among ``targets`` that a named device serves from behind a proxy."""
        out = []
        for t in dict.fromkeys(targets):
            by = [{"id": a.id, "name": a.name} for a in self.behind(t) if a.name]
            if by:
                out.append({"site": t, "by": by})
        return out


async def machines_of(s: AsyncSession, site_id: str, names: Iterable[Any] = ()) -> Machines:
    """The site's declared devices, and those the given addresses belong to."""
    keys = sorted({k for k in (key_of(n) for n in names if n) if _is_address(k)})[:500]
    rows = await s.scalars(
        select(Asset).where(
            Asset.site_id == site_id,
            or_(Asset.declared_at.is_not(None), Asset.ip.in_(keys)),
        )
    )
    return Machines(rows.all())


def mark(episodes: Iterable[MutableMapping[str, Any]], machines: Mapping[str, Machines]) -> None:
    """Say on each episode which devices it reached; ``machines`` by site name."""
    for ep in episodes:
        found = machines.get(str(ep.get("site") or ""))
        ep["machines"] = found.places(ep["targets"]) if found else []
        ep["served_by"] = found.served(ep["targets"]) if found else []


# --- proposals -------------------------------------------------------------------------------

Seen = tuple[str, str, str, datetime]  # actor, target, source, when it happened


def proposals(
    seen: Iterable[Seen],
    machines: Machines,
    *,
    internal: Callable[[str], bool],
    own: Callable[[str], bool],
    refused: Collection[tuple[str, str]] = (),
) -> list[dict[str, Any]]:
    """Names that look like another name of a machine, the most supported first.

    ``internal``: an address of the site's networks; ``own``: one of its public ones."""
    by_actor: dict[str, dict[int, set[tuple[str, str]]]] = defaultdict(lambda: defaultdict(set))
    for actor, target, source, at in seen:
        key = key_of(target)
        if key and key not in DEFAULT_HOSTS:
            by_actor[actor][int(at.timestamp()) // TOGETHER_S].add((key, source))

    def place(key: str) -> str | None:
        """The machine an address stands for: its device, or a public address by itself."""
        asset = machines.get(key)
        if asset is not None:
            return asset.id
        return key if _is_address(key) and own(key) else None

    actors: dict[tuple[str, str], set[str]] = defaultdict(set)
    tools: dict[tuple[str, str], set[str]] = defaultdict(set)
    for actor, minutes in by_actor.items():
        for minute, here in minutes.items():
            near = here | minutes.get(minute - 1, set()) | minutes.get(minute + 1, set())
            for name, source in here:
                if machines.get(name) is not None or internal(name):
                    continue  # already somebody's name, or a device of its own
                if _is_address(name) and not own(name):
                    continue
                for other, other_source in near:
                    where = place(other)
                    if other_source == source or where is None or where == name:
                        continue
                    if _is_address(name) and where == other:
                        continue  # two public addresses say nothing of a machine
                    actors[(name, where)].add(actor)
                    tools[(name, where)] |= {source, other_source}

    by_id = {a.id: a for a in machines.by_name.values()}
    ranked: dict[str, list[tuple[int, str]]] = defaultdict(list)
    for (name, where), who in actors.items():
        ranked[name].append((len(who), where))
    out: list[dict[str, Any]] = []
    for name, found in ranked.items():
        # a device when there is one; else the public address the site is reached at
        for group in (
            [f for f in found if f[1] in by_id],
            [f for f in found if f[1] not in by_id],
        ):
            group.sort(key=lambda f: (-f[0], f[1]))
            if not group or group[0][0] < MIN_ACTORS:
                continue
            count, where = group[0]
            clear = len(group) < 2 or group[1][0] <= count * MAX_SECOND
            if clear and (name, where) not in refused:
                asset = by_id.get(where)
                out.append(
                    {
                        "name": name,
                        "with": where,
                        "address": asset.ip if asset is not None else where,
                        "device": None
                        if asset is None
                        else {"id": asset.id, "name": asset.name, "managed_by": asset.declared_by},
                        "actors": count,
                        "sources": sorted(tools[(name, where)]),
                    }
                )
            break
    return sorted(out, key=lambda p: (-p["actors"], p["name"]))[:MAX_PROPOSALS]


async def read_proposals(
    s: AsyncSession,
    site_id: str,
    now: datetime,
    *,
    internal: Callable[[str], bool],
    own: Callable[[str], bool],
) -> list[dict[str, Any]]:
    """What the last seven days propose for a site. Outside addresses only: a device of
    the site talks to many others in the same minute."""
    rows = (
        await s.execute(
            select(Event.actor, Event.target, Event.source_id, Event.received_at, Event.observed_at)
            .where(
                Event.site_id == site_id,
                Event.received_at > now - WINDOW,
                Event.actor.is_not(None),
                Event.target.is_not(None),
                Event.actor_internal.is_(False),
                Event.category != "correlation",
            )
            .order_by(Event.received_at.desc())
            .limit(MAX_ROWS)
        )
    ).all()
    seen: list[Seen] = [
        (str(actor), str(target), str(source), happened(received, observed))
        for actor, target, source, received, observed in rows
        if not own(str(actor))
    ]
    if not seen:
        return []
    refused = {
        (r.name, r.other)
        for r in await s.scalars(select(NamePairRefused).where(NamePairRefused.site_id == site_id))
    }
    machines = await machines_of(s, site_id, {t for _a, t, _s, _w in seen})
    return proposals(seen, machines, internal=internal, own=own, refused=refused)
