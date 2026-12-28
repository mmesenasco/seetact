# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Devices of the site that reached an address a public list names, as an IDS rule that
looks at the address alone reported it (ADR 0022, amendment of 2026-12-28).

How many devices did, how many addresses they reached and whose networks those are: facts
that help a person tell a service everybody uses from one device on its own. They prove
neither.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import select

from teufelsberg.db.models import Event
from teufelsberg.explain import CONTACT_TYPE
from teufelsberg.geoip import Organisation
from teufelsberg.network_context import organisation_of

if TYPE_CHECKING:
    from teufelsberg.runtime import Runtime

MAX_ROWS = 2000
TOP = 3


@dataclass(frozen=True)
class Contacts:
    devices: int
    addresses: int
    networks: tuple[str, ...] = ()  # organisations by name, the most reached first
    more_networks: int = 0
    unknown: int = 0  # addresses whose network is not known


def only_contacts(events: Iterable[Mapping[str, Any]]) -> bool:
    types = {str(e.get("type") or "") for e in events}
    return types == {CONTACT_TYPE}


async def contacts(runtime: Runtime, site_id: str, since: datetime, until: datetime) -> Contacts:
    async with runtime.sessionmaker() as s:
        rows = (
            await s.execute(
                select(Event.actor, Event.peer)
                .where(
                    Event.site_id == site_id,
                    Event.type == CONTACT_TYPE,
                    Event.received_at >= since,
                    Event.received_at <= until,
                    Event.actor.is_not(None),
                    Event.peer.is_not(None),
                )
                .distinct()
                .limit(MAX_ROWS)
            )
        ).all()
    return contacts_among(rows, lambda address: organisation_of(runtime, site_id, address))


def contacts_among(
    rows: Iterable[Any], organisation: Callable[[str], Organisation | None]
) -> Contacts:
    """What (device, address reached) pairs say together."""
    pairs = {(str(a), str(p)) for a, p in rows if a and p and a != p}
    reached = {p for _a, p in pairs}
    names: Counter[str] = Counter()
    unknown = 0
    for address in sorted(reached):
        org = organisation(address)
        if org is not None and org.name:
            names[org.name] += 1
        else:
            unknown += 1
    ranked = [n for n, _ in sorted(names.items(), key=lambda x: (-x[1], x[0]))]
    return Contacts(
        devices=len({a for a, _p in pairs}),
        addresses=len(reached),
        networks=tuple(ranked[:TOP]),
        more_networks=max(0, len(ranked) - TOP),
        unknown=unknown,
    )
