# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""``seetact ai audit``: check that the stored triage requests hold no clear
personal value.

Every request sent to a provider is stored as ``ai_triage.input``; an investigation
(ADR 0060) also sends the results of its checks, stored as ``ai_check`` rows, which are
read with it. The check reads each request with the events of its episode and looks
for:

- **known values**: the episode's actor, peer and target (the host part too) and its
  account values, as a whole string or a word inside one;
- **addresses**: any IPv4 or IPv6 address written out, whoever it belongs to.

A finding names the triage, the place in the request and the kind of value, never the
value itself: the report may end up in a ticket.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import and_, or_, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from teufelsberg.ai.episode_input import ACCOUNT_NAMES
from teufelsberg.db.models import AiCheck, AiTriage, Event

BATCH = 200
# shorter values ("fw", "web") are too common in ordinary words to look for inside text;
# a whole string equal to one is still found
MIN_WORD = 4
_V4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?![\w.])")
_V6 = re.compile(r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?:/\d{1,3})?(?![\w:])")


@dataclass(frozen=True)
class Finding:
    triage_id: str
    created_at: datetime
    path: str  # where in the request, e.g. events[0].actor
    kind: str  # address | known_value


@dataclass
class Report:
    checked: int = 0
    findings: list[Finding] = field(default_factory=list)


def _strings(value: Any, path: str = "") -> Iterator[tuple[str, str]]:
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, dict):
        for k, v in value.items():
            key = str(k)
            child = f"{path}.{key}" if path else key
            yield path or "(key)", key  # a key could carry a value too
            yield from _strings(v, child)
    elif isinstance(value, list):
        for i, v in enumerate(value):
            yield from _strings(v, f"{path}[{i}]")


def _is_address(text: str) -> bool:
    for pattern in (_V4, _V6):
        for found in pattern.findall(text):
            try:
                ipaddress.ip_network(found, strict=False)
            except ValueError:
                continue
            if ":" in found and found.count(":") < 2:
                continue
            return True
    return False


def _known(events: list[Event]) -> set[str]:
    out: set[str] = set()
    for e in events:
        for value in (e.actor, e.peer, e.target):
            if value:
                out.add(value)
                host = value.rsplit(":", 1)[0] if value.count(":") == 1 else value
                out.add(host)
        for name in ACCOUNT_NAMES:
            value = (e.attributes or {}).get(name)
            if isinstance(value, str) and value:
                out.add(value)
    return {v for v in out if v.strip()}


def _contains(text: str, value: str) -> bool:
    if text == value:
        return True
    if len(value) < MIN_WORD:
        return False
    return re.search(rf"(?<![\w.-]){re.escape(value)}(?![\w-])", text) is not None


def check(triage_id: str, created_at: datetime, payload: Any, known: set[str]) -> list[Finding]:
    """The clear values in one stored request: at most one finding per place."""
    out: list[Finding] = []
    for path, text in _strings(payload):
        kind = None
        if _is_address(text):
            kind = "address"
        elif any(_contains(text, v) for v in known):
            kind = "known_value"
        if kind is not None:
            out.append(Finding(triage_id, created_at, path, kind))
    return out


async def _events(s: AsyncSession, ids: list[str]) -> list[Event]:
    if not ids:
        return []
    return list(await s.scalars(select(Event).where(Event.id.in_(ids))))


async def audit(sessionmaker: async_sessionmaker[AsyncSession], since: datetime | None) -> Report:
    """Every stored request since ``since`` (all when None), oldest first, in batches."""
    report = Report()
    after: tuple[datetime, str] | None = None
    while True:
        q = select(AiTriage).where(AiTriage.input.is_not(None))
        if since is not None:
            q = q.where(AiTriage.created_at >= since)
        if after is not None:
            q = q.where(
                or_(
                    AiTriage.created_at > after[0],
                    and_(AiTriage.created_at == after[0], AiTriage.id > after[1]),
                )
            )
        q = q.order_by(AiTriage.created_at, AiTriage.id).limit(BATCH)
        async with sessionmaker() as s:
            rows = list(await s.scalars(q))
            for row in rows:
                events = await _events(s, list(row.event_ids or []))
                report.checked += 1
                known = _known(events)
                report.findings.extend(check(row.id, row.created_at, row.input, known))
                if row.role == "investigation":
                    sent = {
                        c.ref: {"params": c.params, "result": c.result}
                        for c in await s.scalars(
                            select(AiCheck).where(AiCheck.investigation_id == row.id)
                        )
                    }
                    report.findings.extend(check(row.id, row.created_at, {"checks": sent}, known))
        if len(rows) < BATCH:
            return report
        after = (rows[-1].created_at, rows[-1].id)
