# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The new count of ADR 0076 beside the present one, which keeps deciding.

Every fifteen minutes the inputs the level engine recorded are read again, in order, by an engine
with the new count. It writes only to its own two tables: where it is, and the periods in
which the two levels differed, each with what each count had to say. Nothing reads them
except the page and the endpoint that show them, and nothing here can fail the engine
that decides: it runs after it, on what it left in the log.

A period holds counts, names of tools and ids of triggers, never an address.
"""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

from sqlalchemy import delete, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from teufelsberg.db.models import EngineInput, LevelChange, LevelComparison, LevelShadow, new_id
from teufelsberg.engine.model import EventRepeated, EventSeen, Input
from teufelsberg.engine.reach_count import COUNT_VERSION, ReachEngine
from teufelsberg.engine.service import load_input
from teufelsberg.logging import get_logger
from teufelsberg.machines import Machines, machines_of

if TYPE_CHECKING:
    from teufelsberg.runtime import Runtime

FIRST_S = 60  # after a start
# As often as the engine that decides writes its own state: it can be large, and a
# comparison read over weeks needs no more.
SWEEP_S = 900
BATCH = 5000
YIELD_EVERY = 20  # inputs worked out before other tasks get their turn
# A log whose beginning is past retention: until the longest-lived evidence is known
# again the two counts are not compared.
WARM_UP = timedelta(days=3)
log = get_logger(__name__)


@dataclass
class Present:
    """What the count that decides said last."""

    level: int = 1
    says: dict[str, Any] = field(default_factory=dict)


@dataclass
class Period:
    id: str
    started_at: datetime
    current: int
    proposed: int
    reason: dict[str, Any]
    ended_at: datetime | None = None
    new: bool = True


@dataclass
class SiteShadow:
    engine: ReachEngine
    since: datetime
    seq: int = 0
    at: datetime | None = None
    present: Present = field(default_factory=Present)
    open: Period | None = None


def _utc(value: datetime) -> datetime:
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


def present_of(row: LevelChange) -> Present:
    tools = [
        str(c.get("source"))
        for c in row.contributions or []
        if c.get("dimension") == "evidence" and c.get("class") != "correlation"
    ]
    return Present(
        row.to_level,
        {
            "template": row.reason_template,
            "triggers": list((row.reason_params or {}).get("triggers") or []),
            "tools": sorted(set(tools)),
        },
    )


def same_machine(inp: Input, machines: Machines) -> Input:
    """Its target by one name, whatever name the tool used (ADR 0053)."""
    if not isinstance(inp, EventSeen | EventRepeated) or not inp.target:
        return inp
    asset = machines.get(inp.target)
    if asset is None:
        return inp
    name = asset.ip or next(iter(asset.other_names or []), None) or inp.target
    return replace(inp, target=str(name)) if name != inp.target else inp


class LevelShadowBook:
    def __init__(self, runtime: Runtime) -> None:
        self.runtime = runtime
        self.sites: dict[str, SiteShadow] = {}

    @property
    def version(self) -> str:
        service = self.runtime.engine_service
        return f"{COUNT_VERSION}:{service.version}" if service is not None else COUNT_VERSION

    async def sweep(self) -> None:
        """Bring every site's shadow up to the end of the input log."""
        if self.runtime.engine_service is None:
            return
        for site_id in sorted(self.runtime.site_ids.values()):
            while await self._batch(site_id):
                pass

    async def _batch(self, site_id: str) -> bool:
        """One batch: read, work out with no session open, write. Whether more is left."""
        async with self.runtime.sessionmaker() as s:
            site = self.sites.get(site_id) or await self._load(s, site_id)
            if site is None:
                return False
            rows = (
                await s.scalars(
                    select(EngineInput)
                    .where(EngineInput.site_id == site_id, EngineInput.seq > site.seq)
                    .order_by(EngineInput.seq)
                    .limit(BATCH)
                )
            ).all()
            if not rows:
                return False
            changes = (
                await s.scalars(
                    select(LevelChange)
                    .where(
                        LevelChange.site_id == site_id,
                        LevelChange.at >= rows[0].at,
                        LevelChange.at <= rows[-1].at,
                    )
                    .order_by(LevelChange.seq)
                )
            ).all()
            machines = await machines_of(s, site_id)
        # until the batch is written, a failure starts again from what is stored
        self.sites.pop(site_id, None)
        periods = await self._work_out(site, rows, changes, machines)
        await self._write(site_id, site, periods)
        self.sites[site_id] = site
        return len(rows) == BATCH

    async def _load(self, s: AsyncSession, site_id: str) -> SiteShadow | None:
        service = self.runtime.engine_service
        assert service is not None
        stored = await s.get(LevelShadow, site_id)
        if stored is not None and stored.version == self.version:
            site = SiteShadow(
                ReachEngine.restore(service.config, stored.state),
                _utc(stored.since),
                stored.input_seq,
                _utc(stored.at),
                Present(stored.current, dict(stored.says)),
            )
            row = await s.scalar(
                select(LevelComparison).where(
                    LevelComparison.site_id == site_id, LevelComparison.ended_at.is_(None)
                )
            )
            if row is not None:
                site.open = Period(
                    row.id, _utc(row.started_at), row.current, row.proposed, row.reason, new=False
                )
            return site
        first = await s.scalar(
            select(EngineInput)
            .where(EngineInput.site_id == site_id)
            .order_by(EngineInput.seq)
            .limit(1)
        )
        if first is None:
            return None
        start = _utc(first.at)
        engine = ReachEngine(service.config)
        if first.seq == 1:
            return SiteShadow(engine, start)
        for inp in await service.sources_as_of(s, site_id, engine, start):
            engine.apply(inp)
        engine.state.started_at = start - timedelta(seconds=service.config.population.max)
        prior = await s.scalar(
            select(LevelChange)
            .where(LevelChange.site_id == site_id, LevelChange.at < start)
            .order_by(LevelChange.seq.desc())
            .limit(1)
        )
        present = present_of(prior) if prior is not None else Present()
        return SiteShadow(engine, start + WARM_UP, first.seq - 1, present=present)

    async def _work_out(
        self,
        site: SiteShadow,
        rows: Sequence[EngineInput],
        changes: Sequence[LevelChange],
        machines: Machines,
    ) -> list[Period]:
        engine = site.engine
        waiting = list(changes)
        periods: list[Period] = []
        for i, row in enumerate(rows):
            inp = load_input(row.kind, row.payload)
            engine.apply(same_machine(inp, machines))
            site.seq, site.at = row.seq, inp.at
            while waiting and _utc(waiting[0].at) <= inp.at:
                site.present = present_of(waiting.pop(0))
            if engine.state.latched and site.present.level < 5:
                # a person can acknowledge only the level that is shown
                engine.state.acknowledged = True
            last = i + 1 == len(rows)
            if last or _utc(rows[i + 1].at) > inp.at:  # everything of this moment is in
                periods.extend(self._compare(site, inp.at))
            if i % YIELD_EVERY == YIELD_EVERY - 1:
                await asyncio.sleep(0)
        return periods

    @staticmethod
    def _compare(site: SiteShadow, now: datetime) -> list[Period]:
        """The periods that began or ended at ``now``."""
        if now < site.since:
            return []
        pair = (site.present.level, site.engine.level)
        was = site.open
        if was is not None and (was.current, was.proposed) == pair:
            return []
        out: list[Period] = []
        if was is not None:
            was.ended_at = now
            out.append(was)
            site.open = None
        if pair[0] != pair[1]:
            triggers = sorted({t.id for t in site.engine.state.triggers})
            reason = {
                "present": site.present.says,
                "new": {
                    "triggers": triggers,
                    "parts": site.engine.make_up(now),
                    "knocks": site.engine.knocks_before(now),
                },
            }
            site.open = Period(new_id(), now, *pair, reason)
            out.append(site.open)
        return out

    async def _write(self, site_id: str, site: SiteShadow, periods: Sequence[Period]) -> None:
        async with self.runtime.sessionmaker.begin() as s:
            stored = await s.get(LevelShadow, site_id)
            if stored is None or stored.version != self.version:
                await s.execute(delete(LevelComparison).where(LevelComparison.site_id == site_id))
            if stored is None:
                stored = LevelShadow(site_id=site_id)
                s.add(stored)
            stored.version = self.version
            stored.since = site.since
            stored.input_seq = site.seq
            stored.at = site.at or site.since
            stored.current = site.present.level
            stored.proposed = site.engine.level
            stored.says = site.present.says
            stored.state = site.engine.snapshot()
            for p in {p.id: p for p in periods}.values():
                if p.new:
                    s.add(
                        LevelComparison(
                            id=p.id,
                            site_id=site_id,
                            started_at=p.started_at,
                            ended_at=p.ended_at,
                            current=p.current,
                            proposed=p.proposed,
                            reason=p.reason,
                        )
                    )
                    p.new = False
                else:
                    await s.execute(
                        update(LevelComparison)
                        .where(LevelComparison.id == p.id)
                        .values(ended_at=p.ended_at)
                    )


async def purge(s: AsyncSession, site_id: str, before: datetime) -> None:
    """Periods over before the events they speak of were deleted go with them."""
    await s.execute(
        delete(LevelComparison).where(
            LevelComparison.site_id == site_id, LevelComparison.ended_at < before
        )
    )


async def comparison(
    s: AsyncSession, site_id: str, now: datetime, days: int
) -> dict[str, Any] | None:
    """How the two counts compare over the last ``days``; None before the first look."""
    stored = await s.get(LevelShadow, site_id)
    if stored is None:
        return None
    end = _utc(stored.at)
    since = max(_utc(stored.since), now - timedelta(days=days))
    rows = (
        await s.scalars(
            select(LevelComparison)
            .where(
                LevelComparison.site_id == site_id,
                or_(LevelComparison.ended_at.is_(None), LevelComparison.ended_at > since),
            )
            .order_by(LevelComparison.started_at.desc())
        )
    ).all()
    total = max((end - since).total_seconds(), 0.0)
    lower = higher = 0.0
    differences = []
    for r in rows:
        start, stop = _utc(r.started_at), _utc(r.ended_at) if r.ended_at else None
        seconds = max(0.0, (min(stop or end, end) - max(start, since)).total_seconds())
        if r.proposed < r.current:
            lower += seconds
        else:
            higher += seconds
        differences.append(
            {
                "started_at": start.isoformat(),
                "ended_at": stop.isoformat() if stop else None,
                "current": r.current,
                "proposed": r.proposed,
                "reason": r.reason,
            }
        )
    return {
        "count_version": COUNT_VERSION,
        "since": since.isoformat(),
        "until": end.isoformat(),
        "ready": end > since,
        "current": stored.current,
        "proposed": stored.proposed,
        "share": {
            "same": round((total - lower - higher) / total, 4) if total else None,
            "lower": round(lower / total, 4) if total else None,
            "higher": round(higher / total, 4) if total else None,
        },
        "differences": differences,
    }
