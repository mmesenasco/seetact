# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The data an investigation's checks read, built from a scenario (ADR 0060, point 8).

``seetact ai eval --role investigation`` cannot let the checks read the instance: a
scenario's events are not there, and must never be. Each labelled episode gets a world
of its own: a temporary SQLite database with the product's schema, holding what the
scenario says the site would hold at that moment, and removed afterwards:

- the events the engine replayed up to the episode, with their outcome and dismissals;
- the scenario's ``history``: older events, up to 90 days back, that only the checks see;
- the correlation hits, where the correlations check finds them;
- the inventory, with the addresses it runs on and the CVEs a catalogue matched;
- the scenario's ``assets``.

It answers the checks through ``CheckSource`` exactly as the instance would: the same
queries, the same tables. Retention is 90 days and there are no indicator lists (an
event's own list match is in its attributes, as the triage sees it).
"""

from __future__ import annotations

import tempfile
from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from teufelsberg.config import RetentionSettings, Settings
from teufelsberg.db.models import (
    Asset,
    Base,
    EngineInput,
    Event,
    InventoryItem,
    KevMatch,
    Site,
    Source,
)
from teufelsberg.engine.pipeline import CORRELATION_SOURCE
from teufelsberg.ingest.indicators import IndicatorIndex

if TYPE_CHECKING:
    from teufelsberg.engine.correlation.rules import Rule
    from teufelsberg.engine.scenarios import Scenario

SITE = "scenario"
RETENTION_DAYS = 90
CONFIG_VERSION = "scenario"


@dataclass(frozen=True)
class Hit:
    at: datetime
    rule: str
    members: tuple[str, ...]


@dataclass
class Replayed:
    """What the engine made of a scenario up to an episode: the events as the events API
    gives them (``teufelsberg.ai.eval._event``) and the correlation hits."""

    events: dict[str, dict[str, Any]] = field(default_factory=dict)
    hits: list[Hit] = field(default_factory=list)


@dataclass(frozen=True)
class _Ingest:
    indicators: IndicatorIndex


@dataclass(frozen=True)
class _Engine:
    rules: list[Rule]


@dataclass(frozen=True)
class _Retention:
    def retention(self) -> RetentionSettings:
        return RetentionSettings().model_copy(update={"events_days": RETENTION_DAYS})

    def domains(self, site: str) -> list[str]:
        return []  # scenarios name no site domain


@dataclass(frozen=True)
class World:
    """A ``CheckSource`` over one episode's temporary database."""

    sessionmaker: async_sessionmaker[AsyncSession]
    site_id: str
    rules: list[Rule]
    site_ids: Mapping[str, str] = field(default_factory=dict)
    # no site settings: no OT networks, which only the asset check would read
    settings: Settings = field(default_factory=lambda: Settings.model_construct(sites=[]))
    ingest: _Ingest = field(default_factory=lambda: _Ingest(IndicatorIndex(lambda _n: False)))
    settings_store: _Retention = field(default_factory=_Retention)

    @property
    def engine_service(self) -> _Engine:
        return _Engine(self.rules)


@asynccontextmanager
async def world(
    scenario: Scenario, replayed: Replayed, now: datetime, rules: list[Rule]
) -> AsyncIterator[World]:
    """The world of one episode as of ``now``; its database is gone on exit."""
    with tempfile.TemporaryDirectory(prefix="seetact-eval-") as folder:
        engine = create_async_engine(f"sqlite+aiosqlite:///{Path(folder) / 'world.db'}")
        try:
            async with engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)
            sessionmaker = async_sessionmaker(engine, expire_on_commit=False)
            async with sessionmaker.begin() as s:
                site_id = await _fill(s, scenario, replayed, now)
            yield World(sessionmaker, site_id, rules, site_ids={SITE: site_id})
        finally:
            await engine.dispose()


async def _fill(s: AsyncSession, scenario: Scenario, replayed: Replayed, now: datetime) -> str:
    site = Site(name=SITE)
    s.add(site)
    await s.flush()
    sources: dict[str, str] = {}
    for name, kind in scenario.sources.items():
        row = Source(
            site_id=site.id,
            plugin_type=kind,
            role="detector",
            mode="push",
            config_ref=name,
            expected_freshness_s=86400,
        )
        s.add(row)
        await s.flush()
        sources[name] = row.id
    for e in replayed.events.values():
        s.add(_event_row(site.id, sources, e))
    for n, item in enumerate(scenario.history):
        at = now - timedelta(days=item["days_ago"], hours=n % 24)
        s.add(_history_row(site.id, sources, item, at, n))
    for seq, hit in enumerate(replayed.hits, start=1):
        s.add(
            EngineInput(
                site_id=site.id,
                seq=seq,
                at=hit.at,
                kind="event",
                payload={
                    "source_id": CORRELATION_SOURCE,
                    "type": hit.rule,
                    "members": list(hit.members),
                },
                config_version=CONFIG_VERSION,
            )
        )
    for item in scenario.inventory or []:
        product = InventoryItem(
            site_id=site.id,
            vendor=item["vendor"],
            product=item["product"],
            version=item.get("version"),
            addresses=list(item.get("addresses") or []),
            hostnames=list(item.get("hostnames") or []),
            exposed=bool(item.get("exposed", False)),
            origin="config",
        )
        s.add(product)
        await s.flush()
        for cve in item["cves"]:
            s.add(
                KevMatch(
                    site_id=site.id,
                    inventory_item_id=product.id,
                    cve_id=cve,
                    first_seen_at=now - timedelta(days=1),
                    version_certain=bool(item.get("version")),
                    basis="product",
                )
            )
    for asset in scenario.assets:
        s.add(
            Asset(
                site_id=site.id,
                ip=asset.get("ip"),
                hostname=asset.get("hostname"),
                name=asset.get("name"),
                exposed=bool(asset.get("exposed", False)),
                criticality_override=asset.get("criticality"),
                seen_via=["declared"],
                first_seen_at=now - timedelta(days=60),
                last_seen_at=now,
                declared_at=now - timedelta(days=60),
            )
        )
    return site.id


def _event_row(site_id: str, sources: dict[str, str], e: dict[str, Any]) -> Event:
    at = datetime.fromisoformat(e["received_at"])
    attributes = dict(e.get("attributes") or {})
    if e.get("outcome"):
        attributes["outcome"] = e["outcome"]
    dismissed = e.get("dismissed") or {}
    return Event(
        id=e["id"],
        site_id=site_id,
        source_id=sources.get(e["source"]) or next(iter(sources.values())),
        observed_at=at,
        received_at=at,
        last_seen_at=at,
        count=int(e.get("count") or 1),
        category=e["category"],
        type=e["type"],
        severity=e.get("severity"),
        actor=e.get("actor"),
        actor_internal=bool(e.get("actor_internal")),
        target=e.get("target"),
        peer=e.get("peer"),
        attributes=attributes,
        dedup_key=e["id"],
        config_version=CONFIG_VERSION,
        dismissed_at=at if dismissed else None,
        dismissed_category=dismissed.get("category"),
    )


def _history_row(
    site_id: str, sources: dict[str, str], item: dict[str, Any], at: datetime, n: int
) -> Event:
    attributes: dict[str, Any] = {}
    if item.get("outcome"):
        attributes["outcome"] = item["outcome"]
    return Event(
        id=f"history-{n}",
        site_id=site_id,
        source_id=sources[item["source"]],
        observed_at=at,
        received_at=at,
        last_seen_at=at,
        count=int(item.get("count", 1)),
        category=item["category"],
        type=item["type"],
        severity=item.get("severity"),
        actor=item.get("actor"),
        actor_internal=bool(item.get("actor_internal", False)),
        target=item.get("target"),
        peer=item.get("peer"),
        attributes=attributes,
        dedup_key=f"history-{n}",
        config_version=CONFIG_VERSION,
    )
