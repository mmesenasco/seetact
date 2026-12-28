# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""EPSS (FIRST): how likely the vulnerabilities of the inventory are to be exploited.

KEV says a vulnerability *is* exploited; a vendor advisory says it *exists*.
EPSS estimates, every day, the probability that a CVE is exploited in the next
30 days. This core feed reads the daily score file and watches only the CVEs
that already matter to the site: those of its KEV matches and of the CSAF
advisories matched to its inventory. When one of them crosses the threshold
(default 10 %) an ``epss.high`` event tells the site that a known weakness of
its own has become likely to be used.

- One gzip CSV a day (``cve,epss,percentile`` after a ``#model_version…``
  comment), as FIRST recommends for anything beyond single lookups. At most
  20 MiB compressed and 200 MiB uncompressed, read as a stream.
- Only the watched CVEs are kept (``epss_score``), with whether they are above
  the threshold. Rising above raises one event; falling back is silent, and a
  later rise raises a new one.
- The first run of a site summarises what is already above in one
  ``epss.baseline`` event.
- Scores are FIRST's work: events carry ``source: FIRST EPSS`` and the model
  version, as FIRST asks for attribution.
"""

from __future__ import annotations

import csv
import gzip
import io
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, ClassVar, Literal

import httpx2 as httpx
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from teufelsberg.db.models import (
    CsafAdvisory,
    CsafMatch,
    EpssScore,
    InventoryItem,
    KevMatch,
)
from teufelsberg.feeds import CoreFeed, FeedCore
from teufelsberg.feeds.http import FeedError, get
from teufelsberg.i18n import N_
from teufelsberg.plugins.api import EventIn, OfflineFileRef, PluginContext

EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
MAX_COMPRESSED = 20 * 1024 * 1024
MAX_UNCOMPRESSED = 200 * 1024 * 1024
TIMEOUT_S = 120.0
ATTRIBUTION = "FIRST EPSS"
BASELINE_SHOWN = 50


class EpssOptions(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(
        default=EPSS_URL,
        pattern=r"^https://",
        max_length=2048,
        title=N_("Score file address"),
        description=N_("Where the daily EPSS score file is downloaded from."),
    )
    file: OfflineFileRef | None = Field(
        default=None,
        title=N_("Offline copy"),
        description=N_("A copy of the score file (.csv or .csv.gz), read instead of the address."),
    )
    threshold: float = Field(
        default=0.1,
        ge=0.01,
        le=1.0,
        title=N_("Alert threshold"),
        description=N_(
            "A watched CVE whose exploitation probability rises above this value raises an "
            "event; 0.1 is 10 %."
        ),
    )
    interval_h: int = Field(
        default=24,
        ge=6,
        le=168,
        title=N_("Check every"),
        description=N_("How often seetact fetches it again."),
    )


@dataclass(frozen=True)
class Scores:
    model_version: str
    score_date: str
    values: dict[str, tuple[float, float]]  # CVE -> (epss, percentile), watched CVEs only


def _lines(raw: bytes) -> Iterator[str]:
    """Text lines of a CSV or gzip CSV, refusing more than MAX_UNCOMPRESSED bytes."""
    if raw[:2] == b"\x1f\x8b":
        stream: io.BufferedIOBase = gzip.GzipFile(fileobj=io.BytesIO(raw))
    else:
        stream = io.BytesIO(raw)
    total = 0
    try:
        for line in stream:
            total += len(line)
            if total > MAX_UNCOMPRESSED:
                raise FeedError("the score file is larger than the limit", code="too_large")
            yield line.decode("utf-8", errors="replace")
    except (OSError, EOFError) as exc:
        raise FeedError("the score file is not a valid gzip file", code="invalid_file") from exc


def parse_scores(raw: bytes, watched: set[str]) -> Scores:
    model = date = ""
    values: dict[str, tuple[float, float]] = {}
    header_seen = False
    rows = 0
    for line in _lines(raw):
        if line.startswith("#"):
            for part in line[1:].strip().split(","):
                key, _, value = part.partition(":")
                if key.strip() == "model_version":
                    model = value.strip()[:40]
                elif key.strip() == "score_date":
                    date = value.strip()[:40]
            continue
        if not header_seen:
            if [c.strip() for c in line.split(",")][:3] != ["cve", "epss", "percentile"]:
                raise FeedError(
                    "the score file has no cve,epss,percentile header", code="invalid_file"
                )
            header_seen = True
            continue
        rows += 1
        cve, _, rest = line.partition(",")
        if cve not in watched:
            continue
        try:
            [row] = list(csv.reader([rest]))
            epss, percentile = float(row[0]), float(row[1])
        except (ValueError, IndexError):
            continue
        if 0.0 <= epss <= 1.0 and 0.0 <= percentile <= 1.0:
            values[cve] = (epss, percentile)
    if not header_seen or rows == 0:
        raise FeedError("the score file lists no scores", code="empty_file")
    return Scores(model or "unknown", date or "unknown", values)


def read_file(path: str) -> bytes:
    try:
        file = Path(path)
        if file.stat().st_size > MAX_COMPRESSED * 10:
            raise FeedError("the score file is larger than the limit", code="too_large")
        return file.read_bytes()
    except OSError as exc:
        raise FeedError(
            f"the score file cannot be read: {type(exc).__name__}", code="file_unreadable"
        ) from exc


# --- what is watched ------------------------------------------------------------------


@dataclass(frozen=True)
class Reason:
    item: InventoryItem
    via: str  # "kev" or the CSAF advisory id


async def watched(session: AsyncSession, site_id: str) -> dict[str, list[Reason]]:
    """CVE -> why it matters: KEV matches and CSAF advisories matched to the site."""
    items = {
        i.id: i
        for i in (
            await session.execute(select(InventoryItem).where(InventoryItem.site_id == site_id))
        ).scalars()
    }
    found: dict[str, list[Reason]] = {}
    for kev_match in (
        await session.execute(select(KevMatch).where(KevMatch.site_id == site_id))
    ).scalars():
        if kev_match.inventory_item_id in items:
            item = items[kev_match.inventory_item_id]
            found.setdefault(kev_match.cve_id, []).append(Reason(item, "kev"))
    rows = await session.execute(
        select(CsafMatch, CsafAdvisory)
        .join(CsafAdvisory, CsafAdvisory.tracking_id == CsafMatch.tracking_id)
        .where(CsafMatch.site_id == site_id, CsafAdvisory.site_id == site_id)
    )
    for csaf_match, advisory in rows.all():
        owner = items.get(csaf_match.inventory_item_id)
        if owner is None:
            continue
        for cve in advisory.cves or []:
            found.setdefault(str(cve), []).append(Reason(owner, advisory.tracking_id))
    return found


# --- evaluation -----------------------------------------------------------------------


@dataclass
class Evaluation:
    events: list[EventIn] = field(default_factory=list)
    rows: list[EpssScore] = field(default_factory=list)  # new rows
    updates: list[tuple[str, float, float, bool]] = field(default_factory=list)


def _label(item: InventoryItem) -> str:
    return f"{item.vendor} {item.product}"


def _severity(epss: float) -> int:
    return 60 if epss >= 0.5 else 50


async def evaluate(
    session: AsyncSession,
    site_id: str,
    scores: Scores,
    reasons: Mapping[str, list[Reason]],
    threshold: float,
    now: datetime,
) -> Evaluation:
    existing = {
        (r.inventory_item_id, r.cve_id): r
        for r in (
            await session.execute(select(EpssScore).where(EpssScore.site_id == site_id))
        ).scalars()
    }
    first_run = not existing
    result = Evaluation()
    baseline: list[tuple[str, str, float]] = []
    for cve in sorted(reasons):
        if cve not in scores.values:
            continue
        epss, percentile = scores.values[cve]
        above = epss >= threshold
        by_item: dict[str, list[Reason]] = {}
        for reason in reasons[cve]:
            by_item.setdefault(reason.item.id, []).append(reason)
        for item_id, item_reasons in sorted(by_item.items()):
            item = item_reasons[0].item
            row = existing.get((item_id, cve))
            rising = above and (row is None or not row.above)
            if row is None:
                result.rows.append(
                    EpssScore(
                        site_id=site_id,
                        inventory_item_id=item_id,
                        cve_id=cve,
                        epss=epss,
                        percentile=percentile,
                        above=above,
                        score_date=scores.score_date,
                        updated_at=now,
                    )
                )
            else:
                result.updates.append((row.id, epss, percentile, above))
            if not rising:
                continue
            if first_run:
                baseline.append((_label(item), cve, epss))
                continue
            result.events.append(
                EventIn(
                    category="vulnerability",
                    type="epss.high",
                    observed_at=now,
                    severity=_severity(epss),
                    target=f"{_label(item)} / {cve}"[:255],
                    attributes={
                        "cve": cve,
                        "epss": round(epss, 5),
                        "percentile": round(percentile, 5),
                        "threshold": threshold,
                        "via": sorted({r.via for r in item_reasons})[:10],
                        "exposed": item.exposed,
                        "score_date": scores.score_date,
                        "model_version": scores.model_version,
                        "source": ATTRIBUTION,
                        "inventory_item_id": item_id,
                    },
                )
            )
    if baseline:
        result.events.append(
            EventIn(
                category="vulnerability",
                type="epss.baseline",
                observed_at=now,
                severity=40,
                attributes={
                    "count": len(baseline),
                    "items": [
                        {"item": label, "cve": cve, "epss": round(epss, 5)}
                        for label, cve, epss in baseline[:BASELINE_SHOWN]
                    ],
                    "truncated": len(baseline) > BASELINE_SHOWN,
                    "threshold": threshold,
                    "score_date": scores.score_date,
                    "model_version": scores.model_version,
                    "source": ATTRIBUTION,
                },
            )
        )
    return result


async def record(session: AsyncSession, evaluation: Evaluation, now: datetime) -> None:
    session.add_all(evaluation.rows)
    for row_id, epss, percentile, above in evaluation.updates:
        row = await session.get(EpssScore, row_id)
        if row is not None:
            row.epss, row.percentile, row.above, row.updated_at = epss, percentile, above, now
    await session.flush()


# --- the feed -------------------------------------------------------------------------


class EpssFeed(CoreFeed):
    name: ClassVar[str] = "epss"
    version: ClassVar[str] = "1"
    mode: ClassVar[Literal["push", "pull"]] = "pull"
    source_class: ClassVar[str] = "vulnerability-feed"
    title: ClassVar[str] = "EPSS exploit likelihood (FIRST)"
    short_title: ClassVar[str] = "EPSS"
    tagline: ClassVar[str] = "How likely each matched CVE is to be exploited"
    summary: ClassVar[str] = (
        "Daily exploit-likelihood scores from FIRST for the vulnerabilities already "
        "matched to your inventory."
    )
    options_model = EpssOptions

    def default_freshness_s(self, options: Mapping[str, Any]) -> int:
        return (2 * int(options.get("interval_h", 24)) + 1) * 3600

    async def run_feed(self, ctx: PluginContext, core: FeedCore) -> None:
        interval_s = int(ctx.options["interval_h"]) * 3600
        async with httpx.AsyncClient(
            timeout=TIMEOUT_S,
            follow_redirects=True,  # the published address redirects
            max_redirects=3,
            headers={"User-Agent": "teufelsberg-epss"},
        ) as http:
            while True:
                await self.poll(ctx, core, http)
                if await core.wait_next(ctx, interval_s):
                    return

    async def poll(self, ctx: PluginContext, core: FeedCore, http: httpx.AsyncClient) -> None:
        options = EpssOptions.model_validate(dict(ctx.options))
        now = datetime.now(UTC)
        async with core.sessionmaker() as s:
            reasons = await watched(s, core.site_id)
        try:
            raw = (
                read_file(str(options.file))
                if options.file
                else await get(http, options.url, MAX_COMPRESSED)
            )
            scores = parse_scores(raw, set(reasons))
        except FeedError as exc:
            await core.report(ctx, exc)
            return
        async with core.sessionmaker() as s:
            evaluation = await evaluate(s, core.site_id, scores, reasons, options.threshold, now)
        if evaluation.events:
            await ctx.submit(evaluation.events)
        else:
            await ctx.heartbeat()
        async with core.sessionmaker.begin() as s:
            await record(s, evaluation, now)
