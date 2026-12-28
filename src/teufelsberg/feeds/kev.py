# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""CISA Known Exploited Vulnerabilities, matched against the inventory.

- Fetched daily (jittered) from the CISA JSON feed (public domain) with
  ``If-None-Match``, or read from a file for offline sites; at most 10 MiB, schema
  validated. A catalogue that cannot be fetched or trusted marks the source
  failing and, once old enough, stale: never "no vulnerabilities".
- Matching: (vendor, product) or an inventory alias, case-insensitive with single
  spaces, against the catalogue's ``vendorProject`` / ``product``. KEV carries no
  version ranges, so with a declared version every match is ``version_certain =
  false`` and weighs less.
- Baseline: an item's first evaluation records what is already listed as one
  summary event (``kev.baseline``); afterwards each new entry is one ``kev.match``.
- Events are handed over before the matches are recorded: an interruption
  between the two repeats an event, it never loses one.
"""

from __future__ import annotations

import json
import ssl
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Annotated, Any, ClassVar, Literal

import httpx2 as httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from teufelsberg.config import normalise_name
from teufelsberg.db.engine import add_new
from teufelsberg.db.models import InventoryItem, KevMatch
from teufelsberg.feeds import CoreFeed, FeedCore
from teufelsberg.feeds import nvd as nvd_lookup
from teufelsberg.feeds.http import FeedError, answered
from teufelsberg.feeds.names import replace_names
from teufelsberg.feeds.nvd import NvdRange, affected
from teufelsberg.i18n import N_
from teufelsberg.plugins.api import EventIn, FileRef, OfflineFileRef, PluginContext

CISA_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
MAX_BYTES = 10 * 1024 * 1024
MAX_ENTRIES = 20_000
TIMEOUT_S = 60.0
SEVERITY_CERTAIN = 60
SEVERITY_UNCERTAIN = 45
RANSOMWARE_BONUS = 10
SEVERITY_BASELINE = 40
BASELINE_CVES_SHOWN = 50


# --- options --------------------------------------------------------------------------


class KevOptions(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(
        default=CISA_URL,
        pattern=r"^https?://",
        max_length=2048,
        title=N_("Catalogue address"),
        description=N_("Where the CISA catalogue of exploited vulnerabilities is downloaded from."),
    )
    file: OfflineFileRef | None = Field(
        default=None,
        title=N_("Offline copy"),
        description=N_("A copy of the catalogue, read instead of the address."),
    )
    interval_h: int = Field(
        default=24,
        ge=1,
        le=168,
        title=N_("Check every"),
        description=N_("How often seetact fetches it again."),
    )
    nvd_key_file: FileRef | None = Field(
        default=None,
        title=N_("NVD API key"),
        description=N_(
            "Optional: lets seetact ask NVD about products with a CPE ten times faster."
        ),
    )


# --- catalogue ------------------------------------------------------------------------


class _Entry(BaseModel):
    model_config = ConfigDict(extra="ignore")
    cveID: Annotated[str, Field(pattern=r"^CVE-\d{4}-\d{4,7}$")]
    vendorProject: Annotated[str, Field(min_length=1, max_length=200)]
    product: Annotated[str, Field(min_length=1, max_length=200)]
    vulnerabilityName: Annotated[str, Field(max_length=500)] = ""
    dateAdded: date
    knownRansomwareCampaignUse: Annotated[str, Field(max_length=20)] = "Unknown"


class _Catalogue(BaseModel):
    model_config = ConfigDict(extra="ignore")
    catalogVersion: Annotated[str, Field(min_length=1, max_length=40)]
    vulnerabilities: list[_Entry] = Field(max_length=MAX_ENTRIES)

    @model_validator(mode="after")
    def _names(self) -> _Catalogue:
        for entry in self.vulnerabilities:
            if not normalise_name(entry.vendorProject) or not normalise_name(entry.product):
                raise ValueError("blank vendor or product")
        return self


@dataclass(frozen=True)
class Entry:
    cve: str
    vendor: str
    product: str
    name: str
    date_added: date
    ransomware: bool


@dataclass(frozen=True)
class Catalogue:
    version: str
    entries: list[Entry]


def parse_catalogue(body: bytes) -> Catalogue:
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise FeedError("the catalogue is not JSON", code="not_json") from exc
    try:
        parsed = _Catalogue.model_validate(data)
    except ValidationError as exc:
        raise FeedError(
            f"the catalogue does not match the KEV schema ({exc.error_count()} errors)",
            code="invalid_catalogue",
        ) from exc
    if not parsed.vulnerabilities:
        raise FeedError("the catalogue lists no vulnerabilities", code="empty_catalogue")
    return Catalogue(
        parsed.catalogVersion,
        [
            Entry(
                cve=e.cveID,
                vendor=normalise_name(e.vendorProject),
                product=normalise_name(e.product),
                name=" ".join(e.vulnerabilityName.split())[:200],
                date_added=e.dateAdded,
                ransomware=e.knownRansomwareCampaignUse.strip().lower() == "known",
            )
            for e in parsed.vulnerabilities
        ],
    )


# --- fetching -------------------------------------------------------------------------


@dataclass(frozen=True)
class Fetched:
    body: bytes | None  # None: not modified since ``etag``
    etag: str | None


async def fetch(http: httpx.AsyncClient, url: str, etag: str | None) -> Fetched:
    headers = {"If-None-Match": etag} if etag else {}
    try:
        async with http.stream("GET", url, headers=headers) as response:
            if response.status_code == 304:
                return Fetched(None, etag)
            if response.status_code != 200:
                raise answered(
                    response.status_code,
                    response.headers,
                    f"HTTP {response.status_code} from the feed",
                    "http_error",
                )
            chunks: list[bytes] = []
            size = 0
            async for chunk in response.aiter_bytes():
                size += len(chunk)
                if size > MAX_BYTES:
                    raise FeedError("the catalogue is larger than 10 MiB", code="too_large")
                chunks.append(chunk)
            return Fetched(b"".join(chunks), response.headers.get("etag"))
    except (httpx.HTTPError, ssl.SSLError) as exc:  # TLS alerts after the handshake
        raise FeedError(
            f"the feed could not be reached: {type(exc).__name__}", code="fetch_failed"
        ) from exc


def read_file(path: str) -> bytes:
    try:
        file = Path(path)
        if file.stat().st_size > MAX_BYTES:
            raise FeedError("the catalogue file is larger than 10 MiB", code="too_large")
        return file.read_bytes()
    except OSError as exc:
        raise FeedError(
            f"the catalogue file cannot be read: {type(exc).__name__}", code="file_unreadable"
        ) from exc


# --- matching -------------------------------------------------------------------------


@dataclass
class Evaluation:
    events: list[EventIn] = field(default_factory=list)
    matches: list[KevMatch] = field(default_factory=list)
    evaluated: list[str] = field(default_factory=list)  # first evaluation of these items


def _label(item: InventoryItem) -> str:
    return f"{item.vendor} {item.product}"


async def evaluate(
    session: AsyncSession,
    site_id: str,
    catalogue: Catalogue,
    now: datetime,
    nvd: Mapping[str, Mapping[str, list[NvdRange]]] | None = None,
) -> Evaluation:
    """What is new for the site's inventory. Reads only: ``record`` writes.

    A product with CPEs (ADR 0051) also matches the KEV entries whose CVE NVD lists for
    one of its CPEs; NVD's ranges then decide the version: inside a range is certain,
    outside every range is no match (even when the name matches), unknown is probable.
    Without an NVD answer, names match as before."""
    nvd = nvd or {}
    by_cve = {entry.cve: entry for entry in catalogue.entries}
    index: dict[tuple[str, str], list[Entry]] = {}
    for entry in catalogue.entries:
        index.setdefault((entry.vendor, entry.product), []).append(entry)
    items = (
        (await session.execute(select(InventoryItem).where(InventoryItem.site_id == site_id)))
        .scalars()
        .all()
    )
    result = Evaluation()
    for item in sorted(items, key=_label):
        names = {(item.vendor, item.product)} | {
            (a["vendor"], a["product"]) for a in item.aliases or []
        }
        found: dict[str, Entry] = {}
        for name in sorted(names):
            for entry in index.get(name, []):
                found.setdefault(entry.cve, entry)
        name_certain = item.version is None
        how: dict[str, tuple[str, bool]] = {cve: ("name", name_certain) for cve in found}
        criteria: dict[str, list[NvdRange]] = {}
        for cpe in item.cpes or []:
            for cve, listed in (nvd.get(cpe) or {}).items():
                criteria.setdefault(cve, []).extend(listed)
        for cve, listed in criteria.items():
            answer = affected(listed, item.version)
            if answer is False:  # NVD lists this version as not affected
                found.pop(cve, None)
                how.pop(cve, None)
            elif cve in by_cve:
                found[cve] = by_cve[cve]
                how[cve] = ("cpe", answer is True)
        known = set(
            (
                await session.execute(
                    select(KevMatch.cve_id).where(KevMatch.inventory_item_id == item.id)
                )
            ).scalars()
        )
        new = [found[cve] for cve in sorted(found) if cve not in known]
        first = item.kev_evaluated_at is None
        if first:
            result.evaluated.append(item.id)
        for entry in new:
            basis, certain = how[entry.cve]
            result.matches.append(
                KevMatch(
                    site_id=site_id,
                    inventory_item_id=item.id,
                    cve_id=entry.cve,
                    first_seen_at=now,
                    baseline=first,
                    version_certain=certain,
                    basis=basis,
                )
            )
        if first and new:
            certain_all = all(how[e.cve][1] for e in new)
            result.events.append(_baseline_event(item, new, certain_all, catalogue, now))
        elif not first:
            result.events.extend(
                _match_event(item, e, how[e.cve][1], catalogue, now, how[e.cve][0]) for e in new
            )
    return result


async def record(session: AsyncSession, evaluation: Evaluation, now: datetime) -> None:
    await add_new(session, evaluation.matches)  # an overlapping evaluation may be first
    for item_id in evaluation.evaluated:
        item = await session.get(InventoryItem, item_id)
        if item is not None:
            item.kev_evaluated_at = now
    await session.flush()


def _baseline_event(
    item: InventoryItem, entries: list[Entry], certain: bool, catalogue: Catalogue, now: datetime
) -> EventIn:
    cves = [e.cve for e in entries]
    return EventIn(
        category="vulnerability",
        type="kev.baseline",
        observed_at=now,
        severity=SEVERITY_BASELINE,
        target=_label(item),
        attributes={
            "count": len(cves),
            "cves": cves[:BASELINE_CVES_SHOWN],
            "truncated": len(cves) > BASELINE_CVES_SHOWN,
            "known_ransomware": sum(e.ransomware for e in entries),
            "version_certain": certain,
            "catalogue_version": catalogue.version,
            "inventory_item_id": item.id,
        },
    )


def _match_event(
    item: InventoryItem,
    entry: Entry,
    certain: bool,
    catalogue: Catalogue,
    now: datetime,
    basis: str = "name",
) -> EventIn:
    severity = SEVERITY_CERTAIN if certain else SEVERITY_UNCERTAIN
    if entry.ransomware:
        severity = min(100, severity + RANSOMWARE_BONUS)
    return EventIn(
        category="vulnerability",
        type="kev.match",
        observed_at=now,
        severity=severity,
        # the CVE is part of the target: two entries for one product never merge
        target=f"{_label(item)} / {entry.cve}",
        attributes={
            "cve": entry.cve,
            "vulnerability_name": entry.name,
            "date_added": entry.date_added.isoformat(),
            "known_ransomware": entry.ransomware,
            "version_certain": certain,
            "matched_by": basis,
            "exposed": item.exposed,  # the engine's trigger reads it (ADR 0022)
            "catalogue_version": catalogue.version,
            "inventory_item_id": item.id,
        },
    )


# --- the feed -------------------------------------------------------------------------


class KevFeed(CoreFeed):
    name: ClassVar[str] = "kev"
    version: ClassVar[str] = "1"
    mode: ClassVar[Literal["push", "pull"]] = "pull"
    source_class: ClassVar[str] = "vulnerability-feed"
    title: ClassVar[str] = "CISA KEV feed"
    tagline: ClassVar[str] = "Known exploited vulnerabilities, every day"
    summary: ClassVar[str] = (
        "Known exploited vulnerabilities, matched against your inventory. Pulled once a day."
    )
    options_model = KevOptions

    def __init__(self) -> None:
        self._etag: str | None = None
        self._catalogue: Catalogue | None = None  # re-evaluated on 304: the inventory may change
        self._fresh = False  # the last poll read the catalogue
        self._nvd_http: httpx.AsyncClient | None = None  # no redirects: it carries the key

    def default_freshness_s(self, options: Mapping[str, Any]) -> int:
        return (2 * int(options.get("interval_h", 24)) + 1) * 3600

    def loaded_catalogue(self) -> Catalogue | None:
        """The last catalogue read, for explaining events (ADR 0055); None before any."""
        return self._catalogue

    async def run_feed(self, ctx: PluginContext, core: FeedCore) -> None:
        interval_s = int(ctx.options["interval_h"]) * 3600
        async with (
            httpx.AsyncClient(
                timeout=TIMEOUT_S,
                follow_redirects=True,
                max_redirects=3,
                headers={"User-Agent": "teufelsberg-kev"},
            ) as http,
            httpx.AsyncClient(
                timeout=nvd_lookup.TIMEOUT_S,
                follow_redirects=False,
                headers={"User-Agent": "teufelsberg-kev"},
            ) as nvd_http,
        ):
            self._nvd_http = nvd_http
            while True:
                await self.poll(ctx, core, http)
                if await core.wait_next(ctx, interval_s, lambda: self.again(ctx, core)):
                    return

    async def poll(self, ctx: PluginContext, core: FeedCore, http: httpx.AsyncClient) -> None:
        try:
            catalogue = await self._load(ctx.options, http)
        except FeedError as exc:
            self._fresh = False
            await core.report(ctx, exc)
            return
        self._fresh = True
        now = datetime.now(UTC)
        async with core.sessionmaker.begin() as s:
            pairs = Counter((e.vendor, e.product) for e in catalogue.entries)
            await replace_names(s, core.site_id, core.source_id, "kev", pairs, now)
        outcome = await self._ask_nvd(ctx, core, now)
        await self._evaluate(ctx, core, catalogue, now)
        if outcome is not None and outcome.stale:
            # after the events: a lookup that fails never hides what the names found
            await ctx.report_error(
                f"NVD gave no answer for {len(outcome.stale)} CPE(s) for a week",
                code="nvd_unreachable",
            )

    async def again(self, ctx: PluginContext, core: FeedCore) -> None:
        """The inventory changed: ask NVD about new CPEs, then evaluate the catalogue in
        memory, without fetching it. Only after a successful poll, and no heartbeat: this
        is not a sign of life."""
        if self._catalogue is not None and self._fresh:
            now = datetime.now(UTC)
            await self._ask_nvd(ctx, core, now)
            await self._evaluate(ctx, core, self._catalogue, now, alive=False)

    async def _ask_nvd(
        self, ctx: PluginContext, core: FeedCore, now: datetime
    ) -> nvd_lookup.Outcome | None:
        if self._nvd_http is None:
            return None
        key = ctx.secret("nvd_key_file").strip() if ctx.options.get("nvd_key_file") else None
        outcome = await nvd_lookup.refresh(
            core.sessionmaker, core.site_id, self._nvd_http, key or None, now, ctx.pause
        )
        if outcome.error is not None:
            ctx.log.warning("nvd_lookup_failed", code=outcome.error.code, failed=outcome.failed)
        return outcome

    async def _evaluate(
        self,
        ctx: PluginContext,
        core: FeedCore,
        catalogue: Catalogue,
        now: datetime,
        alive: bool = True,
    ) -> None:
        async with core.sessionmaker() as s:
            cached = await nvd_lookup.load_cache(s, core.site_id)
            evaluation = await evaluate(s, core.site_id, catalogue, now, cached)
        if evaluation.events:
            await ctx.submit(evaluation.events)
        elif alive:
            await ctx.heartbeat()
        async with core.sessionmaker.begin() as s:
            await record(s, evaluation, now)

    async def _load(self, options: Mapping[str, Any], http: httpx.AsyncClient) -> Catalogue:
        if options.get("file"):
            self._catalogue = parse_catalogue(read_file(str(options["file"])))
            return self._catalogue
        fetched = await fetch(http, str(options["url"]), self._etag if self._catalogue else None)
        if fetched.body is None and self._catalogue is not None:
            return self._catalogue
        if fetched.body is None:
            raise FeedError("not modified, but no catalogue in memory", code="fetch_failed")
        self._catalogue = parse_catalogue(fetched.body)
        self._etag = fetched.etag
        return self._catalogue
