# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""ENISA EU Vulnerability Database: exploited vulnerabilities, matched to the inventory.

Experimental. The EUVD API is public (no key) but sparsely documented: the feed
reads ``/api/search?exploited=true`` page by page (100 entries a page), or a file
for offline sites. A catalogue that cannot be read whole marks the source failing
and nothing is evaluated: never "no vulnerabilities" (silence is not safety).

- Matching: (vendor, product) or an inventory alias, case-insensitive with single
  spaces, against each product EUVD lists. Versions: ``start <end``,
  ``start ≤end``, an end alone (``< 3.3``) and single versions are compared
  (feeds/versions.py); text that holds no version (``n/a``, ``-``, ``Kernel``),
  anything else, or an item without a version, is a match whose version is not
  certain, never "not affected".
- KEV first: an item of a site with a working KEV source waits for its first KEV
  evaluation (a KEV source in error does not hold EUVD back). A vulnerability
  that is already a KEV match of the item is recorded (``in_kev``) without an
  event: only what EUVD alone lists raises ``euvd.exploited`` (the first
  evaluation: one ``euvd.baseline``).
- Events have severity 0: they are shown, and do not weigh on the alert level
  until that is decided separately. The CVSS score is in ``base_score``.
- Events are handed over before the matches are recorded: an interruption
  between the two repeats an event, it never loses one.
"""

from __future__ import annotations

import asyncio
import json
import re
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, ClassVar, Literal
from urllib.parse import urlencode

import httpx2 as httpx
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from teufelsberg.config import normalise_name
from teufelsberg.db.engine import add_new
from teufelsberg.db.models import EuvdMatch, InventoryItem, KevMatch, Source
from teufelsberg.feeds import CoreFeed, FeedCore
from teufelsberg.feeds.http import FeedError, get
from teufelsberg.feeds.names import replace_names
from teufelsberg.feeds.versions import in_range, same_version
from teufelsberg.i18n import N_
from teufelsberg.plugins.api import EventIn, OfflineFileRef, PluginContext, redact_ips

EUVD_URL = "https://euvdservices.enisa.europa.eu/api/search"
PAGE_SIZE = 100  # the most the API returns per page
MAX_PAGE_BYTES = 32 * 1024 * 1024
MAX_FILE_BYTES = 256 * 1024 * 1024
MAX_ENTRIES = 20_000
MAX_PRODUCTS = 2_000  # per entry
TIMEOUT_S = 60.0
PAGE_PAUSE_S = 1.0  # between pages: a public service
KEV_WAIT_S = 600.0  # retry this soon while items wait for their first KEV evaluation
BASELINE_SHOWN = 50
LINK = "https://euvd.enisa.europa.eu/vulnerability/{id}"
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b")
_EUVD_ID = re.compile(r"^EUVD-\d{4}-\d{1,9}$")
# "start <end", "start ≤end", or an end alone ("< 3.3", "<=2.1")
_RANGE = re.compile(r"^\s*(?:(?P<start>[^\s<≤]+)\s+)?(?P<op><=|<|≤)\s*(?P<end>[^\s(]+)")
_DIGIT = re.compile(r"\d")
_DATE = "%b %d, %Y, %I:%M:%S %p"
_ANY_START = frozenset({"0", "*", "-", "n/a", "unspecified", "all"})


# --- options --------------------------------------------------------------------------


class EuvdOptions(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(
        default=EUVD_URL,
        pattern=r"^https://",
        max_length=2048,
        title=N_("Search address"),
        description=N_("Where the EU Vulnerability Database is queried."),
    )
    file: OfflineFileRef | None = Field(
        default=None,
        title=N_("Offline copy"),
        description=N_("Saved search results, read instead of the address."),
    )
    interval_h: int = Field(
        default=24,
        ge=6,
        le=168,
        title=N_("Check every"),
        description=N_("How often seetact fetches it again."),
    )


# --- catalogue ------------------------------------------------------------------------


@dataclass(frozen=True)
class Product:
    vendor: str
    product: str
    version: str | None


@dataclass(frozen=True)
class Entry:
    id: str
    cve: str
    products: tuple[Product, ...]
    base_score: float | None
    exploited_since: str | None
    description: str


def _date(value: Any) -> str | None:
    try:
        return datetime.strptime(str(value), _DATE).replace(tzinfo=UTC).date().isoformat()
    except ValueError:
        return None


def _score(value: Any) -> float | None:
    try:
        score = float(value)
    except (TypeError, ValueError):
        return None
    return score if 0.0 <= score <= 10.0 else None


def _text(value: Any, size: int) -> str:
    return redact_ips(" ".join(str(value or "").split()))[:size]


def _entry(raw: Any) -> Entry | None:
    """One search result, or None when it names no CVE or no product."""
    if not isinstance(raw, dict):
        return None
    euvd_id = str(raw.get("id") or "")
    cves = _CVE.findall(str(raw.get("aliases") or ""))
    if not _EUVD_ID.match(euvd_id) or not cves:
        return None
    products: list[Product] = []
    for p in (raw.get("enisaIdProduct") or [])[:MAX_PRODUCTS]:
        product = p.get("product") if isinstance(p, dict) else None
        if not isinstance(product, dict):
            continue
        vendor = product.get("vendor") if isinstance(product.get("vendor"), dict) else {}
        v_name = normalise_name(str((vendor or {}).get("name") or ""))[:200]
        p_name = normalise_name(str(product.get("name") or ""))[:200]
        if v_name and p_name:
            version = p.get("product_version")
            products.append(Product(v_name, p_name, str(version)[:100] if version else None))
    if not products:
        return None
    return Entry(
        id=euvd_id,
        cve=cves[0],
        products=tuple(products),
        base_score=_score(raw.get("baseScore")),
        exploited_since=_date(raw.get("exploitedSince")),
        description=_text(raw.get("description"), 200),
    )


def parse_page(body: bytes) -> tuple[list[Any], int]:
    """(items, total) of one search page."""
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise FeedError("a page is not JSON", code="not_json") from exc
    if isinstance(data, list):  # a saved list of entries
        return data, len(data)
    if not isinstance(data, dict) or not isinstance(data.get("items"), list):
        raise FeedError("a page is not EUVD search results", code="invalid_catalogue")
    total = data.get("total")
    if not isinstance(total, int) or total < 0:
        raise FeedError("a page has no total", code="invalid_catalogue")
    return data["items"], total


def build(items: Sequence[Any], total: int) -> list[Entry]:
    if total > MAX_ENTRIES or len(items) > MAX_ENTRIES:
        raise FeedError("the catalogue lists too many entries", code="too_large")
    if len(items) < total:
        raise FeedError(
            f"only {len(items)} of {total} entries could be read", code="incomplete_catalogue"
        )
    entries = [e for e in (_entry(i) for i in items) if e is not None]
    if not entries:
        raise FeedError("the catalogue lists no usable entries", code="empty_catalogue")
    return entries


async def fetch_all(
    http: httpx.AsyncClient, url: str, pause_s: float = PAGE_PAUSE_S
) -> list[Entry]:
    items: list[Any] = []
    total = 0
    page = 0
    while True:
        query = urlencode({"exploited": "true", "size": PAGE_SIZE, "page": page})
        sep = "&" if "?" in url else "?"
        found, total = parse_page(await get(http, f"{url}{sep}{query}", MAX_PAGE_BYTES))
        items += found
        page += 1
        if not found or len(items) >= total or len(items) > MAX_ENTRIES:
            break
        await asyncio.sleep(pause_s)
    return build(items, total)


def read_file(path: str) -> list[Entry]:
    try:
        file = Path(path)
        if file.stat().st_size > MAX_FILE_BYTES:
            raise FeedError("the catalogue file is larger than 256 MiB", code="too_large")
        body = file.read_bytes()
    except OSError as exc:
        raise FeedError(
            f"the catalogue file cannot be read: {type(exc).__name__}", code="file_unreadable"
        ) from exc
    items, total = parse_page(body)
    return build(items, total)


# --- matching -------------------------------------------------------------------------


def version_answer(version: str | None, listed: str | None) -> bool | None:
    """True: affected; False: not affected; None: cannot tell."""
    if version is None or not listed:
        return None
    found = _RANGE.match(listed)
    if found is not None:
        if not _DIGIT.search(found["end"]):  # "0 <publication": no version to compare
            return None
        op = "<" if found["op"] == "<" else "<="
        start = (found["start"] or "0").lower()
        expression = f"{op}{found['end']}"
        if start not in _ANY_START:
            expression = f">={found['start']}|{expression}"
        return in_range(version, expression)
    if not _DIGIT.search(listed):
        # "n/a", "-", "all versions", "Kernel": the entry gives no version, so this one
        # cannot be ruled out (silence is not safety)
        return True if listed.strip() == "*" else None
    return same_version(version, listed)


def affects(item: InventoryItem, entry: Entry) -> bool | None:
    """True: certain; None: possible (version not certain); False: not affected."""
    names = {(item.vendor, item.product)} | {
        (a["vendor"], a["product"]) for a in item.aliases or []
    }
    answers = [
        version_answer(item.version, p.version)
        for p in entry.products
        if (p.vendor, p.product) in names
    ]
    if not answers:
        return False
    if any(a is True for a in answers):
        return True
    return False if all(a is False for a in answers) else None


@dataclass
class Evaluation:
    events: list[EventIn] = field(default_factory=list)
    matches: list[EuvdMatch] = field(default_factory=list)
    evaluated: list[str] = field(default_factory=list)  # first evaluation of these items
    waiting: bool = False  # some items wait for KEV: evaluate again soon


def _label(item: InventoryItem) -> str:
    return f"{item.vendor} {item.product}"


async def _kev_active(session: AsyncSession, site_id: str) -> bool:
    rows = await session.execute(
        select(Source.id).where(
            Source.site_id == site_id,
            Source.plugin_type == "kev",
            Source.status.in_(("pending", "ok", "stale")),
        )
    )
    return rows.first() is not None


async def evaluate(
    session: AsyncSession, site_id: str, entries: list[Entry], now: datetime
) -> Evaluation:
    """What is new for the site's inventory. Reads only: ``record`` writes."""
    index: dict[tuple[str, str], list[Entry]] = {}
    for entry in entries:
        for p in {(p.vendor, p.product) for p in entry.products}:
            index.setdefault(p, []).append(entry)
    items = (
        (await session.execute(select(InventoryItem).where(InventoryItem.site_id == site_id)))
        .scalars()
        .all()
    )
    kev_first = await _kev_active(session, site_id)
    result = Evaluation()
    for item in sorted(items, key=_label):
        if kev_first and item.kev_evaluated_at is None:
            result.waiting = True  # KEV first: what both list stays a KEV finding
            continue
        names = {(item.vendor, item.product)} | {
            (a["vendor"], a["product"]) for a in item.aliases or []
        }
        candidates: dict[str, Entry] = {}
        for name in sorted(names):
            for entry in index.get(name, []):
                candidates.setdefault(entry.id, entry)
        known = set(
            (
                await session.execute(
                    select(EuvdMatch.euvd_id).where(EuvdMatch.inventory_item_id == item.id)
                )
            ).scalars()
        )
        in_kev = set(
            (
                await session.execute(
                    select(KevMatch.cve_id).where(KevMatch.inventory_item_id == item.id)
                )
            ).scalars()
        )
        first = item.euvd_evaluated_at is None
        if first:
            result.evaluated.append(item.id)
        new: list[tuple[Entry, bool]] = []
        for euvd_id in sorted(candidates):
            if euvd_id in known:
                continue
            entry = candidates[euvd_id]
            answer = affects(item, entry)
            if answer is False:
                continue
            listed = entry.cve in in_kev
            result.matches.append(
                EuvdMatch(
                    site_id=site_id,
                    inventory_item_id=item.id,
                    euvd_id=entry.id,
                    cve_id=entry.cve,
                    first_seen_at=now,
                    baseline=first,
                    version_certain=answer is True,
                    in_kev=listed,
                )
            )
            if not listed:
                new.append((entry, answer is True))
        if first and new:
            result.events.append(_baseline_event(item, new, now))
        elif not first:
            result.events.extend(_match_event(item, e, certain, now) for e, certain in new)
    return result


async def record(session: AsyncSession, evaluation: Evaluation, now: datetime) -> None:
    await add_new(session, evaluation.matches)  # an overlapping evaluation may be first
    for item_id in evaluation.evaluated:
        item = await session.get(InventoryItem, item_id)
        if item is not None:
            item.euvd_evaluated_at = now
    await session.flush()


def _baseline_event(item: InventoryItem, new: list[tuple[Entry, bool]], now: datetime) -> EventIn:
    return EventIn(
        category="vulnerability",
        type="euvd.baseline",
        observed_at=now,
        severity=0,  # shown, not weighed (feeds/euvd.py)
        target=_label(item),
        attributes={
            "count": len(new),
            "euvd_ids": [e.id for e, _ in new][:BASELINE_SHOWN],
            "cves": [e.cve for e, _ in new][:BASELINE_SHOWN],
            "truncated": len(new) > BASELINE_SHOWN,
            "version_certain": all(certain for _, certain in new),
            "source": "ENISA EUVD",
            "inventory_item_id": item.id,
        },
    )


def _match_event(item: InventoryItem, entry: Entry, certain: bool, now: datetime) -> EventIn:
    attributes: dict[str, Any] = {
        "euvd_id": entry.id,
        "cve": entry.cve,
        "description": entry.description,
        "version_certain": certain,
        "exposed": item.exposed,
        "link": LINK.format(id=entry.id),
        "source": "ENISA EUVD",
        "inventory_item_id": item.id,
    }
    if entry.base_score is not None:
        attributes["base_score"] = entry.base_score
    if entry.exploited_since is not None:
        attributes["exploited_since"] = entry.exploited_since
    return EventIn(
        category="vulnerability",
        type="euvd.exploited",
        observed_at=now,
        severity=0,  # shown, not weighed (feeds/euvd.py)
        # the CVE is part of the target: two entries for one product never merge
        target=f"{_label(item)} / {entry.cve}",
        attributes=attributes,
    )


# --- the feed -------------------------------------------------------------------------


class EuvdFeed(CoreFeed):
    name: ClassVar[str] = "euvd"
    version: ClassVar[str] = "1"
    mode: ClassVar[Literal["push", "pull"]] = "pull"
    source_class: ClassVar[str] = "vulnerability-feed"
    title: ClassVar[str] = "ENISA EUVD feed (experimental)"
    short_title: ClassVar[str] = "EUVD"
    tagline: ClassVar[str] = "Exploited vulnerabilities from ENISA (experimental)"
    summary: ClassVar[str] = (
        "Exploited vulnerabilities from the EU Vulnerability Database, matched against your "
        "inventory; shown, not yet weighed on the level. Pulled once a day."
    )
    options_model = EuvdOptions

    def __init__(self) -> None:
        self._entries: list[Entry] | None = None  # the last catalogue read, for re-evaluation

    def default_freshness_s(self, options: Mapping[str, Any]) -> int:
        return (2 * int(options.get("interval_h", 24)) + 1) * 3600

    async def run_feed(self, ctx: PluginContext, core: FeedCore) -> None:
        interval_s = int(ctx.options["interval_h"]) * 3600
        async with httpx.AsyncClient(
            timeout=TIMEOUT_S,
            follow_redirects=True,
            max_redirects=3,
            headers={"User-Agent": "teufelsberg-euvd"},
        ) as http:
            while True:
                waiting = await self.poll(ctx, core, http)
                pause = min(interval_s, KEV_WAIT_S) if waiting else interval_s
                if await core.wait_next(ctx, pause, lambda: self.again(ctx, core)):
                    return

    async def poll(self, ctx: PluginContext, core: FeedCore, http: httpx.AsyncClient) -> bool:
        """One run; True when items wait for KEV and the run should come again soon."""
        try:
            if ctx.options.get("file"):
                entries = read_file(str(ctx.options["file"]))
            else:
                entries = await fetch_all(http, str(ctx.options["url"]))
        except FeedError as exc:
            self._entries = None
            await core.report(ctx, exc)
            return False
        self._entries = entries
        now = datetime.now(UTC)
        async with core.sessionmaker.begin() as s:
            pairs = Counter(
                pair for e in entries for pair in {(p.vendor, p.product) for p in e.products}
            )
            await replace_names(s, core.site_id, core.source_id, "euvd", pairs, now)
        return await self._evaluate(ctx, core, entries, now)

    async def again(self, ctx: PluginContext, core: FeedCore) -> None:
        """The inventory changed: evaluate the entries in memory, without fetching.
        Only after a successful poll, and no heartbeat: this is not a sign of life."""
        if self._entries is not None:
            await self._evaluate(ctx, core, self._entries, datetime.now(UTC), alive=False)

    async def _evaluate(
        self,
        ctx: PluginContext,
        core: FeedCore,
        entries: list[Entry],
        now: datetime,
        alive: bool = True,
    ) -> bool:
        async with core.sessionmaker() as s:
            evaluation = await evaluate(s, core.site_id, entries, now)
        if evaluation.events:
            await ctx.submit(evaluation.events)
        elif alive:
            await ctx.heartbeat()
        async with core.sessionmaker.begin() as s:
            await record(s, evaluation, now)
        return evaluation.waiting
