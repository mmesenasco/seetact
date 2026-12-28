# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""National and vendor advisories over RSS/Atom, matched against the inventory.

CERTs publish their alerts and bulletins as RSS or Atom: CSIRT Italia (ACN)
several times a day, CERT-AgID a few times a week, and many vendors and other
national CERTs the same way. These texts are written for people, not machines,
so this feed only does what text allows with confidence:

- **CVEs** in an entry are compared with the CVEs that already matter to an
  inventory item (its KEV and CSAF matches): ``match: cve``, the strongest.
- **Vendor and product** of an item (or an alias) both appearing as whole
  words: ``match: product``.
- **Vendor alone** in the *title* ("Vulnerabilità in prodotti Fortinet"):
  ``match: vendor``, the weakest. Vendor names shorter than 3 characters are
  never matched alone.

An entry that names nothing of the inventory is read and dropped: the feed
does not turn the general news into alerts (that would be "external climate",
a separate decision about the level). Each entry is evaluated once
(``advisory_seen``, pruned after ``since_days`` + 30 days).

The XML is attacker-influenced. It is parsed with the standard library after
refusing any DOCTYPE or entity declaration (no entity expansion, no external
references), size-capped, and only text is kept: markup is stripped, links
must be http(s), everything is clipped.
"""

from __future__ import annotations

import hashlib
import html
import re
import xml.etree.ElementTree as ET  # DOCTYPE/ENTITY are refused before parsing
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from typing import Any, ClassVar, Literal

import httpx2 as httpx
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from teufelsberg.config import normalise_name
from teufelsberg.db.models import AdvisorySeen, InventoryItem
from teufelsberg.feeds import CoreFeed, FeedCore
from teufelsberg.feeds.epss import watched
from teufelsberg.feeds.http import FeedError, get
from teufelsberg.i18n import N_
from teufelsberg.plugins.api import EventIn, PluginContext

MAX_FEED_BYTES = 5 * 1024 * 1024
MAX_ENTRIES = 500
MAX_TEXT = 20_000  # characters of an entry kept for matching
TIMEOUT_S = 60.0
BASELINE_SHOWN = 30
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_TAG = re.compile(r"<[^>]{0,2000}>")
_WORDS = re.compile(r"[^a-z0-9.+_-]+")
_FORBIDDEN = re.compile(rb"<!\s*(DOCTYPE|ENTITY)", re.IGNORECASE)
ATOM = "{http://www.w3.org/2005/Atom}"

DEFAULT_FEEDS = [
    {
        "name": "csirt-italia",
        "url": "https://www.acn.gov.it/portale/feedrss/-/journal/rss/20119/723192",
    },
    {"name": "cert-agid", "url": "https://cert-agid.gov.it/feed/"},
]
SEVERITY = {"cve": 30, "product": 25, "vendor": 15}


class FeedOptions(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(pattern=r"^[a-z0-9][a-z0-9_.-]{0,62}$")
    url: str = Field(pattern=r"^https://", max_length=2048)


class AdvisoriesOptions(BaseModel):
    model_config = ConfigDict(extra="forbid")
    feeds: list[FeedOptions] = Field(
        default_factory=lambda: [FeedOptions(**f) for f in DEFAULT_FEEDS],
        max_length=30,
        title=N_("Feeds"),
        description=N_("The advisory feeds to read: a name and an HTTPS address each."),
    )
    since_days: int = Field(
        default=14,
        ge=1,
        le=365,
        title=N_("Look back"),
        description=N_("Only advisories published in this many days are matched to the inventory."),
    )
    interval_h: int = Field(
        default=3,
        ge=1,
        le=48,
        title=N_("Check every"),
        description=N_("How often seetact fetches it again."),
    )


@dataclass(frozen=True)
class Entry:
    feed: str
    key: str  # guid, id or link
    title: str
    link: str | None
    published: datetime | None
    text: str  # title + summary, markup stripped

    @property
    def digest(self) -> str:
        return hashlib.sha256(f"{self.feed}\n{self.key}".encode()).hexdigest()

    @property
    def cves(self) -> list[str]:
        found: list[str] = []
        for cve in _CVE.findall(self.text):
            if cve.upper() not in found:
                found.append(cve.upper())
        return found


# --- parsing --------------------------------------------------------------------------


def _plain(value: str | None, limit: int) -> str:
    text = html.unescape(_TAG.sub(" ", value or ""))
    return " ".join(text.split())[:limit]


def _when(value: str | None) -> datetime | None:
    if not value:
        return None
    text = value.strip()
    try:
        stamp = parsedate_to_datetime(text)  # RSS: RFC 822
    except (TypeError, ValueError):
        try:
            stamp = datetime.fromisoformat(text.replace("Z", "+00:00"))  # Atom: RFC 3339
        except ValueError:
            return None
    return stamp.astimezone(UTC) if stamp.tzinfo else stamp.replace(tzinfo=UTC)


def _link(value: str | None) -> str | None:
    text = (value or "").strip()
    return text[:2048] if text.startswith(("https://", "http://")) else None


def parse_feed(name: str, raw: bytes) -> list[Entry]:
    if _FORBIDDEN.search(raw):  # no DTD, no entities: nothing to expand or fetch
        raise FeedError("the feed declares a DOCTYPE or entities", code="unsafe_xml")
    try:
        root = ET.fromstring(raw)  # noqa: S314 - DOCTYPE/ENTITY refused above
    except ET.ParseError as exc:
        raise FeedError("the feed is not well-formed XML", code="invalid_feed") from exc
    entries: list[Entry] = []
    if root.tag == "rss" or root.find("channel") is not None:
        for item in root.iter("item"):
            title = _plain(item.findtext("title"), 300)
            link = _link(item.findtext("link"))
            key = (item.findtext("guid") or link or title).strip()[:500]
            body = item.findtext("description") or ""
            entries.append(
                Entry(
                    name,
                    key,
                    title,
                    link,
                    _when(item.findtext("pubDate")),
                    _plain(f"{title} {body}", MAX_TEXT),
                )
            )
            if len(entries) >= MAX_ENTRIES:
                break
    elif root.tag == f"{ATOM}feed":
        for item in root.iter(f"{ATOM}entry"):
            title = _plain(item.findtext(f"{ATOM}title"), 300)
            href = next(
                (
                    e.get("href")
                    for e in item.findall(f"{ATOM}link")
                    if e.get("rel") in (None, "alternate")
                ),
                None,
            )
            link = _link(href)
            key = (item.findtext(f"{ATOM}id") or link or title).strip()[:500]
            body = item.findtext(f"{ATOM}summary") or item.findtext(f"{ATOM}content") or ""
            when = _when(item.findtext(f"{ATOM}updated") or item.findtext(f"{ATOM}published"))
            entries.append(Entry(name, key, title, link, when, _plain(f"{title} {body}", MAX_TEXT)))
            if len(entries) >= MAX_ENTRIES:
                break
    else:
        raise FeedError("not an RSS or Atom feed", code="invalid_feed")
    return entries


# --- matching -------------------------------------------------------------------------


def _norm(text: str) -> str:
    return " " + _WORDS.sub(" ", text.lower()).strip() + " "


def _has(haystack: str, name: str) -> bool:
    needle = _norm(name).strip()
    return bool(needle) and f" {needle} " in haystack


def match(item: InventoryItem, entry: Entry, item_cves: set[str]) -> str | None:
    """ "cve", "product", "vendor" or None, strongest first."""
    if item_cves & set(entry.cves):
        return "cve"
    text, title = _norm(entry.text), _norm(entry.title)
    names = [(item.vendor, item.product)] + [
        (normalise_name(a["vendor"]), normalise_name(a["product"])) for a in item.aliases or []
    ]
    if any(_has(text, v) and _has(text, p) for v, p in names):
        return "product"
    if any(len(v) >= 3 and _has(title, v) for v, _ in names):
        return "vendor"
    return None


@dataclass
class Evaluation:
    events: list[EventIn] = field(default_factory=list)
    seen: list[str] = field(default_factory=list)


def _label(item: InventoryItem) -> str:
    return f"{item.vendor} {item.product}"


async def evaluate(
    session: AsyncSession, core: FeedCore, entries: list[Entry], since: datetime, now: datetime
) -> Evaluation:
    known = set(
        (
            await session.execute(
                select(AdvisorySeen.entry_hash).where(AdvisorySeen.source_id == core.source_id)
            )
        ).scalars()
    )
    first_run = not known
    items = (
        (await session.execute(select(InventoryItem).where(InventoryItem.site_id == core.site_id)))
        .scalars()
        .all()
    )
    cves_by_item: dict[str, set[str]] = {}
    for cve, reasons in (await watched(session, core.site_id)).items():
        for reason in reasons:
            cves_by_item.setdefault(reason.item.id, set()).add(cve)
    result = Evaluation()
    baseline: list[dict[str, Any]] = []
    for entry in entries:
        if entry.digest in known or entry.digest in result.seen:
            continue
        result.seen.append(entry.digest)
        if entry.published is not None and entry.published < since:
            continue
        for item in sorted(items, key=_label):
            kind = match(item, entry, cves_by_item.get(item.id, set()))
            if kind is None:
                continue
            if first_run:
                baseline.append({"item": _label(item), "title": entry.title[:120], "match": kind})
                continue
            result.events.append(
                EventIn(
                    category="vulnerability",
                    type="advisory.mention",
                    observed_at=entry.published or now,
                    severity=SEVERITY[kind],
                    target=f"{_label(item)} / {entry.feed} {entry.digest[:12]}"[:255],
                    attributes={
                        "feed": entry.feed,
                        "title": entry.title,
                        "link": entry.link,
                        "match": kind,
                        "cves": entry.cves[:20],
                        "exposed": item.exposed,
                        "inventory_item_id": item.id,
                    },
                )
            )
    if baseline:
        result.events.append(
            EventIn(
                category="vulnerability",
                type="advisory.baseline",
                observed_at=now,
                severity=SEVERITY["vendor"],
                attributes={
                    "count": len(baseline),
                    "mentions": baseline[:BASELINE_SHOWN],
                    "truncated": len(baseline) > BASELINE_SHOWN,
                },
            )
        )
    return result


async def record(
    session: AsyncSession, core: FeedCore, evaluation: Evaluation, keep_days: int, now: datetime
) -> None:
    session.add_all(
        AdvisorySeen(site_id=core.site_id, source_id=core.source_id, entry_hash=h, seen_at=now)
        for h in evaluation.seen
    )
    await session.execute(
        delete(AdvisorySeen).where(
            AdvisorySeen.source_id == core.source_id,
            AdvisorySeen.seen_at < now - timedelta(days=keep_days),
        )
    )
    await session.flush()


# --- the feed -------------------------------------------------------------------------


class AdvisoriesFeed(CoreFeed):
    name: ClassVar[str] = "advisories"
    version: ClassVar[str] = "1"
    mode: ClassVar[Literal["push", "pull"]] = "pull"
    source_class: ClassVar[str] = "vulnerability-feed"
    title: ClassVar[str] = "CERT advisories (RSS/Atom)"
    short_title: ClassVar[str] = "CERT advisories"
    tagline: ClassVar[str] = "CSIRT Italia, CERT-AgID or any RSS/Atom feed"
    summary: ClassVar[str] = (
        "Alerts and bulletins from CSIRT Italia, CERT-AgID or any RSS/Atom feed, when they "
        "name a product of your inventory or one of its known CVEs."
    )
    options_model = AdvisoriesOptions

    def default_freshness_s(self, options: Mapping[str, Any]) -> int:
        return (2 * int(options.get("interval_h", 3)) + 1) * 3600

    async def run_feed(self, ctx: PluginContext, core: FeedCore) -> None:
        interval_s = int(ctx.options["interval_h"]) * 3600
        async with httpx.AsyncClient(
            timeout=TIMEOUT_S,
            follow_redirects=True,
            max_redirects=3,
            headers={"User-Agent": "teufelsberg-advisories"},
        ) as http:
            while True:
                await self.poll(ctx, core, http)
                if await core.wait_next(ctx, interval_s):
                    return

    async def poll(self, ctx: PluginContext, core: FeedCore, http: httpx.AsyncClient) -> None:
        options = AdvisoriesOptions.model_validate(dict(ctx.options))
        now = datetime.now(UTC)
        entries: list[Entry] = []
        failures: list[FeedError] = []
        for feed in options.feeds:
            try:
                entries += parse_feed(feed.name, await get(http, feed.url, MAX_FEED_BYTES))
            except FeedError as exc:
                failures.append(exc)
        since = now - timedelta(days=options.since_days)
        async with core.sessionmaker() as s:
            evaluation = await evaluate(s, core, entries, since, now)
        if evaluation.events:
            await ctx.submit(evaluation.events)
        async with core.sessionmaker.begin() as s:
            await record(s, core, evaluation, options.since_days + 30, now)
        if failures:  # after the events: one failing feed never hides another's findings
            await core.report(ctx, failures[0])
        elif not evaluation.events:
            await ctx.heartbeat()
