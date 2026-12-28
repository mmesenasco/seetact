# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The vendor and product names each vulnerability catalogue uses (inventory in the GUI).

Each feed replaces its own names at every poll, with the number of its entries that
carry each name. The inventory forms suggest them, and a product's page says how many
entries its names have: a name no catalogue uses is why nothing matches. Public data;
only the sources that run are read, so a removed feed's names stop counting.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import delete, func, or_, select, tuple_
from sqlalchemy.ext.asyncio import AsyncSession

from teufelsberg.db.models import CatalogueName

if TYPE_CHECKING:
    from teufelsberg.embed.service import LocalModel

CATALOGUES = ("kev", "euvd", "csaf")
MAX_NAMES = 20000  # per source: a catalogue with more names is cut, largest first
SIMILAR = 0.4  # the lowest trigram similarity an approximate name may have
MIN_APPROXIMATE = 3  # characters a query needs before trigrams are used
# company forms that say nothing about the product: "Fortinet Inc." is Fortinet
SUFFIXES = frozenset(
    {"inc", "ltd", "llc", "gmbh", "corp", "corporation", "co", "srl", "spa", "ag", "sa", "bv"}
)
_NOT_ALNUM = re.compile(r"[^0-9a-z]+")
# "adaptive security appliance (asa)": the short name a catalogue gives in brackets
_SHORT = re.compile(r"\(([0-9a-z]{2,8})\)")
SHORT_WITH_VENDOR = 0.95  # the short name and the vendor were typed: as good as exact
SHORT_ALONE = 0.6  # only the short name was typed: above the threshold, below close names
WITHOUT_NUMBERS = 0.9  # a match without the typed numbers counts a little less than with


def normalise(text: str) -> str:
    """Lower case, any other character a space, company forms left out."""
    words = _NOT_ALNUM.sub(" ", text.lower()).split()
    kept = [w for w in words if w not in SUFFIXES]
    return " ".join(kept or words)


def trigrams(text: str) -> frozenset[str]:
    """The trigrams of a normalised name without its spaces ("disk station" is
    "diskstation"), padded so that short names have some."""
    compact = f"  {text.replace(' ', '')} "
    return frozenset(compact[i : i + 3] for i in range(len(compact) - 2))


def similarity(a: frozenset[str], b: frozenset[str]) -> float:
    return len(a & b) / len(a | b) if a and b else 0.0


async def replace_names(
    session: AsyncSession,
    site_id: str,
    source_id: str,
    catalogue: str,
    counts: Mapping[tuple[str, str], int],
    now: datetime,
) -> None:
    """The names of one source, as found at this poll."""
    await session.execute(delete(CatalogueName).where(CatalogueName.source_id == source_id))
    largest = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:MAX_NAMES]
    session.add_all(
        CatalogueName(
            site_id=site_id,
            source_id=source_id,
            catalogue=catalogue,
            vendor=vendor[:200],
            product=product[:200],
            entries=n,
            seen_at=now,
        )
        for (vendor, product), n in largest
        if vendor and product
    )


async def search(
    session: AsyncSession,
    site_id: str,
    source_ids: set[str],
    q: str | None,
    limit: int,
    vendor: str | None = None,
    local: LocalModel | None = None,
) -> list[dict[str, Any]]:
    """Names matching ``q`` (vendor or product, any part), most entries first, then, when
    they are fewer than ``limit``, the closest names by trigrams, then, with the local
    helper model on (ADR 0064), the closest by meaning; each says ``match``: ``exact``,
    ``approximate`` or ``model``. With ``vendor``, only that vendor's products."""
    found = await _search_exact(session, site_id, source_ids, q, limit, vendor)
    if q and len(found) < limit and len(normalise(q).replace(" ", "")) >= MIN_APPROXIMATE:
        seen = {(n["vendor"], n["product"]) for n in found}
        stamp, index = await _index(session, site_id, source_ids)
        close = [pair for pair in index.closest(q, limit + len(seen), vendor) if pair not in seen][
            : limit - len(found)
        ]
        seen.update(close)
        suggested: list[tuple[str, str]] = []
        if local is not None and len(found) + len(close) < limit:
            names = index.names if vendor is None else [n for n in index.names if n[0] == vendor]
            key = (site_id, frozenset(source_ids), vendor)
            wanted = limit - len(found) - len(close)
            suggested = [
                pair
                for pair in await local.closest(key, stamp, names, q, wanted + len(seen))
                if pair not in seen
            ][:wanted]
        entries = await _entries(session, site_id, source_ids, close + suggested)
        found += [
            {"vendor": v, "product": p, "entries": entries.get((v, p), {}), "match": "approximate"}
            for v, p in close
        ]
        found += [
            {"vendor": v, "product": p, "entries": entries.get((v, p), {}), "match": "model"}
            for v, p in suggested
        ]
    return found


async def _search_exact(
    session: AsyncSession,
    site_id: str,
    source_ids: set[str],
    q: str | None,
    limit: int,
    vendor: str | None,
) -> list[dict[str, Any]]:
    if not source_ids:
        return []
    total = func.sum(CatalogueName.entries)
    query = (
        select(CatalogueName.vendor, CatalogueName.product)
        .where(CatalogueName.site_id == site_id, CatalogueName.source_id.in_(source_ids))
        .group_by(CatalogueName.vendor, CatalogueName.product)
        .order_by(total.desc(), CatalogueName.vendor, CatalogueName.product)
        .limit(limit)
    )
    if vendor:
        query = query.where(CatalogueName.vendor == vendor)
    if q:
        like = f"%{_escape(q)}%"
        query = query.where(
            or_(
                CatalogueName.vendor.like(like, escape="\\"),
                CatalogueName.product.like(like, escape="\\"),
                (CatalogueName.vendor + " " + CatalogueName.product).like(like, escape="\\"),
            )
        )
    pairs = [(v, p) for v, p in (await session.execute(query)).all()]
    entries = await _entries(session, site_id, source_ids, pairs)
    return [
        {"vendor": v, "product": p, "entries": entries.get((v, p), {}), "match": "exact"}
        for v, p in pairs
    ]


@dataclass
class Index:
    """The trigrams of every name of a site's catalogues, for approximate search."""

    names: list[tuple[str, str]] = field(default_factory=list)
    entries: list[int] = field(default_factory=list)
    grams: list[tuple[frozenset[str], frozenset[str], frozenset[str]]] = field(default_factory=list)
    postings: dict[str, list[int]] = field(default_factory=lambda: defaultdict(list))
    short: dict[str, list[int]] = field(default_factory=lambda: defaultdict(list))

    @classmethod
    def of(cls, rows: Iterable[tuple[str, str, int]]) -> Index:
        index = cls()
        for vendor, product, n in rows:
            v, p = normalise(vendor), normalise(product)
            g = (trigrams(v), trigrams(p), trigrams(f"{v} {p}"))
            i = len(index.names)
            index.names.append((vendor, product))
            index.entries.append(int(n or 0))
            index.grams.append(g)
            for gram in g[2] | g[0] | g[1]:
                index.postings[gram].append(i)
            for short in set(_SHORT.findall(product.lower())):
                index.short[short].append(i)
        return index

    def closest(self, q: str, limit: int, vendor: str | None = None) -> list[tuple[str, str]]:
        """The names closest to ``q`` with a similarity of at least ``SIMILAR``, the
        closest first and, at equal similarity, the one with more entries (see
        ``scored``)."""
        return [name for _score, name in self.scored(q, limit, vendor)]

    def scored(
        self, q: str, limit: int, vendor: str | None = None
    ) -> list[tuple[float, tuple[str, str]]]:
        """The names closest to ``q`` with their similarity, at least ``SIMILAR``, the
        closest first and, at equal similarity, the one with more entries.

        Words with a digit (a version, a model number) are tried with and without, so
        "Windows Server 2022" finds "windows"; a short name the catalogue gives in
        brackets matches as a word, so "Cisco ASA" finds "adaptive security appliance
        (asa)" when the vendor is typed too, or when nothing else is."""
        words = normalise(q).split()
        plain = [w for w in words if not any(c.isdigit() for c in w)]
        variants = {trigrams(" ".join(words)): 1.0}
        if plain and plain != words:
            variants[trigrams(" ".join(plain))] = WITHOUT_NUMBERS
        candidates: set[int] = set()
        for wanted in variants:
            for gram in wanted:
                candidates.update(self.postings.get(gram, ()))
        by_short = self._by_short(plain)
        candidates.update(by_short)
        scored = []
        for i in candidates:
            if vendor is not None and self.names[i][0] != vendor:
                continue
            score = max(
                weight * similarity(w, g) for w, weight in variants.items() for g in self.grams[i]
            )
            score = max(score, by_short.get(i, 0.0))
            if score >= SIMILAR:
                scored.append((-score, -self.entries[i], self.names[i]))
        scored.sort()
        return [(-s, name) for s, _n, name in scored[:limit]]

    def _by_short(self, words: list[str]) -> dict[int, float]:
        found: dict[int, float] = {}
        for short in {w for w in words if w in self.short}:
            others = {w for w in words if w != short}
            for i in self.short[short]:
                if not others:
                    found[i] = max(found.get(i, 0.0), SHORT_ALONE)
                elif set(normalise(self.names[i][0]).split()) <= others:
                    found[i] = SHORT_WITH_VENDOR
        return found


# site and sources -> (what the names were when it was built, the index)
_INDEXES: dict[tuple[str, frozenset[str]], tuple[tuple[Any, ...], Index]] = {}


async def _index(
    session: AsyncSession, site_id: str, source_ids: set[str]
) -> tuple[tuple[Any, ...], Index]:
    """The site's trigram index, built again when the stored names changed, with what
    the names were when it was built."""
    where = (CatalogueName.site_id == site_id, CatalogueName.source_id.in_(source_ids))
    stamp = tuple(
        (
            await session.execute(
                select(
                    func.count(), func.max(CatalogueName.seen_at), func.sum(CatalogueName.entries)
                ).where(*where)
            )
        ).one()
    )
    key = (site_id, frozenset(source_ids))
    cached = _INDEXES.get(key)
    if cached is not None and cached[0] == stamp:
        return stamp, cached[1]
    rows = await session.execute(
        select(CatalogueName.vendor, CatalogueName.product, func.sum(CatalogueName.entries))
        .where(*where)
        .group_by(CatalogueName.vendor, CatalogueName.product)
    )
    index = Index.of((v, p, n) for v, p, n in rows.all())
    _INDEXES[key] = (stamp, index)
    return stamp, index


async def device_proposal(
    session: AsyncSession,
    site_id: str,
    source_ids: set[str],
    card_vendor: str | None,
    hostname: str | None,
) -> dict[str, Any] | None:
    """The catalogue name to propose for a device without products, from its network
    card's vendor (the IEEE registry's company name) and its host name, or None (ADR 0064,
    point 7). Trigrams only for now: on the device bench they proposed no wrong product,
    the local model did once. ``basis`` is ``vendor`` (the vendor's only catalogued
    product, the host name having no words) or ``name`` (the host name's words)."""
    from teufelsberg.feeds import device_names

    words = device_names.hostname_words(hostname)
    if words is None:
        return None
    _stamp, index = await _index(session, site_id, source_ids)
    if not index.names:
        return None
    vendors = device_names.card_vendors(card_vendor, {v for v, _p in index.names})
    found = device_names.by_trigrams(index, vendors, words)
    if found is None:
        return None
    pair = (found.vendor, found.product)
    entries = await _entries(session, site_id, source_ids, [pair])
    return {
        "vendor": found.vendor,
        "product": found.product,
        "basis": found.basis,
        "entries": entries.get(pair, {}),
    }


async def known(
    session: AsyncSession, site_id: str, source_ids: set[str], names: Iterable[tuple[str, str]]
) -> dict[str, int]:
    """How many entries per catalogue carry any of these names."""
    per_name = await _entries(session, site_id, source_ids, list(names))
    out: Counter[str] = Counter()
    for by_catalogue in per_name.values():
        out.update(by_catalogue)
    return dict(sorted(out.items()))


async def _entries(
    session: AsyncSession, site_id: str, source_ids: set[str], pairs: list[tuple[str, str]]
) -> dict[tuple[str, str], dict[str, int]]:
    if not pairs or not source_ids:
        return {}
    rows = await session.execute(
        select(
            CatalogueName.vendor,
            CatalogueName.product,
            CatalogueName.catalogue,
            func.sum(CatalogueName.entries),
        )
        .where(
            CatalogueName.site_id == site_id,
            CatalogueName.source_id.in_(source_ids),
            tuple_(CatalogueName.vendor, CatalogueName.product).in_(pairs),
        )
        .group_by(CatalogueName.vendor, CatalogueName.product, CatalogueName.catalogue)
    )
    out: dict[tuple[str, str], dict[str, int]] = {}
    for vendor, product, catalogue, n in rows.all():
        out.setdefault((vendor, product), {})[catalogue] = int(n or 0)
    return {k: dict(sorted(v.items())) for k, v in out.items()}


def _escape(text: str) -> str:
    return text.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
