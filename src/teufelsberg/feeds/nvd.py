# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""KEV through NVD for products with a CPE (ADR 0051).

For each CPE of a site's products, NVD says which KEV CVEs concern it
(``virtualMatchString`` with the CPE, ``hasKev``) and for which versions. Only
configurations where the CPE is marked vulnerable count. The request names the CPE
alone: never the product's version, addresses or host names. Answers are kept per site
and asked again after a day; a failure keeps the last answer, and after a week without
one the KEV feed reports ``nvd_unreachable`` (silence is not safety).
"""

from __future__ import annotations

import asyncio
import json
import ssl
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import urlencode

import httpx2 as httpx
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from teufelsberg.cpe import ANY, Cpe, CpeError, parse, product_cpe
from teufelsberg.db.models import InventoryItem, NvdCpeCache
from teufelsberg.feeds.http import FeedError
from teufelsberg.feeds.versions import Answer, in_range, same_version

CVE_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
FRESH = timedelta(days=1)
STALE_AFTER = timedelta(days=7)
PAGE = 500
MAX_PAGES = 20
MAX_PAGE_BYTES = 32 * 1024 * 1024
MAX_CPES = 200  # per site and poll: more distinct CPEs wait for the next poll
PAUSE_S = 6.5  # NVD: 5 requests in 30 seconds without a key
PAUSE_WITH_KEY_S = 0.7  # 50 in 30 seconds with one
TIMEOUT_S = 60.0

Pause = Callable[[float], Awaitable[bool]]


@dataclass(frozen=True)
class NvdRange:
    """One vulnerable match criterion: an exact version, or a range (ends optional)."""

    version: str | None = None
    start: str | None = None
    start_incl: bool = True
    end: str | None = None
    end_incl: bool = False

    def dump(self) -> dict[str, Any]:
        return {k: v for k, v in asdict(self).items() if v is not None}

    @classmethod
    def load(cls, data: Mapping[str, Any]) -> NvdRange:
        return cls(
            version=data.get("version"),
            start=data.get("start"),
            start_incl=bool(data.get("start_incl", True)),
            end=data.get("end"),
            end_incl=bool(data.get("end_incl", False)),
        )


def _criterion(match: Mapping[str, Any], cpe: Cpe) -> NvdRange | None:
    criteria = match.get("criteria")
    if not match.get("vulnerable") or not isinstance(criteria, str):
        return None
    try:
        found = parse(criteria)
    except CpeError:
        return None
    if found.key != cpe.key:
        return None
    ranges = {
        k: str(match[k])[:100]
        for k in (
            "versionStartIncluding",
            "versionStartExcluding",
            "versionEndIncluding",
            "versionEndExcluding",
        )
        if isinstance(match.get(k), str)
    }
    if ranges:
        return NvdRange(
            start=ranges.get("versionStartIncluding") or ranges.get("versionStartExcluding"),
            start_incl="versionStartExcluding" not in ranges,
            end=ranges.get("versionEndIncluding") or ranges.get("versionEndExcluding"),
            end_incl="versionEndIncluding" in ranges,
        )
    return NvdRange(version=found.version[:100])


def _nodes(nodes: Any) -> list[Mapping[str, Any]]:
    out: list[Mapping[str, Any]] = []
    for node in nodes if isinstance(nodes, list) else []:
        if not isinstance(node, Mapping) or node.get("negate"):
            continue
        out.extend(m for m in node.get("cpeMatch") or [] if isinstance(m, Mapping))
        out.extend(_nodes(node.get("nodes")))
    return out


def parse_answer(data: Mapping[str, Any], cpe: Cpe) -> dict[str, list[NvdRange]]:
    """CVE -> the vulnerable criteria naming ``cpe``, from one page of the CVE API."""
    out: dict[str, list[NvdRange]] = {}
    for item in data.get("vulnerabilities") or []:
        record = item.get("cve") if isinstance(item, Mapping) else None
        if not isinstance(record, Mapping) or not isinstance(record.get("id"), str):
            continue
        cve = record["id"][:30]
        for conf in record.get("configurations") or []:
            if not isinstance(conf, Mapping) or conf.get("negate"):
                continue
            for match in _nodes(conf.get("nodes")):
                found = _criterion(match, cpe)
                if found is not None and found not in out.setdefault(cve, []):
                    out[cve].append(found)
        if cve in out and not out[cve]:
            del out[cve]
    return out


def _one(version: str, criterion: NvdRange) -> Answer:
    if criterion.start is None and criterion.end is None:
        listed = criterion.version or "*"
        if listed == "*":
            return True
        if listed in ANY:
            return None  # "-": no version given by NVD
        return same_version(version, listed)
    bounds = []
    if criterion.start is not None:
        bounds.append((">=" if criterion.start_incl else ">") + criterion.start)
    if criterion.end is not None:
        bounds.append(("<=" if criterion.end_incl else "<") + criterion.end)
    return in_range(version, "|".join(bounds))


def affected(criteria: list[NvdRange], version: str | None) -> Answer:
    """True: the version is listed as affected; False: no criterion includes it; None:
    cannot tell (no version, or a range seetact cannot compare)."""
    if version is None or not criteria:
        return None
    answers = [_one(version, c) for c in criteria]
    if any(a is True for a in answers):
        return True
    return False if all(a is False for a in answers) else None


async def _get(http: httpx.AsyncClient, url: str, key: str | None) -> Any:
    headers = {"apiKey": key} if key else {}
    try:
        async with http.stream("GET", url, headers=headers) as response:
            if response.status_code in (401, 403, 404):
                raise FeedError(
                    f"NVD refused the request: HTTP {response.status_code}", code="nvd_refused"
                )
            if response.status_code != 200:  # a redirect is never followed with the key
                raise FeedError(f"NVD answered HTTP {response.status_code}", code="nvd_unreachable")
            chunks: list[bytes] = []
            size = 0
            async for chunk in response.aiter_bytes():
                size += len(chunk)
                if size > MAX_PAGE_BYTES:
                    raise FeedError("an NVD answer is larger than the limit", code="nvd_too_large")
                chunks.append(chunk)
    except (httpx.HTTPError, ssl.SSLError) as exc:  # TLS alerts after the handshake
        raise FeedError(
            f"NVD could not be reached: {type(exc).__name__}", code="nvd_unreachable"
        ) from exc
    try:
        return json.loads(b"".join(chunks).decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise FeedError("NVD's answer is not JSON", code="nvd_invalid") from exc


async def kev_cves(
    http: httpx.AsyncClient, cpe: Cpe, *, key: str | None, pause: Pause
) -> dict[str, list[NvdRange]]:
    """Every KEV CVE NVD lists for ``cpe``, page by page."""
    out: dict[str, list[NvdRange]] = {}
    start = 0
    for page in range(MAX_PAGES):
        query = urlencode(
            {"virtualMatchString": cpe.short(), "resultsPerPage": PAGE, "startIndex": start}
        )
        data = await _get(http, f"{CVE_API}?{query}&hasKev", key)
        if not isinstance(data, Mapping):
            raise FeedError("NVD's answer is not an object", code="nvd_invalid")
        for cve, criteria in parse_answer(data, cpe).items():
            out.setdefault(cve, []).extend(c for c in criteria if c not in out.get(cve, []))
        total = data.get("totalResults")
        got = len(data.get("vulnerabilities") or [])
        start += got
        if not isinstance(total, int) or got == 0 or start >= total:
            return out
        if page + 1 < MAX_PAGES and await pause(PAUSE_WITH_KEY_S if key else PAUSE_S):
            return out
    raise FeedError("NVD lists more CVEs for one CPE than seetact reads", code="nvd_too_large")


async def load_cache(session: AsyncSession, site_id: str) -> dict[str, dict[str, list[NvdRange]]]:
    """CPE -> CVE -> criteria, from the answers kept for the site."""
    rows = await session.scalars(select(NvdCpeCache).where(NvdCpeCache.site_id == site_id))
    return {
        row.cpe: {
            cve: [NvdRange.load(c) for c in criteria if isinstance(c, Mapping)]
            for cve, criteria in (row.cves or {}).items()
            if isinstance(criteria, list)
        }
        for row in rows
        if row.fetched_at is not None
    }


@dataclass
class Outcome:
    asked: int = 0
    failed: int = 0
    stopped: bool = False
    stale: list[str] = field(default_factory=list)  # CPEs without an answer for a week
    error: FeedError | None = None


async def refresh(
    sessionmaker: async_sessionmaker[AsyncSession],
    site_id: str,
    http: httpx.AsyncClient,
    key: str | None,
    now: datetime,
    pause: Pause,
) -> Outcome:
    """Ask NVD again for the site's CPEs whose answer is older than a day."""
    async with sessionmaker() as s:
        wanted: set[str] = set()
        for cpes in await s.scalars(
            select(InventoryItem.cpes).where(InventoryItem.site_id == site_id)
        ):
            wanted.update(c for c in cpes or [] if isinstance(c, str))
        cached = {
            row.cpe: row
            for row in await s.scalars(select(NvdCpeCache).where(NvdCpeCache.site_id == site_id))
        }
    outcome = Outcome()
    due = [
        c
        for c in sorted(wanted)
        if c not in cached or cached[c].fetched_at is None or now - cached[c].fetched_at >= FRESH  # type: ignore[operator]
    ][:MAX_CPES]
    for i, text in enumerate(due):
        if i and await pause(PAUSE_WITH_KEY_S if key else PAUSE_S):
            outcome.stopped = True
            break
        try:
            answer = await kev_cves(http, product_cpe(text), key=key, pause=pause)
        except (FeedError, CpeError) as exc:
            outcome.failed += 1
            outcome.error = (
                exc if isinstance(exc, FeedError) else FeedError(str(exc), code="nvd_invalid")
            )
            answer = None
        outcome.asked += 1
        async with sessionmaker.begin() as s:
            row = (
                await s.scalars(
                    select(NvdCpeCache).where(
                        NvdCpeCache.site_id == site_id, NvdCpeCache.cpe == text
                    )
                )
            ).one_or_none()
            if row is None:
                row = NvdCpeCache(site_id=site_id, cpe=text, cves={}, checked_at=now)
                s.add(row)
            row.checked_at = now
            if answer is not None:
                row.fetched_at = now
                row.cves = {cve: [c.dump() for c in criteria] for cve, criteria in answer.items()}
    async with sessionmaker.begin() as s:  # answers for CPEs no product has any more
        await s.execute(
            delete(NvdCpeCache).where(
                NvdCpeCache.site_id == site_id, NvdCpeCache.cpe.not_in(sorted(wanted) or [""])
            )
        )
    async with sessionmaker() as s:
        rows = await s.scalars(select(NvdCpeCache).where(NvdCpeCache.site_id == site_id))
        outcome.stale = sorted(
            row.cpe
            for row in rows
            if row.cpe in wanted and (row.fetched_at is None or now - row.fetched_at >= STALE_AFTER)
        )
    return outcome


async def status(
    session: AsyncSession, site_id: str, cpes: list[str], now: datetime
) -> list[dict[str, Any]]:
    """For a product page: when each CPE was last answered, and whether that is too old."""
    rows = {
        row.cpe: row
        for row in await session.scalars(
            select(NvdCpeCache).where(NvdCpeCache.site_id == site_id, NvdCpeCache.cpe.in_(cpes))
        )
    }
    out = []
    for cpe in cpes:
        row = rows.get(cpe)
        fetched = row.fetched_at if row is not None else None
        out.append(
            {
                "cpe": cpe,
                "checked_at": fetched.isoformat() if fetched else None,
                "stale": fetched is None or now - fetched >= STALE_AFTER,
            }
        )
    return out


# --- the CPE dictionary, for the product form ----------------------------------------------

CPE_API = "https://services.nvd.nist.gov/rest/json/cpes/2.0"
SEARCH_RESULTS = 2000
SEARCH_KEEP = timedelta(days=1)
SEARCH_PAUSE_S = PAUSE_S  # searches share NVD's limit with the KEV feed
TRANSPORT: httpx.AsyncBaseTransport | None = None  # tests put a mock here
_searches: dict[str, tuple[datetime, list[dict[str, Any]]]] = {}
_search_lock = asyncio.Lock()
_last_search: list[float] = [0.0]


def clear_search_cache() -> None:
    _searches.clear()
    _last_search[0] = 0.0


def parse_cpes(data: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The dictionary's names grouped by part, vendor and product, most entries first."""
    groups: dict[str, dict[str, Any]] = {}
    for item in data.get("products") or []:
        record = item.get("cpe") if isinstance(item, Mapping) else None
        if not isinstance(record, Mapping) or record.get("deprecated"):
            continue
        try:
            found = parse(str(record.get("cpeName") or ""))
        except CpeError:
            continue
        titles = [
            t.get("title")
            for t in record.get("titles") or []
            if isinstance(t, Mapping) and t.get("lang") == "en"
        ]
        key = Cpe(found.part, found.vendor, found.product).formatted()
        group = groups.setdefault(
            key,
            {
                "cpe": key,
                "part": found.part,
                "vendor": found.vendor,
                "product": found.product,
                "entries": 0,
                "example": str(titles[0])[:200] if titles else None,
            },
        )
        group["entries"] += 1
    return sorted(groups.values(), key=lambda g: (-g["entries"], g["cpe"]))


async def search_cpes(keyword: str, key: str | None, now: datetime) -> list[dict[str, Any]]:
    """Dictionary names for ``keyword``, asked at most once a day per keyword and paced
    with NVD's limit. FeedError when NVD cannot answer."""
    wanted = " ".join(keyword.lower().split())[:100]
    kept = _searches.get(wanted)
    if kept is not None and now - kept[0] < SEARCH_KEEP:
        return kept[1]
    async with _search_lock:
        loop = asyncio.get_running_loop()
        wait = _last_search[0] + (PAUSE_WITH_KEY_S if key else SEARCH_PAUSE_S) - loop.time()
        if wait > 0:
            await asyncio.sleep(wait)
        _last_search[0] = loop.time()
        query = urlencode({"keywordSearch": wanted, "resultsPerPage": SEARCH_RESULTS})
        async with httpx.AsyncClient(
            transport=TRANSPORT,
            timeout=TIMEOUT_S,
            follow_redirects=False,
            headers={"User-Agent": "teufelsberg-inventory"},
        ) as http:
            data = await _get(http, f"{CPE_API}?{query}", key)
    if not isinstance(data, Mapping):
        raise FeedError("NVD's answer is not an object", code="nvd_invalid")
    found = parse_cpes(data)[:50]
    _searches[wanted] = (now, found)
    return found
