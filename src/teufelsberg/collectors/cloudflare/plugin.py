# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Cloudflare collector: the security events of one zone, read-only.

Many small sites sit behind Cloudflare, often on the free plan: the first filter (WAF,
bots, rate limits, DDoS) acts there and the origin sees little. Cloudflare is an external
detection engine; seetact reads what it found and correlates it (ADR 0025), never
changes a setting.

It polls the GraphQL Analytics API (``client``) every few minutes with an API token that
can only read the zone's analytics. Pushing logs (Logpush) needs a higher plan, so on the
plans most small sites use, polling is the only way; the token is a credential seetact
holds, stored encrypted.

The cursor (ADR 0014 amendment): the time up to which events were read, minus an overlap
because Cloudflare's analytics arrive a little late; records inside the overlap are
recognised by a short hash of their ray and rule. A missing state means reading a bounded
window (``first_lookback_s``), never everything. Cloudflare may sample the events it
returns: the counts are estimates, and the guide says so.
"""

from __future__ import annotations

import hashlib
import time
from collections import deque
from collections.abc import Awaitable, Callable, Mapping
from datetime import UTC, datetime, timedelta
from typing import Any, ClassVar, Literal

import httpx2 as httpx
from pydantic import BaseModel, ConfigDict, Field

from teufelsberg.collectors.cloudflare.client import CloudflareClient, CloudflareError, Limits
from teufelsberg.collectors.cloudflare.mapping import event_key, to_event
from teufelsberg.i18n import N_
from teufelsberg.plugins.api import CollectorPlugin, EventIn, FileRef, PluginContext

ZONE_ID = r"^[0-9a-f]{32}$"
OVERLAP = timedelta(minutes=10)
PAGE = 1000  # records per query; Cloudflare allows up to its zone's maxPageSize
MAX_PAGES = 20  # per poll: a flood is read over several polls, never dropped
MAX_EDGE_KEYS = 150  # keeps the state under 4 KB
SEEN = 50_000
LIMITS_EVERY_S = 24 * 3600
FLOOR_MARGIN = timedelta(minutes=10)  # stay clear of the oldest data Cloudflare keeps

Submit = Callable[[list[EventIn]], Awaitable[None]]


class CloudflareOptions(BaseModel):
    model_config = ConfigDict(extra="forbid")
    zone_id: str = Field(
        pattern=ZONE_ID,
        title=N_("Zone ID"),
        description=N_("The ID of the zone, shown on its overview page in Cloudflare."),
    )
    token_file: FileRef = Field(
        title=N_("API token"),
        description=N_("A token that can only read this zone's analytics."),
    )
    poll_interval_s: float = Field(
        default=300,
        ge=60,
        le=3600,
        title=N_("Check every"),
        description=N_("How often the security events are read."),
    )
    first_lookback_s: float = Field(
        default=24 * 3600,
        ge=300,
        le=30 * 24 * 3600,
        title=N_("First look back"),
        description=N_("How far back the first read goes."),
    )


def _short(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()[:12]


def _iso(when: datetime) -> str:
    return when.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _from_iso(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError:
        return None


def _record_time(record: Mapping[str, Any]) -> datetime | None:
    value = record.get("datetime")
    if not isinstance(value, str):
        return None
    try:
        when = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return when if when.tzinfo else when.replace(tzinfo=UTC)


class Reader:
    """One polling pass over the zone; the plugin's state goes in and out."""

    def __init__(self, client: CloudflareClient, lookback: timedelta) -> None:
        self.client = client
        self.lookback = lookback
        self.limits: Limits | None = None
        self._limits_at = 0.0
        self.seen: deque[str] = deque(maxlen=SEEN)
        self._seen_set: set[str] = set()
        self.dropped = 0
        self.read = 0
        self.behind = False  # more events than one poll reads: the next one goes on

    def _new(self, key: str) -> bool:
        if key in self._seen_set:
            return False
        if len(self.seen) == self.seen.maxlen:
            self._seen_set.discard(self.seen[0])
        self.seen.append(key)
        self._seen_set.add(key)
        return True

    async def zone_limits(self) -> Limits:
        if self.limits is None or time.monotonic() - self._limits_at > LIMITS_EVERY_S:
            self.limits = await self.client.limits()
            self._limits_at = time.monotonic()
        return self.limits

    def events(self, records: list[dict[str, Any]], known: set[str]) -> list[EventIn]:
        out = []
        for record in records:
            key = _short(event_key(record))
            if key in known or not self._new(key):
                continue
            self.read += 1
            event = to_event(record)
            if event is None:
                self.dropped += 1
                continue
            out.append(event)
        return out

    async def poll(
        self, state: Mapping[str, Any], now: datetime, submit: Submit
    ) -> tuple[dict[str, Any], bool]:
        """Read from the cursor to now. Returns the new state, and whether part of the
        window was older than Cloudflare keeps (a gap, never read)."""
        limits = await self.zone_limits()
        if not limits.enabled:
            raise CloudflareError(
                "cloudflare_not_available",
                "Cloudflare does not offer security events for this zone",
            )
        start = _from_iso(state.get("cursor")) or now - self.lookback
        floor = now - timedelta(seconds=limits.not_older_than_s) + FLOOR_MARGIN
        gap = start < floor
        start = max(start, floor)
        known = set(state.get("edge") or [])
        page = max(1, min(PAGE, limits.max_page))
        span = timedelta(seconds=limits.max_duration_s)
        edge: list[tuple[datetime, str]] = []
        window, pages = start, 0
        self.behind = False
        while window < now and not self.behind:
            end = min(window + span, now)
            while True:
                rows = await self.client.events(window, end, page)
                pages += 1
                await submit(self.events(rows, known))
                for row in rows:
                    when = _record_time(row)
                    if when is not None:
                        edge.append((when, _short(event_key(row))))
                if len(rows) < page:
                    window = end
                    break
                last = _record_time(rows[-1]) or end
                # a full page: go on from its last second (seen records are skipped); a
                # page of one second only moves on by a second, so the read never stalls
                window = last if last > window else window + timedelta(seconds=1)
                if pages >= MAX_PAGES:
                    self.behind = True
                    break
        cursor = window if self.behind else max(now - OVERLAP, start)
        keep = [k for when, k in sorted(edge) if when >= cursor - timedelta(seconds=1)]
        return {"cursor": _iso(cursor), "edge": keep[-MAX_EDGE_KEYS:]}, gap


class CloudflareCollector(CollectorPlugin):
    name: ClassVar[str] = "cloudflare"
    version: ClassVar[str] = "1"
    mode: ClassVar[Literal["push", "pull"]] = "pull"
    source_class: ClassVar[str] = "cdn"
    targets_from_requests: ClassVar[bool] = True  # the Host a request named
    normalized_attributes: ClassVar[frozenset[str] | None] = frozenset()
    title: ClassVar[str] = "Cloudflare"
    tagline: ClassVar[str] = "WAF, bots and rate limits in front of your site"
    summary: ClassVar[str] = (
        "What Cloudflare's WAF, bot checks and rate limits stopped or let through for one "
        "zone, read with a token that can only read its analytics."
    )
    options_model: ClassVar[type[BaseModel]] = CloudflareOptions
    default_store_raw: ClassVar[bool] = False  # events are built field by field

    def default_freshness_s(self, options: Mapping[str, Any]) -> int:
        # A successful poll is a heartbeat, even with nothing new; three missed polls (at
        # least half an hour) mean seetact cannot read the zone.
        return max(1800, int(3 * float(options.get("poll_interval_s", 300))))

    def client(self, ctx: PluginContext, transport: Any = None) -> CloudflareClient:
        return CloudflareClient(
            ctx.secret("token_file").strip(), str(ctx.options["zone_id"]), transport=transport
        )

    async def run(self, ctx: PluginContext, transport: Any = None) -> None:
        o = ctx.options
        reader = Reader(self.client(ctx, transport), timedelta(seconds=o["first_lookback_s"]))
        interval = float(o["poll_interval_s"])
        while True:
            now = datetime.now(UTC)
            try:
                state, gap = await reader.poll(await ctx.load_state(), now, ctx.submit)
                await ctx.save_state(state)
                if gap:
                    await ctx.report_error(
                        "security events older than Cloudflare keeps were never read",
                        code="cloudflare_gap",
                    )
                else:
                    await ctx.heartbeat()
                ctx.log.info(
                    "cloudflare_poll",
                    read=reader.read,
                    dropped=reader.dropped,
                    behind=reader.behind,
                )
                reader.read, reader.dropped = 0, 0
            except CloudflareError as exc:
                await ctx.report_error(
                    str(exc), code=exc.code, status=exc.status, retry_after_s=exc.retry_after_s
                )
            except httpx.HTTPError:
                await ctx.report_error(
                    "cannot reach Cloudflare (network or DNS)", code="cloudflare_unreachable"
                )
            # a backlog is read at once, not one page every few minutes
            if await ctx.pause(1.0 if reader.behind else interval):
                return
