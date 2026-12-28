# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Core feeds (ADR 0021): first-party collectors that need core data.

A threat-intelligence feed such as CISA KEV is matched against the inventory and
keeps per-item state, which the plugin boundary (ADR 0014) deliberately hides
from plugins. Feeds therefore live in the core: they are listed with the plugins
so a feed is configured, monitored and managed as a source like any other, but
only the classes named in ``CORE_FEEDS`` receive ``FeedCore``. No entry point or
registration can take a core feed's name or subclass one.
"""

from __future__ import annotations

import abc
import asyncio
import contextlib
import random
import ssl
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, ClassVar, Literal

from teufelsberg.plugins.api import CollectorPlugin, PluginContext

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

    from teufelsberg.evidence.writer import EvidenceWriter
    from teufelsberg.feeds.http import FeedError, ServerWatch
    from teufelsberg.ingest.indicators import IndicatorIndex


async def _nothing() -> None:
    return None


@dataclass
class Pace:
    """When the provider asked to be left alone until (Retry-After)."""

    retry_until: datetime | None = None


# where a feed keeps the fingerprint and expiry of its client certificate
CLIENT_CERTIFICATE_KEY = "client_certificate"
# where it keeps the certificates of its servers at the last good read, and the one that
# was refused since: names, fingerprint and expiry, by a digest of the server's address
SERVER_KEY = "server_certificates"
REFUSED_KEY = "refused_certificate"
MAX_SERVERS = 4  # the address of the options, and those it redirects to


def _watch() -> ServerWatch:
    from teufelsberg.feeds.http import ServerWatch

    return ServerWatch()


@dataclass(frozen=True)
class FeedCore:
    """What the core lends a feed besides the plugin context."""

    sessionmaker: async_sessionmaker[AsyncSession]
    site_id: str
    source_id: str
    writer: EvidenceWriter | None = None  # audit entries a feed must leave (key pinning)
    indicators: IndicatorIndex | None = None  # the lists matched at ingest (ADR 0040)
    # Whether KEV lists a CVE: "listed", "absent" or "unknown" (no catalogue read yet).
    kev: Callable[[str], str] | None = None
    # Set when a person changes the site's inventory: evaluate again without fetching.
    changed: asyncio.Event = field(default_factory=asyncio.Event)
    # Set by "Fetch now" on the source's page: read again without waiting the interval.
    fetch_now: asyncio.Event = field(default_factory=asyncio.Event)
    pace: Pace = field(default_factory=Pace)
    # what the servers show of themselves; a feed attaches it to its client
    servers: ServerWatch = field(default_factory=_watch)

    async def wait(
        self, ctx: PluginContext, seconds: float
    ) -> Literal["stop", "inventory", "timer", "now"]:
        """Wait like ``ctx.pause``, or less when the inventory changed or a person asked
        for a read now; says which."""
        pause = asyncio.ensure_future(ctx.pause(seconds))
        changed = asyncio.ensure_future(self.changed.wait())
        asked = asyncio.ensure_future(self.fetch_now.wait())
        tasks = (pause, changed, asked)
        done, _ = await asyncio.wait(set(tasks), return_when=asyncio.FIRST_COMPLETED)
        for task in tasks:
            if task not in done:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task
        if pause in done and pause.result():
            return "stop"
        if self.fetch_now.is_set():
            self.fetch_now.clear()
            return "now"
        if self.changed.is_set():
            self.changed.clear()
            return "inventory"
        return "timer"

    async def wait_for_poll(
        self, ctx: PluginContext, seconds: float, again: Callable[[], Awaitable[None]]
    ) -> bool:
        """Wait ``seconds`` until the next poll, running ``again`` at each inventory
        change meanwhile; True when the host is stopping."""
        deadline = asyncio.get_running_loop().time() + seconds
        while True:
            left = deadline - asyncio.get_running_loop().time()
            if left <= 0:
                return False
            why = await self.wait(ctx, left)
            if why == "stop":
                return True
            if why in ("timer", "now"):
                return False
            await again()

    def next_wait(self, interval_s: float, now: datetime | None = None) -> float:
        """Seconds until the next read: the interval plus up to 10% (never less, so a
        provider's hourly limit holds), and never before the provider's Retry-After."""
        wait = interval_s * random.uniform(1.0, 1.1)  # noqa: S311 - jitter, not security
        until = self.pace.retry_until
        if until is not None:
            wait = max(wait, (until - (now or datetime.now(UTC))).total_seconds())
        return wait

    async def wait_next(
        self,
        ctx: PluginContext,
        interval_s: float,
        again: Callable[[], Awaitable[None]] | None = None,
    ) -> bool:
        """Wait for the next read (``next_wait``); True when the host is stopping. A
        "Fetch now" asked during the read that just ended is answered by that read."""
        self.fetch_now.clear()
        return await self.wait_for_poll(ctx, self.next_wait(interval_s), again or _nothing)

    async def report(self, ctx: PluginContext, exc: FeedError) -> None:
        """Report a failed read, keeping what the provider said: its HTTP status, and how
        long it asked to wait, which the next read respects."""
        wait = exc.retry_after_s
        self.pace.retry_until = datetime.now(UTC) + timedelta(seconds=wait) if wait else None
        code = await self._certificate_code(ctx) if exc.code == "tls_untrusted" else None
        await ctx.report_error(
            str(exc), code=code or exc.code, status=exc.status, retry_after_s=exc.retry_after_s
        )

    async def _certificate_code(self, ctx: PluginContext) -> str | None:
        """Why a certificate was refused, when what the server presents says more:
        ``tls_changed`` (another one than at the last good read) or ``tls_expired``."""
        found = await self.servers.refused()
        if found is None:
            return None
        server, facts = found
        state = await ctx.load_state()
        good = (state.get(SERVER_KEY) or {}).get(server)
        await ctx.save_state({**state, REFUSED_KEY: {"server": server, **facts}})
        if good is not None and good.get("sha256") != facts["sha256"]:
            return "tls_changed"
        return "tls_expired" if facts["expires"] < datetime.now(UTC).date().isoformat() else None

    async def good_read(self, ctx: PluginContext) -> None:
        """Keep the certificates the servers had at a read that went well."""
        state = await ctx.load_state()
        known = state.get(SERVER_KEY) or {}
        seen = dict(list({**known, **self.servers.accepted}.items())[-MAX_SERVERS:])
        if seen != known or REFUSED_KEY in state:
            kept = {k: v for k, v in state.items() if k != REFUSED_KEY}
            await ctx.save_state({**kept, SERVER_KEY: seen})

    async def tls(
        self,
        ctx: PluginContext,
        given: bool,
        client: bool = False,
        client_password: bool = False,
    ) -> ssl.SSLContext | bool:
        """How the feed checks its server: the public authorities, and the certificate
        authority of its options when ``given``; with ``client``, the client certificate
        it shows the server (its fingerprint and expiry go to the source's state, for the
        page and *Needs attention*). Anything that cannot be read is reported and the
        public authorities alone are used: the fetch then fails in words, never silently,
        and never without a check."""
        from teufelsberg.feeds.http import FeedError, feed_tls

        state = await ctx.load_state()
        try:
            context, identity = feed_tls(ctx.secret, given, client, client_password)
        except FeedError as exc:
            await self.report(ctx, exc)
            context, identity = True, None
        facts = identity.facts() if identity is not None else None
        if state.get(CLIENT_CERTIFICATE_KEY) != facts:
            kept = {k: v for k, v in state.items() if k != CLIENT_CERTIFICATE_KEY}
            await ctx.save_state({**kept, CLIENT_CERTIFICATE_KEY: facts} if facts else kept)
        return context

    async def wait_first(self, ctx: PluginContext, interval_s: float) -> bool:
        """Before the first read after a start: wait for what is left of the interval since
        the last good read, and for the provider's Retry-After, so a restart does not read
        again too soon. A source changed since its last good read (new options) reads at
        once, unless the provider asked to wait. True when the host is stopping."""
        from teufelsberg.db.models import Source

        now = datetime.now(UTC)
        try:
            async with self.sessionmaker() as s:
                row = await s.get(Source, self.source_id)
                last = row.last_success_at if row is not None else None
                until = row.retry_after_until if row is not None else None
                changed = row.updated_at if row is not None else None
        except Exception:  # no row to read: read now, as before
            return False
        left = 0.0
        if last is not None and not (changed is not None and _aware(changed) > _aware(last)):
            left = interval_s - (now - _aware(last)).total_seconds()
        if until is not None and _aware(until) > now:
            self.pace.retry_until = _aware(until)
            left = max(left, (_aware(until) - now).total_seconds())
        if left <= 0:
            return False
        return await self.wait_for_poll(ctx, left, _nothing)


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


class CoreFeed(CollectorPlugin):
    mode: ClassVar[Literal["push", "pull"]] = "pull"
    normalized_attributes: ClassVar[frozenset[str] | None] = frozenset({"cve", "exposed"})

    async def run(self, ctx: PluginContext) -> None:
        raise RuntimeError("a core feed runs through run_feed, with core services")

    @abc.abstractmethod
    async def run_feed(self, ctx: PluginContext, core: FeedCore) -> None: ...


def core_feeds() -> dict[str, type[CoreFeed]]:
    from teufelsberg.feeds.advisories import AdvisoriesFeed
    from teufelsberg.feeds.csaf import CsafFeed
    from teufelsberg.feeds.epss import EpssFeed
    from teufelsberg.feeds.euvd import EuvdFeed
    from teufelsberg.feeds.exposure import ExposureFeed
    from teufelsberg.feeds.ioc import IocFeed
    from teufelsberg.feeds.kev import KevFeed
    from teufelsberg.feeds.misp import MispFeed
    from teufelsberg.feeds.taxii import TaxiiFeed

    return {
        "kev": KevFeed,
        "csaf": CsafFeed,
        "epss": EpssFeed,
        "advisories": AdvisoriesFeed,
        "euvd": EuvdFeed,
        "ioc-feed": IocFeed,
        "taxii-feed": TaxiiFeed,
        "misp-feed": MispFeed,
        "exposure-check": ExposureFeed,
    }


def is_core_feed(plugin: CollectorPlugin) -> bool:
    """Only the exact classes listed in the core: a subclass gets nothing."""
    return type(plugin) in core_feeds().values()
