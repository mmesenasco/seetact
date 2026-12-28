# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Core side of the plugin API: contexts and supervised background tasks."""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any, cast

from teufelsberg.credentials import STORED
from teufelsberg.db.models import Source
from teufelsberg.feeds import CoreFeed, FeedCore, is_core_feed
from teufelsberg.feeds.http import MAX_RETRY_AFTER_S
from teufelsberg.ingest.freshness import FreshnessMonitor
from teufelsberg.ingest.pipeline import IngestPipeline
from teufelsberg.ingest.sources import SourceRuntime
from teufelsberg.logging import get_logger
from teufelsberg.plugins.api import EventIn, PluginLog, check_state, error_code, redact_ips

RESTART_DELAY_S = 60.0


MAX_PLUGIN_TEXT = 500


def _clean(value: object) -> str:
    """Plugin text is third-party input: IP literals redacted, length capped."""
    return redact_ips(str(value))[:MAX_PLUGIN_TEXT]


class _SafeLog:
    """The logger handed to plugins: same contract as ingest errors (redact, truncate)."""

    def __init__(self, inner: Any) -> None:
        self._inner = inner

    def _emit(self, level: str, event: str, kw: dict[str, Any]) -> Any:
        safe = {
            k[:64]: v if isinstance(v, bool | int | float) or v is None else _clean(v)
            for k, v in kw.items()
        }
        return getattr(self._inner, level)(_clean(event), **safe)

    def info(self, event: str, **kw: Any) -> Any:
        return self._emit("info", event, kw)

    def warning(self, event: str, **kw: Any) -> Any:
        return self._emit("warning", event, kw)

    def error(self, event: str, **kw: Any) -> Any:
        return self._emit("error", event, kw)


class _Context:
    def __init__(self, host: PluginHost, src: SourceRuntime) -> None:
        self._host = host
        self._src = src
        self._log: PluginLog = _SafeLog(
            get_logger(f"plugin.{src.plugin.name}").bind(source=src.name)
        )

    @property
    def source_name(self) -> str:
        return self._src.name

    @property
    def options(self) -> Mapping[str, Any]:
        return self._src.options  # validated, defaults applied

    @property
    def log(self) -> PluginLog:
        return self._log

    def secret(self, option: str) -> str:
        path = self._src.cfg.options.get(option)
        if not path:
            raise KeyError(f"option {option!r} is not set for source {self._src.name!r}")
        if path == STORED:  # entered through the API or the UI, kept encrypted (ADR 0020)
            value = self._src.credentials.get(option)
            if value is None:
                raise KeyError(f"no credential is stored for {option!r} of {self._src.name!r}")
            return value
        with open(str(path), encoding="utf-8") as fh:
            return fh.read().strip()

    async def submit(self, events: Sequence[EventIn]) -> None:
        now = datetime.now(UTC)
        await self._host.pipeline.process(self._src, events, raw=None, received_at=now)
        await self._host.freshness.mark_alive(self._src.name, now, with_events=bool(events))

    async def heartbeat(self) -> None:
        # seetact's own check of the tool (a poll, CrowdSec's LAPI): a heartbeat (ADR 0050)
        await self._host.freshness.mark_alive(self._src.name, datetime.now(UTC), heartbeat=True)

    async def load_state(self) -> dict[str, Any]:
        async with self._host.pipeline.sessionmaker() as session:
            row = await session.get(Source, self._src.id)
            return dict(row.plugin_state or {}) if row is not None else {}

    async def save_state(self, state: Mapping[str, Any]) -> None:
        stored = check_state(state)
        async with self._host.pipeline.sessionmaker() as session, session.begin():
            row = await session.get(Source, self._src.id)
            if row is not None:
                row.plugin_state = stored

    async def pause(self, seconds: float) -> bool:
        return await self._host.pause(seconds)

    async def report_error(
        self,
        message: str,
        *,
        code: str = "plugin_error",
        status: int | None = None,
        retry_after_s: float | None = None,
    ) -> None:
        now = datetime.now(UTC)
        clean = error_code(code, "plugin_error")
        http_status = status if isinstance(status, int) and 100 <= status <= 599 else None
        if clean == "rate_limited":
            wait = min(max(float(retry_after_s or 0), 0.0), float(MAX_RETRY_AFTER_S))
            await self._host.freshness.mark_limited(
                self._src.name,
                _clean(message),
                http_status,
                now + timedelta(seconds=wait) if wait else None,
                now,
            )
            return
        await self._host.freshness.mark_error(
            self._src.name, clean, _clean(message), now, status=http_status
        )


class PluginHost:
    """Runs each active source's plugin task; follows the registry's changes (ADR 0020)."""

    def __init__(
        self,
        sources: dict[str, SourceRuntime],
        pipeline: IngestPipeline,
        freshness: FreshnessMonitor,
    ) -> None:
        self.sources = sources
        self.pipeline = pipeline
        self.freshness = freshness
        self._contexts = {name: _Context(self, src) for name, src in sources.items()}
        self._tasks: dict[str, asyncio.Task[None]] = {}
        self._feeds: dict[str, FeedCore] = {}  # running core feeds, to wake on changes
        self._started = False
        self._stopping = asyncio.Event()
        self._log = get_logger(__name__)

    async def pause(self, seconds: float) -> bool:
        """Wait ``seconds``, or less when the host is stopping; True when it is."""
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(self._stopping.wait(), seconds)
        return self._stopping.is_set()

    def inventory_changed(self, site_id: str) -> None:
        """A person changed the site's inventory: its feeds evaluate again now."""
        for core in self._feeds.values():
            if core.site_id == site_id:
                core.changed.set()

    def _kev_of(self, site_id: str) -> Callable[[str], str]:
        """Whether the site's KEV feed lists a CVE, from the catalogue it last read."""

        def listed(cve: str) -> str:
            from teufelsberg.explain_facts import kev_status

            return kev_status(self, site_id, cve)

        return listed

    def fetch_now(self, name: str) -> bool:
        """A person asked for a read now: wake the source's feed; False when it is not a
        running core feed (nothing to wake)."""
        core = self._feeds.get(name)
        if core is None:
            return False
        core.fetch_now.set()
        return True

    def context(self, name: str) -> _Context:
        return self._contexts[name]

    async def _supervise(self, name: str, src: SourceRuntime, ctx: _Context) -> None:
        while True:
            try:
                if is_core_feed(src.plugin):
                    feed = cast("CoreFeed", src.plugin)
                    core = FeedCore(
                        self.pipeline.sessionmaker,
                        src.site_id,
                        src.id,
                        self.freshness.writer,
                        self.pipeline.indicators,
                        kev=self._kev_of(src.site_id),
                    )
                    self._feeds[name] = core
                    try:
                        await feed.run_feed(ctx, core)
                    finally:
                        if self._feeds.get(name) is core:
                            del self._feeds[name]
                else:
                    await src.plugin.run(ctx)
                return  # plugin has no background work
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self._log.error("plugin_crashed", source=name, error=type(exc).__name__)
                await ctx.report_error(
                    f"plugin task crashed: {type(exc).__name__}", code="plugin_crashed"
                )
                if await self.pause(RESTART_DELAY_S):
                    return

    def _spawn(self, name: str) -> None:
        src, ctx = self.sources[name], self._contexts[name]
        self._tasks[name] = asyncio.create_task(
            self._supervise(name, src, ctx), name=f"plugin:{name}"
        )

    def _cancel(self, name: str) -> None:
        task = self._tasks.pop(name, None)
        if task is not None:
            task.cancel()

    def apply(self, name: str, src: SourceRuntime | None) -> None:
        """A source was (re)built (``src``) or deactivated (None): restart or stop its task."""
        self._cancel(name)
        if src is None:
            self._contexts.pop(name, None)
            return
        self._contexts[name] = _Context(self, src)
        if self._started:
            self._spawn(name)

    def start(self) -> None:
        self._started = True
        self._stopping.clear()
        for name in list(self.sources):
            self._spawn(name)

    async def stop(self, grace_s: float = 0.0) -> None:
        """Ask every task to stop at its next ``ctx.pause``; cancel what is still running
        after ``grace_s``. Cancelling mid-write can leave a database lock."""
        self._started = False
        self._stopping.set()
        tasks = list(self._tasks.values())
        if tasks and grace_s > 0:
            _, pending = await asyncio.wait(tasks, timeout=grace_s)
        else:
            pending = set(tasks)
        for task in pending:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        self._tasks.clear()
