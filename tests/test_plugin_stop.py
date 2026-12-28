"""Plugin and feed tasks stop between iterations (ADR 0029 follow-up to the core loops).

Stopping the app lets a plugin finish the iteration in progress, up to the grace
period, instead of cancelling it mid-write; a plugin that ignores ``ctx.pause``
is still cancelled after the grace period.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, ClassVar

import pytest
from starlette.testclient import TestClient

from teufelsberg import app as app_module
from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.feeds import FeedCore
from teufelsberg.feeds.advisories import AdvisoriesFeed
from teufelsberg.feeds.csaf import CsafFeed
from teufelsberg.feeds.epss import EpssFeed
from teufelsberg.feeds.euvd import EuvdFeed
from teufelsberg.feeds.kev import KevFeed
from teufelsberg.plugins.api import CollectorPlugin, PluginContext
from teufelsberg.plugins.registry import register


class PoliteCollector(CollectorPlugin):
    """Works for a while each iteration, then waits with ``ctx.pause``."""

    name = "polite"
    mode = "pull"
    finished: ClassVar[list[bool]] = []

    def default_freshness_s(self, options: Any) -> int:
        return 3600

    async def run(self, ctx: PluginContext) -> None:
        while True:
            await asyncio.sleep(0.3)  # the work of one iteration
            PoliteCollector.finished.append(True)
            if await ctx.pause(3600):
                return


class StubbornCollector(CollectorPlugin):
    """An older plugin that only sleeps: it must still be stopped."""

    name = "stubborn"
    mode = "pull"

    def default_freshness_s(self, options: Any) -> int:
        return 3600

    async def run(self, ctx: PluginContext) -> None:
        await asyncio.Event().wait()


register("polite", PoliteCollector)
register("stubborn", StubbornCollector)


def _settings(make: Callable[..., Settings], secret: Path, plugin: str) -> Settings:
    return make(
        sites=[{"name": "default", "internal_networks": ["192.0.2.0/24"]}],
        sources=[{"name": plugin, "plugin": plugin, "secret_file": secret}],
    )


def test_a_plugin_finishes_its_iteration_before_the_app_stops(
    make_settings: Callable[..., Settings], secret_file: Path
) -> None:
    PoliteCollector.finished.clear()
    with TestClient(create_app(_settings(make_settings, secret_file, "polite"))) as c:
        assert c.get("/healthz").status_code == 200
        started = time.monotonic()
    assert PoliteCollector.finished == [True]
    assert time.monotonic() - started < 2.0


def test_a_plugin_that_ignores_pause_is_cancelled_after_the_grace(
    make_settings: Callable[..., Settings], secret_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(app_module, "STOP_GRACE_S", 0.5)
    with TestClient(create_app(_settings(make_settings, secret_file, "stubborn"))) as c:
        assert c.get("/healthz").status_code == 200
        started = time.monotonic()
    assert time.monotonic() - started < 2.0


class _Ctx:
    """Just enough of a context for a feed's loop: pause says the source stops."""

    def __init__(self, options: dict[str, Any]) -> None:
        self.options = options
        self.paused: list[float] = []

    async def pause(self, seconds: float) -> bool:
        self.paused.append(seconds)
        return True


@pytest.mark.parametrize("feed", [KevFeed, CsafFeed, EpssFeed, AdvisoriesFeed, EuvdFeed])
async def test_core_feeds_return_when_the_source_stops(
    feed: type[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    polls: list[int] = []

    async def poll(self: Any, ctx: Any, core: Any, http: Any) -> bool:
        polls.append(1)
        return False

    monkeypatch.setattr(feed, "poll", poll)
    ctx = _Ctx({"interval_h": 24})
    core = FeedCore(None, "site", "source")  # type: ignore[arg-type]
    await asyncio.wait_for(feed().run_feed(ctx, core), timeout=2)
    assert polls == [1]
    assert len(ctx.paused) == 1
