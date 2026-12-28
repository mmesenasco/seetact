# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The watcher (ADR 0065): the same image in a third place, which expects the sentinel's
beacon and raises an alarm on its own channels when it stops. It reaches neither seetact
nor the sentinel and holds only the beacon's secret.

Beacons arrive over HTTP (``POST /beacon``: the sentinel's webhook JSON or the bare line)
or as files a bridge of yours drops in ``inbox`` (a radio, an SMS modem). Either way the
signed line inside is what counts.

- No valid beacon for ``silence_after_s`` (also right after the watcher starts): an alarm,
  resolved by the next one.
- A new start of the sentinel: a warning. Three or more beacons missing in a row: a
  warning (a radio loses some).
- A wrong signature, a replay or a beacon over 15 minutes away from the clock: ignored
  and counted.
"""

from __future__ import annotations

import asyncio
import contextlib
import time
from collections.abc import AsyncIterator, Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx2 as httpx
import structlog
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from teufelsberg.i18n import _
from teufelsberg.sentinel import beacon
from teufelsberg.sentinel.config import WatcherSettings, read_secret
from teufelsberg.sentinel.monitor import Alert
from teufelsberg.sentinel.service import TICK_S, Alerter

log = structlog.get_logger("teufelsberg.sentinel.watcher")

MAX_BODY = 8 * 1024
MAX_SKEW = timedelta(minutes=15)
PER_MINUTE = 60
GAP_WARNING = 3


class Watcher(Alerter):
    def __init__(
        self,
        settings: WatcherSettings,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        super().__init__(settings, transport=transport, clock=clock)
        self.settings = settings
        self.secret = read_secret(settings.secret_file, "watcher secret")
        self._window: list[float] = []

    def _rate_ok(self) -> bool:
        now = time.monotonic()
        self._window = [t for t in self._window if now - t < 60]
        if len(self._window) >= PER_MINUTE:
            return False
        self._window.append(now)
        return True

    async def receive(self, text: str) -> int:
        """A message that may carry a beacon: the HTTP status to answer."""
        if not self._rate_ok():
            return 429
        if len(text) > MAX_BODY:
            return 413
        line = beacon.find(text)
        if line is None:
            return 204  # another alert of the sentinel's: not for the watcher
        now = self.clock()
        alerts: list[Alert] = []
        async with self.lock:
            got = beacon.read(self.secret, line)
            st = self.state
            if (
                got is None
                or abs(now.timestamp() - got.at) > MAX_SKEW.total_seconds()
                or (got.boot == st.sentinel_boot and got.seq <= st.sentinel_seq)
            ):
                st.rejected += 1
                self._save()
                return 401 if got is None else 409
            if "silent" in st.open:
                st.open.pop("silent")
                alerts.append(
                    Alert("resumed", "info", _("The sentinel's beacon arrives again."), now)
                )
            if st.sentinel_boot is not None and got.boot != st.sentinel_boot:
                alerts.append(
                    Alert(
                        "sentinel_restarted",
                        "warning",
                        _("The sentinel restarted."),
                        now,
                        {"beacon": got.seq},
                    )
                )
            elif st.sentinel_seq >= 0 and got.seq - st.sentinel_seq - 1 >= GAP_WARNING:
                missing = got.seq - st.sentinel_seq - 1
                alerts.append(
                    Alert(
                        "beacons_lost",
                        "warning",
                        _("{n} beacons of the sentinel did not arrive.").format(n=missing),
                        now,
                        {"missing": missing},
                    )
                )
            st.sentinel_boot, st.sentinel_seq = got.boot, got.seq
            st.last_at = now.isoformat()
            self._enqueue(alerts)
            self._save()
        if alerts:
            await self.deliver()
        return 204

    async def tick(self) -> None:
        now = self.clock()
        async with self.lock:
            st = self.state
            if st.started_at is None:
                st.started_at = now.isoformat()
            last = datetime.fromisoformat(st.last_at or st.started_at)
            if (
                now - last > timedelta(seconds=self.settings.silence_after_s)
                and "silent" not in st.open
            ):
                text = (
                    _("No beacon from the sentinel since {at}.").format(at=st.last_at)
                    if st.last_at
                    else _("No beacon from the sentinel since the watcher started.")
                )
                st.open["silent"] = {"since": last.isoformat(), "text": text}
                self._enqueue([Alert("silent", "alarm", text, now, {"since": last.isoformat()})])
            self._release_held(now)
            self._spool_check(now)
            self._periodic_test(now)
            self._save()
        await self._read_inbox()
        await self.deliver()

    async def _read_inbox(self) -> None:
        """Beacons a bridge dropped as files: read, then removed. Names starting with a dot
        are still being written."""
        folder = self.settings.inbox
        if folder is None:
            return
        try:
            files = sorted(
                p for p in folder.iterdir() if p.is_file() and not p.name.startswith(".")
            )
        except OSError:
            log.warning("watcher_inbox_unreadable")
            return
        for path in files[:100]:
            try:
                data = path.read_bytes()[:MAX_BODY]
                path.unlink()
            except OSError:
                continue
            await self.receive(data.decode("utf-8", "replace"))

    def health(self) -> dict[str, Any]:
        return {
            "status": "ok",
            "last_beacon": self.state.last_at,
            "open_alarms": len(self.state.open),
            "queued": len(self.state.outbox),
        }


def create_watcher_app(watcher: Watcher, *, loop: bool = True) -> Starlette:
    async def receive(request: Request) -> Response:
        length = request.headers.get("content-length")
        if length is not None and length.isdigit() and int(length) > MAX_BODY:
            return Response(status_code=413)
        body = b""
        async for chunk in request.stream():
            body += chunk
            if len(body) > MAX_BODY:
                return Response(status_code=413)
        return Response(status_code=await watcher.receive(body.decode("utf-8", "replace")))

    async def healthz(request: Request) -> Response:
        return JSONResponse(watcher.health())

    @contextlib.asynccontextmanager
    async def lifespan(app: Starlette) -> AsyncIterator[None]:
        stop = asyncio.Event()

        async def run() -> None:
            while not stop.is_set():
                try:
                    await watcher.tick()
                except Exception:
                    log.exception("watcher_tick_failed")
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(stop.wait(), TICK_S)

        task = asyncio.create_task(run()) if loop else None
        yield
        stop.set()
        if task is not None:
            await task

    return Starlette(
        routes=[
            Route("/beacon", receive, methods=["POST"]),
            Route("/healthz", healthz, methods=["GET"]),
        ],
        lifespan=lifespan,
    )
