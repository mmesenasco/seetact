# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The sentinel service (ADR 0065): receives heartbeats, watches for silence, delivers
alerts on its own channels with retries, and keeps its state on its own volume.

HTTP: ``POST /heartbeat`` (signed, at most 64 KiB, at most 120 a minute; the answer is a
signed reply with the anchoring questions) and
``GET /healthz`` for an outside monitor. Nothing else is served.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import re
import time
import uuid
from collections.abc import AsyncIterator, Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Protocol

import httpx2 as httpx
import structlog
from pydantic import ValidationError
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from teufelsberg.i18n import _
from teufelsberg.sentinel import beacon
from teufelsberg.sentinel import state as store
from teufelsberg.sentinel.config import (
    Escalation,
    ExecChannel,
    SentinelChannel,
    SentinelConfigError,
    SentinelSettings,
    SpoolChannel,
    WebhookChannel,
    read_secret,
)
from teufelsberg.sentinel.monitor import Alert, Monitor
from teufelsberg.sentinel.protocol import (
    MAX_BODY,
    SIGNATURE_HEADER,
    TIMESTAMP_HEADER,
    Heartbeat,
    Reply,
    ShareAnswer,
    ShareRequest,
    sign,
    verify,
)
from teufelsberg.sentinel.sharing import SharingError, load_share, seal_for
from teufelsberg.sentinel.short import short

log = structlog.get_logger("teufelsberg.sentinel")

SCHEMA = "teufelsberg.sentinel/1"
DELIVERY_HEADER = "X-Teufelsberg-Delivery"
FIRST_RETRY = timedelta(seconds=30)
MAX_RETRY = timedelta(hours=1)
GIVE_UP_AFTER = timedelta(hours=24)
MAX_QUEUE = 1000
TICK_S = 10.0
PER_MINUTE = 120
CLEAR_FILE = "clear.json"
RELEASE_FILE = "release.json"
# what makes the sentinel keep its share of the vault key (ADR 0069)
WITHHOLD_ON = frozenset(
    {
        "chain_missing",
        "chain_rewound",
        "chain_rewritten",
        "chain_history_rewritten",
        "chain_entry_missing",
        "instance_changed",
        "unanswered",
        "trap",
    }
)
BUSY_ALARM_AFTER = timedelta(minutes=5)
TRAP_EVERY = timedelta(minutes=15)
_TRAP_SAFE = re.compile(r"[^A-Za-z0-9._-]+")
DOWN_AFTER = 3  # failed deliveries in a row before the other channels hear of it
OUTPUT_MAX = 200


class AlertingSettings(Protocol):
    @property
    def channels(self) -> list[SentinelChannel]: ...
    @property
    def escalation(self) -> Escalation | None: ...
    @property
    def test_every_h(self) -> int | None: ...
    @property
    def state_dir(self) -> Path: ...


def _retry(attempts: int) -> timedelta:
    seconds = FIRST_RETRY.total_seconds() * 2 ** min(attempts - 1, 16)
    return min(timedelta(seconds=seconds), MAX_RETRY)


class Alerter:
    """Alerts on channels a person configured in a file: a persisted queue, retries,
    grouping, escalation, channels that stop delivering, periodic tests. The sentinel and
    the watcher are both one."""

    def __init__(
        self,
        settings: AlertingSettings,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self.alerting = settings
        self.channels: dict[str, tuple[SentinelChannel, bytes | None]] = {
            c.name: (
                c,
                read_secret(c.secret_file, f"secret of channel {c.name}")
                if isinstance(c, WebhookChannel)
                else None,
            )
            for c in settings.channels
        }
        self.order = [c.name for c in settings.channels]
        # alerts never go to a channel that carries only the beacon
        self.alert_order = [c.name for c in settings.channels if not c.only_beacons]
        self.running: dict[str, asyncio.Lock] = {name: asyncio.Lock() for name in self.order}
        self.transport = transport
        self.clock = clock
        self.state = store.load(settings.state_dir)
        self.lock = asyncio.Lock()

    # --- delivery ------------------------------------------------------------------------

    def payload(self, alert: Alert) -> dict[str, Any]:
        return {
            "schema": SCHEMA,
            "kind": alert.kind,
            "severity": alert.severity,
            "text": alert.text,
            "at": alert.at.isoformat(),
            "instance": self.state.instance,
            "details": alert.details,
        }

    def _row(self, channel: str, alert: Alert, stage: int | None) -> dict[str, Any]:
        after = self.alerting.escalation.after_s if self.alerting.escalation else None
        return {
            "id": str(uuid.uuid4()),
            "channel": channel,
            "payload": self.payload(alert),
            "created_at": alert.at.isoformat(),
            "next_at": alert.at.isoformat(),
            "attempts": 0,
            "last_error": None,
            "stage": stage,
            "escalate_at": (alert.at + timedelta(seconds=after)).isoformat()
            if stage is not None and after is not None
            else None,
        }

    def _put(self, row: dict[str, Any]) -> None:
        if len(self.state.outbox) >= MAX_QUEUE:
            self.state.failed += 1  # counted, never silently: status shows it
            return
        self.state.outbox.append(row)

    def _held(self, channel: str, alert: Alert) -> bool:
        """A narrow channel takes one message per kind per interval; the rest are counted."""
        cfg = self.channels[channel][0]
        if (
            cfg.min_interval_s <= 0
            or alert.severity == "critical"
            or alert.kind in ("test", "beacon")
        ):
            return False
        key = f"{channel}|{alert.kind}"
        slot = self.state.held.get(key)
        if slot is not None and alert.at - datetime.fromisoformat(slot["last"]) < timedelta(
            seconds=cfg.min_interval_s
        ):
            slot["count"] = int(slot.get("count", 0)) + 1
            return True
        self.state.held[key] = {"last": alert.at.isoformat(), "count": 0}
        return False

    def _enqueue(
        self,
        alerts: list[Alert],
        *,
        only: list[str] | None = None,
        escalate: bool = True,
        quiet: bool = False,
    ) -> None:
        for alert in alerts:
            if not quiet:
                log.warning("sentinel_alert", kind=alert.kind, severity=alert.severity)
            targets = only if only is not None else self.alert_order
            if escalate and only is None and self.alerting.escalation is not None:
                targets = self.alert_order[:1]
            for name in targets:
                if self._held(name, alert):
                    continue
                stage = self.alert_order.index(name) if escalate and only is None else None
                if self.alerting.escalation is None:
                    stage = None
                self._put(self._row(name, alert, stage))

    def _others(self, channel: str) -> list[str]:
        return [n for n in self.alert_order if n != channel]

    def _release_held(self, now: datetime) -> None:
        for key, slot in list(self.state.held.items()):
            channel, _sep, kind = key.partition("|")
            if channel not in self.channels:
                del self.state.held[key]
                continue
            interval = timedelta(seconds=self.channels[channel][0].min_interval_s)
            count = int(slot.get("count", 0))
            if count and now - datetime.fromisoformat(slot["last"]) >= interval:
                slot["last"], slot["count"] = now.isoformat(), 0
                alert = Alert(
                    kind,
                    "warning",
                    _("{n} more alerts of kind {kind} were held back on this channel.").format(
                        n=count, kind=kind
                    ),
                    now,
                    {"held": count},
                )
                self._put(self._row(channel, alert, None))

    def _channel_down(self, channel: str, why: str, now: datetime) -> None:
        key = f"channel_down:{channel}"
        if key in self.state.open:
            return
        text = _("The sentinel's channel {name} does not deliver ({why}).").format(
            name=channel, why=why
        )
        self.state.open[key] = {"since": now.isoformat(), "text": text}
        alert = Alert("channel_down", "alarm", text, now, {"channel": channel, "error": why})
        self._enqueue([alert], only=self._others(channel), escalate=False)

    def _channel_up(self, channel: str, now: datetime) -> None:
        if self.state.open.pop(f"channel_down:{channel}", None) is None:
            return
        text = _("The sentinel's channel {name} delivers again.").format(name=channel)
        alert = Alert("channel_up", "info", text, now, {"channel": channel})
        self._enqueue([alert], only=self._others(channel), escalate=False)

    def _spool_check(self, now: datetime) -> None:
        for name, (cfg, _secret) in self.channels.items():
            if not isinstance(cfg, SpoolChannel):
                continue
            limit = now.timestamp() - cfg.stale_after_s
            try:
                stale = [
                    p
                    for p in cfg.directory.iterdir()
                    if not p.name.startswith(".") and p.stat().st_mtime < limit
                ]
            except OSError:
                self._channel_down(name, "spool_unreadable", now)
                continue
            if stale:
                self._channel_down(name, "spool_not_emptied", now)
            elif self.state.channel_failures.get(name, 0) == 0:
                self._channel_up(name, now)

    def _periodic_test(self, now: datetime) -> None:
        every = self.alerting.test_every_h
        if every is None:
            return
        last = datetime.fromisoformat(self.state.last_test_at) if self.state.last_test_at else None
        if last is not None and now - last < timedelta(hours=every):
            return
        self.state.last_test_at = now.isoformat()
        alert = Alert("test", "info", _("Test message from the seetact sentinel."), now)
        self._enqueue([alert], only=list(self.order), escalate=False)

    async def send(self, channel: str, payload: dict[str, Any], delivery_id: str) -> str | None:
        """One delivery: ``None`` when delivered, else a short error code."""
        cfg, secret = self.channels[channel]
        doc = {**payload, "id": delivery_id, "short": short(payload, delivery_id)}
        if isinstance(cfg, ExecChannel):
            async with self.running[channel]:  # one at a time per channel
                return await _run(cfg, doc)
        if isinstance(cfg, SpoolChannel):
            return _spool(cfg, doc)
        assert secret is not None
        body = json.dumps(doc, sort_keys=True).encode()
        stamp = str(int(time.time()))
        headers = {
            "Content-Type": "application/json",
            TIMESTAMP_HEADER: stamp,
            DELIVERY_HEADER: delivery_id,
            SIGNATURE_HEADER: sign(secret, stamp, body),
        }
        try:
            async with httpx.AsyncClient(
                transport=self.transport,
                timeout=cfg.timeout_s,
                follow_redirects=False,
                verify=True,
            ) as client:
                response = await client.post(cfg.url, content=body, headers=headers)
        except httpx.TimeoutException:
            return "timeout"
        except httpx.ConnectError:
            return "connect_error"
        except httpx.HTTPError:
            return "http_error"
        return None if 200 <= response.status_code < 300 else f"http_{response.status_code}"

    async def deliver(self) -> int:
        now = self.clock()
        async with self.lock:
            self._escalate(now)
        due = [r for r in list(self.state.outbox) if datetime.fromisoformat(r["next_at"]) <= now]
        for row in due:
            error = (
                await self.send(row["channel"], row["payload"], row["id"])
                if row["channel"] in self.channels
                else "channel_removed"
            )
            async with self.lock:
                if row not in self.state.outbox:
                    continue
                name = row["channel"]
                if error is None:
                    self.state.outbox.remove(row)
                    self.state.channel_failures[name] = 0
                    self._channel_up(name, now)
                    continue
                row["attempts"] += 1
                row["last_error"] = error
                failures = self.state.channel_failures.get(name, 0) + 1
                self.state.channel_failures[name] = failures
                if failures >= DOWN_AFTER:
                    self._channel_down(name, error, now)
                if now - datetime.fromisoformat(row["created_at"]) >= GIVE_UP_AFTER:
                    self.state.outbox.remove(row)
                    self.state.failed += 1
                    log.error("sentinel_delivery_abandoned", channel=name, error=error)
                else:
                    row["next_at"] = (now + _retry(row["attempts"])).isoformat()
                    log.warning("sentinel_delivery_failed", channel=name, error=error)
        async with self.lock:
            self._save()
        return len(due)

    def _escalate(self, now: datetime) -> None:
        """Not delivered in time on one channel: the next channel gets it too."""
        for row in list(self.state.outbox):
            at = row.get("escalate_at")
            stage = row.get("stage")
            if at is None or stage is None or datetime.fromisoformat(at) > now:
                continue
            row["escalate_at"] = None
            if stage + 1 < len(self.alert_order):
                alert_at = datetime.fromisoformat(row["payload"]["at"])
                nxt = {
                    **self._row(
                        self.alert_order[stage + 1], Alert("x", "info", "", alert_at), stage + 1
                    ),
                    "payload": row["payload"],
                }
                nxt["escalate_at"] = (
                    (now + timedelta(seconds=self.alerting.escalation.after_s)).isoformat()
                    if self.alerting.escalation
                    else None
                )
                self._put(nxt)

    def _save(self) -> None:
        store.save(self.state, self.alerting.state_dir)


class Sentinel(Alerter):
    def __init__(
        self,
        settings: SentinelSettings,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        super().__init__(settings, transport=transport, clock=clock)
        self.settings = settings
        self.secret = read_secret(settings.secret_file, "sentinel secret")
        self.monitor = Monitor(self.state, settings.silence_after_s, settings.report_every_h)
        self.boot = uuid.uuid4().hex[:8]  # this start, as the watcher sees it
        self.beacon_secret = (
            read_secret(settings.watcher.secret_file, "watcher secret")
            if settings.watcher is not None
            else None
        )
        self._window: list[float] = []
        self._trap_window: list[float] = []
        try:  # a share that does not open stops the start: better now than at the need
            self.has_share = load_share(settings.state_dir, self.secret) is not None
        except SharingError as exc:
            raise SentinelConfigError(f"vault share: {exc}") from exc

    # --- the vault share (ADR 0069) --------------------------------------------------------

    def _enqueue(
        self,
        alerts: list[Alert],
        *,
        only: list[str] | None = None,
        escalate: bool = True,
        quiet: bool = False,
    ) -> None:
        compromise = [
            a
            for a in alerts
            if a.kind in WITHHOLD_ON
            or (a.kind == "signal" and a.details.get("signal") == "seetact.decoy.used")
        ]
        if compromise and self.has_share and self.state.share_withheld is None:
            first = compromise[0]
            self.state.share_withheld = {"since": first.at.isoformat(), "reason": first.kind}
            alerts = [
                *alerts,
                Alert(
                    "share_withheld",
                    "critical",
                    _(
                        "The sentinel keeps its share of seetact's vault key from now on "
                        "({reason}): a restarted seetact cannot open its vault. Release it "
                        "on this node with `seetact sentinel release` once the cause is "
                        "understood."
                    ).format(reason=first.kind),
                    first.at,
                    {"reason": first.kind},
                ),
            ]
        super()._enqueue(alerts, only=only, escalate=escalate, quiet=quiet)

    def _apply_release(self, now: datetime) -> None:
        path = self.settings.state_dir / RELEASE_FILE
        if not path.exists():
            return
        path.unlink(missing_ok=True)
        if self.state.share_withheld is None:
            return
        since = self.state.share_withheld.get("since")
        self.state.share_withheld = None
        log.warning("sentinel_share_released")
        self._enqueue(
            [
                Alert(
                    "share_released",
                    "warning",
                    _(
                        "A person released the sentinel's share of the vault key on its node "
                        "(kept back since {since}): seetact can start again."
                    ).format(since=since),
                    now,
                    {"since": since},
                )
            ]
        )

    async def share(
        self, body: bytes, timestamp: str, signature: str
    ) -> tuple[int, bytes | None, dict[str, str]]:
        """A start of seetact asks for the share: the status, and the signed answer."""
        if not self._rate_ok():
            return 429, None, {}
        if len(body) > MAX_BODY:
            return 413, None, {}
        now = self.clock()
        async with self.lock:
            if not verify(self.secret, timestamp, body, signature, now.timestamp()):
                self.state.rejected += 1
                self._save()
                return 401, None, {}
            try:
                req = ShareRequest.model_validate(json.loads(body))
            except (ValueError, ValidationError):
                self.state.rejected += 1
                self._save()
                return 422, None, {}
            status, answer, alerts = self._answer_share(req, now)
            self._enqueue(alerts)
            self._save()
        if alerts:
            await self.deliver()
        reply = answer.model_dump_json(by_alias=True, exclude_none=True).encode()
        stamp = str(int(time.time()))
        return (
            status,
            reply,
            {
                "Content-Type": "application/json",
                TIMESTAMP_HEADER: stamp,
                SIGNATURE_HEADER: sign(self.secret, stamp, reply),
            },
        )

    def _answer_share(
        self, req: ShareRequest, now: datetime
    ) -> tuple[int, ShareAnswer, list[Alert]]:
        st = self.state
        if not self.has_share:
            return 404, ShareAnswer(boot=req.boot, refused="none"), []
        if st.share_withheld is not None:
            log.warning("sentinel_share_refused", reason="withheld")
            return 403, ShareAnswer(boot=req.boot, refused="withheld"), []
        last = datetime.fromisoformat(st.last_at) if st.last_at else None
        alive = timedelta(seconds=2 * st.interval_s + 15)
        if st.boot is not None and st.boot != req.boot and last is not None and now - last < alive:
            # another start still beats: a restart waits for the old one to stop; a second
            # seetact beside the first never gets the key
            alerts: list[Alert] = []
            busy = st.share_busy if st.share_busy and st.share_busy["boot"] == req.boot else None
            if busy is None:
                st.share_busy = {"boot": req.boot, "since": now.isoformat()}
            elif now - datetime.fromisoformat(busy["since"]) >= BUSY_ALARM_AFTER:
                alerts = self.monitor._open(
                    "share_two_starts",
                    "alarm",
                    _(
                        "A second seetact asks for the vault key's share while the first one "
                        "still sends heartbeats: someone may be running a copy of it."
                    ),
                    now,
                    {},
                )
            return 409, ShareAnswer(boot=req.boot, refused="busy"), alerts
        try:
            text = load_share(self.settings.state_dir, self.secret)
            assert text is not None
            sealed = seal_for(req.key, req.boot, text)
        except (SharingError, AssertionError):
            return 422, ShareAnswer(boot=req.boot, refused="none"), []
        st.share_busy = None
        alerts = []
        if req.boot not in st.share_given:
            given = list(st.share_given.items())[-9:]
            st.share_given = dict([*given, (req.boot, now.isoformat())])
            alerts.append(
                Alert(
                    "share_delivered",
                    "info",
                    _(
                        "The sentinel gave its share of the vault key to a start of seetact "
                        "({boot}). If seetact did not just start, someone else asked for it."
                    ).format(boot=req.boot[:8]),
                    now,
                    {"boot": req.boot[:8]},
                )
            )
        return 200, ShareAnswer(boot=req.boot, **sealed), alerts

    # --- input ---------------------------------------------------------------------------

    def _rate_ok(self) -> bool:
        now = time.monotonic()
        self._window = [t for t in self._window if now - t < 60]
        if len(self._window) >= PER_MINUTE:
            return False
        self._window.append(now)
        return True

    async def receive(self, body: bytes, timestamp: str, signature: str) -> int:
        """A heartbeat: the HTTP status to answer."""
        return (await self.handle(body, timestamp, signature))[0]

    async def handle(
        self, body: bytes, timestamp: str, signature: str
    ) -> tuple[int, bytes | None, dict[str, str]]:
        """A heartbeat: the status, and on success the signed reply with its headers."""
        status, reply = await self._handle(body, timestamp, signature)
        if reply is None:
            return status, None, {}
        stamp = str(int(time.time()))
        return (
            status,
            reply,
            {
                "Content-Type": "application/json",
                TIMESTAMP_HEADER: stamp,
                SIGNATURE_HEADER: sign(self.secret, stamp, reply),
            },
        )

    async def _handle(
        self, body: bytes, timestamp: str, signature: str
    ) -> tuple[int, bytes | None]:
        if not self._rate_ok():
            return 429, None
        if len(body) > MAX_BODY:
            return 413, None
        now = self.clock()
        async with self.lock:
            if not verify(self.secret, timestamp, body, signature, now.timestamp()):
                self.state.rejected += 1
                self._save()
                return 401, None
            try:
                hb = Heartbeat.model_validate(json.loads(body))
            except (ValueError, ValidationError):
                self.state.rejected += 1
                self._save()
                return 422, None
            if not self.monitor.accepts(hb):
                self.state.rejected += 1
                self._save()
                return 409, None
            alerts = self.monitor.heartbeat(
                hb, now, store.maintenance_until(self.settings.state_dir)
            )
            self._enqueue(alerts)
            reply = Reply(ask=self.monitor.questions(now))
            self._save()
        if alerts:
            await self.deliver()
        return 200, reply.model_dump_json(by_alias=True).encode()

    # --- time ----------------------------------------------------------------------------

    async def tick(self) -> None:
        now = self.clock()
        async with self.lock:
            self._apply_clear()
            self._apply_release(now)
            self._enqueue(self.monitor.tick(now))
            self._release_held(now)
            self._spool_check(now)
            self._periodic_test(now)
            self._beacon(now)
            self._save()
        await self.deliver()

    def _beacon(self, now: datetime) -> None:
        """The signed line the watcher expects, on its channels only."""
        cfg = self.settings.watcher
        if cfg is None or self.beacon_secret is None:
            return
        last = (
            datetime.fromisoformat(self.state.last_beacon_at) if self.state.last_beacon_at else None
        )
        if last is not None and now - last < timedelta(seconds=cfg.every_s):
            return
        self.state.beacon_seq += 1
        self.state.last_beacon_at = now.isoformat()
        line = beacon.make(
            self.beacon_secret,
            beacon.Beacon(
                self.boot, self.state.beacon_seq, int(now.timestamp()), len(self.state.open)
            ),
        )
        alert = Alert("beacon", "info", line, now, {"beacon": line})
        self._enqueue([alert], only=list(cfg.channels), escalate=False, quiet=True)

    def _apply_clear(self) -> None:
        path = self.settings.state_dir / CLEAR_FILE
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError):
            return
        path.unlink(missing_ok=True)
        key = data.get("key") if isinstance(data, dict) else None
        cleared = self.monitor.clear(key if isinstance(key, str) else None)
        log.info("sentinel_alarms_cleared", keys=cleared)

    # --- the trap ------------------------------------------------------------------------

    def _trap_rate_ok(self) -> bool:
        assert self.settings.trap is not None
        now = time.monotonic()
        self._trap_window = [t for t in self._trap_window if now - t < 60]
        if len(self._trap_window) >= self.settings.trap.per_minute:
            return False
        self._trap_window.append(now)
        return True

    async def trap_hit(self, address: str, method: str, path: str) -> int:
        """Someone called the trap: only a decoy credential leads here. The first path
        segment names the decoy; one alert per decoy every 15 minutes, with the count."""
        if not self._trap_rate_ok():
            return 429
        now = self.clock()
        decoy = _TRAP_SAFE.sub("", path.strip("/").split("/", 1)[0])[:32] or "unknown"
        async with self.lock:
            slot = self.state.trap.setdefault(decoy, {"last": None, "count": 0})
            slot["count"] = int(slot.get("count", 0)) + 1
            last = datetime.fromisoformat(slot["last"]) if slot.get("last") else None
            alerts: list[Alert] = []
            if last is None or now - last >= TRAP_EVERY:
                count, slot["last"], slot["count"] = slot["count"], now.isoformat(), 0
                alerts.append(
                    Alert(
                        "trap",
                        "critical",
                        _(
                            "Someone used a decoy credential of seetact ({decoy}): keys taken "
                            "from seetact's database are being tried. {count} requests."
                        ).format(decoy=decoy, count=count),
                        now,
                        {
                            "decoy": decoy,
                            "count": count,
                            "method": _TRAP_SAFE.sub("", method)[:10],
                            "path": "".join(c for c in path if c.isprintable())[:100],
                            "address": address[:64],
                        },
                    )
                )
            self._enqueue(alerts)
            self._save()
        if alerts:
            await self.deliver()
        return 401

    # --- status --------------------------------------------------------------------------

    def health(self) -> dict[str, Any]:
        return {
            "status": "ok",
            "last_heartbeat": self.state.last_at,
            "open_alarms": len(self.state.open),
            "queued": len(self.state.outbox),
        }


def create_sentinel_app(sentinel: Sentinel, *, loop: bool = True) -> Starlette:
    async def _body(request: Request) -> bytes | None:
        """The body, or None past the size cap (read in chunks, never all at once)."""
        length = request.headers.get("content-length")
        if length is not None and length.isdigit() and int(length) > MAX_BODY:
            return None
        body = b""
        async for chunk in request.stream():
            body += chunk
            if len(body) > MAX_BODY:
                return None
        return body

    async def heartbeat(request: Request) -> Response:
        body = await _body(request)
        if body is None:
            return Response(status_code=413)
        status, reply, headers = await sentinel.handle(
            body,
            request.headers.get(TIMESTAMP_HEADER, ""),
            request.headers.get(SIGNATURE_HEADER, ""),
        )
        return Response(content=reply, status_code=status, headers=headers)

    async def share(request: Request) -> Response:
        body = await _body(request)
        if body is None:
            return Response(status_code=413)
        status, reply, headers = await sentinel.share(
            body,
            request.headers.get(TIMESTAMP_HEADER, ""),
            request.headers.get(SIGNATURE_HEADER, ""),
        )
        return Response(content=reply, status_code=status, headers=headers)

    async def healthz(request: Request) -> Response:
        return JSONResponse(sentinel.health())

    @contextlib.asynccontextmanager
    async def lifespan(app: Starlette) -> AsyncIterator[None]:
        stop = asyncio.Event()

        async def run() -> None:
            while not stop.is_set():
                try:
                    await sentinel.tick()
                except Exception:
                    log.exception("sentinel_tick_failed")
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(stop.wait(), TICK_S)

        task = asyncio.create_task(run()) if loop else None
        yield
        stop.set()
        if task is not None:
            await task

    return Starlette(
        routes=[
            Route("/heartbeat", heartbeat, methods=["POST"]),
            Route("/share", share, methods=["POST"]),
            Route("/healthz", healthz, methods=["GET"]),
        ],
        lifespan=lifespan,
    )


def create_trap_app(sentinel: Sentinel) -> Starlette:
    """The trap: every path, every method, the same 401. The body is never read."""

    async def anything(request: Request) -> Response:
        client = request.client.host if request.client else "unknown"
        status = await sentinel.trap_hit(client, request.method, request.url.path)
        return JSONResponse({"error": "invalid credentials"}, status_code=status)

    methods = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
    return Starlette(
        routes=[
            Route("/", anything, methods=methods),
            Route("/{path:path}", anything, methods=methods),
        ]
    )


def request_release(state_dir: Path) -> None:
    """``seetact sentinel release``: the running service gives its share again from its
    next tick."""
    store.write_json(state_dir / RELEASE_FILE, {"requested": True})


def request_clear(state_dir: Path, key: str | None) -> None:
    """``seetact sentinel clear``: the running service clears at its next tick."""
    store.write_json(state_dir / CLEAR_FILE, {"key": key})


def _clean_env() -> dict[str, str]:
    return {"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8"}


async def _run(cfg: ExecChannel, doc: dict[str, Any]) -> str | None:
    """The program with its fixed arguments, no shell, a clean environment."""
    env = {
        **_clean_env(),
        "SEETACT_SHORT": doc["short"],
        "SEETACT_KIND": str(doc["kind"]),
        "SEETACT_SEVERITY": str(doc["severity"]),
    }
    try:
        proc = await asyncio.create_subprocess_exec(
            *cfg.command,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.PIPE,
            env=env,
        )
    except OSError:
        return "exec_not_started"
    try:
        _out, err = await asyncio.wait_for(
            proc.communicate(json.dumps(doc, sort_keys=True).encode()), cfg.timeout_s
        )
    except TimeoutError:
        proc.kill()
        await proc.wait()
        return "timeout"
    if proc.returncode == 0:
        return None
    log.warning(
        "sentinel_exec_failed",
        channel=cfg.name,
        code=proc.returncode,
        stderr=(err or b"")[:OUTPUT_MAX].decode("utf-8", "replace"),
    )
    return f"exit_{proc.returncode}"


def _spool(cfg: SpoolChannel, doc: dict[str, Any]) -> str | None:
    """One file per alert, written under a dot name and renamed: never read half-written."""
    stamp = datetime.fromisoformat(str(doc["at"])).strftime("%Y%m%dT%H%M%SZ")
    try:
        store.write_json(cfg.directory / f"{stamp}-{doc['id']}.json", doc)
    except OSError:
        return "spool_error"
    return None
