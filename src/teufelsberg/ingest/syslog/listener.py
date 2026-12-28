# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The syslog listener (ADR 0032): accept, bind each sender to one source, parse, batch.

- TCP and TLS (mutual: the sender presents a certificate signed by the configured
  CA, and its SHA-256 fingerprint must belong to a source) and, if enabled, UDP.
- A sender bound to no source is dropped before any parsing and counted; a log
  line names its address at most once every ten minutes.
- Per sender: a message rate limit (beyond it, messages are dropped and counted);
  per listener: a connection limit and an idle timeout.
- Messages are parsed by the source's plugin as they arrive and written in small
  batches, once a second, through the same pipeline as HTTP (dedup, aggregation,
  rollups). A message the plugin does not consider a security event is counted
  as *filtered*; one it cannot read is counted as rejected (``invalid_payload``).

It runs only while this instance holds the instance lock (it is started by the
app after the lock is taken), so two instances never both listen.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import ipaddress
import re
import ssl
import time
from collections import Counter, defaultdict
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

from teufelsberg.config import SyslogListenerSettings
from teufelsberg.ingest.limits import SlidingWindow
from teufelsberg.ingest.syslog import framing, header
from teufelsberg.logging import get_logger
from teufelsberg.plugins.api import EventIn, ObservationIn, PayloadError, redact_ips

if TYPE_CHECKING:
    from teufelsberg.ingest.freshness import FreshnessMonitor
    from teufelsberg.ingest.pipeline import IngestPipeline
    from teufelsberg.ingest.sources import SourceRuntime

log = get_logger(__name__)
FLUSH_S = 1.0
UNKNOWN_LOG_EVERY_S = 600.0
MAX_UNKNOWN_KEPT = 64
MAX_UNKNOWN_SHOWN = 5
UNKNOWN_SHOWN_FOR = timedelta(hours=1)
MAX_PENDING_PER_SOURCE = 5000  # beyond it, a flush is forced


def program_name(app_name: str | None) -> str:
    """A program's name as it may be shown: the sender wrote it, so letters, digits and a
    few signs only, without its path."""
    name = re.sub(r"[^A-Za-z0-9_.-]", "", (app_name or "").rsplit("/", 1)[-1])
    return name[:40] or "no-name"


@dataclass
class _Pending:
    events: list[EventIn] = field(default_factory=list)
    observations: list[ObservationIn] = field(default_factory=list)
    filtered: int = 0
    unread: Counter[str] = field(default_factory=Counter)  # by program
    rejected: Counter[str] = field(default_factory=Counter)
    messages: int = 0


@dataclass
class Stats:
    """In-memory counters for /metrics and the status page."""

    messages: Counter[str] = field(default_factory=Counter)  # by source
    unknown_sender: int = 0
    ambiguous_sender: int = 0
    rate_limited: int = 0
    framing_errors: int = 0
    connections_refused: int = 0
    tls_failures: int = 0


def cert_fingerprint(der: bytes) -> str:
    return hashlib.sha256(der).hexdigest()


class SyslogListener:
    def __init__(
        self,
        settings: SyslogListenerSettings,
        sources: Callable[[], Mapping[str, SourceRuntime]],
        pipeline: IngestPipeline,
        freshness: FreshnessMonitor,
    ) -> None:
        self.settings = settings
        self._sources = sources
        self.pipeline = pipeline
        self.freshness = freshness
        self.stats = Stats()
        self._servers: list[asyncio.base_events.Server] = []
        self._udp: asyncio.DatagramTransport | None = None
        self._flusher: asyncio.Task[None] | None = None
        self._pending: dict[str, _Pending] = defaultdict(_Pending)
        self._rates: dict[str, SlidingWindow] = {}
        self._unknown_logged: dict[str, float] = {}
        # Recent senders bound to no source, for the live check of a syslog source:
        # address -> (last seen, messages or connections, transport). Memory only.
        self._unknown_recent: dict[str, tuple[datetime, int, str]] = {}
        self._connections = 0
        self.ports: dict[str, int] = {}

    # --- lifecycle ------------------------------------------------------------------------

    @property
    def running(self) -> bool:
        return bool(self._servers or self._udp)

    def wanted(self) -> bool:
        return any(s.plugin.mode == "syslog" for s in self._sources().values())

    async def sync(self) -> None:
        """Listen while at least one syslog source exists; stop when none is left."""
        if self.wanted() and not self.running:
            await self.start()
        elif not self.wanted() and self.running:
            await self.stop()

    async def start(self) -> None:
        cfg = self.settings
        if cfg.tcp_port is not None:
            server = await asyncio.start_server(
                lambda r, w: self._tcp(r, w, tls=False), cfg.host, cfg.tcp_port
            )
            self._servers.append(server)
            self.ports["tcp"] = server.sockets[0].getsockname()[1]
        if cfg.tls_port is not None:
            server = await asyncio.start_server(
                lambda r, w: self._tcp(r, w, tls=True),
                cfg.host,
                cfg.tls_port,
                ssl=self._tls_context(),
                ssl_handshake_timeout=10,
            )
            self._servers.append(server)
            self.ports["tls"] = server.sockets[0].getsockname()[1]
        if cfg.udp_port is not None:
            loop = asyncio.get_running_loop()
            transport, _ = await loop.create_datagram_endpoint(
                lambda: _Udp(self), local_addr=(cfg.host, cfg.udp_port)
            )
            self._udp = transport
            self.ports["udp"] = transport.get_extra_info("sockname")[1]
        self._flusher = asyncio.create_task(self._flush_loop(), name="syslog-flush")
        log.info("syslog_listening", **self.ports)

    async def stop(self) -> None:
        for server in self._servers:
            server.close()
            with contextlib.suppress(Exception):
                await asyncio.wait_for(server.wait_closed(), 5)
        self._servers.clear()
        if self._udp is not None:
            self._udp.close()
            self._udp = None
        if self._flusher is not None:
            self._flusher.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._flusher
            self._flusher = None
        await self.flush()
        self.ports.clear()

    def _tls_context(self) -> ssl.SSLContext:
        cfg = self.settings
        assert cfg.tls_cert_file is not None
        assert cfg.tls_key_file is not None
        assert cfg.tls_client_ca_file is not None
        ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(cfg.tls_cert_file, cfg.tls_key_file)
        ctx.load_verify_locations(cfg.tls_client_ca_file)
        ctx.verify_mode = ssl.CERT_REQUIRED  # mutual TLS: no certificate, no connection
        return ctx

    # --- binding ----------------------------------------------------------------------------

    def resolve(self, address: str, fingerprint: str | None) -> SourceRuntime | None:
        """The one source this sender belongs to, or None (ADR 0032)."""
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return None
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        found: list[SourceRuntime] = []
        for src in self._sources().values():
            senders = src.cfg.senders
            if src.plugin.mode != "syslog" or senders is None:
                continue
            if fingerprint is not None:
                if fingerprint in senders.cert_sha256:
                    found.append(src)
            elif any(ip.version == n.version and ip in n for n in senders.addresses):
                found.append(src)
        if len(found) > 1:
            # Two sources claim this sender (one from the API, say): never guess which.
            self.stats.ambiguous_sender += 1
            return None
        return found[0] if found else None

    def _unknown(self, address: str, transport: str) -> None:
        self.stats.unknown_sender += 1
        _at, count, _t = self._unknown_recent.pop(address, (None, 0, transport))
        self._unknown_recent[address] = (datetime.now(UTC), count + 1, transport)
        while len(self._unknown_recent) > MAX_UNKNOWN_KEPT:  # oldest first out
            del self._unknown_recent[next(iter(self._unknown_recent))]
        now = time.monotonic()
        if now - self._unknown_logged.get(address, -UNKNOWN_LOG_EVERY_S) >= UNKNOWN_LOG_EVERY_S:
            self._unknown_logged[address] = now
            log.warning("syslog_unknown_sender", sender=address, transport=transport)

    # --- receiving --------------------------------------------------------------------------

    async def _tcp(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, *, tls: bool
    ) -> None:
        peer = writer.get_extra_info("peername") or ("", 0)
        address = str(peer[0])
        try:
            if self._connections >= self.settings.max_connections:
                self.stats.connections_refused += 1
                return
            self._connections += 1
            try:
                fingerprint = None
                if tls:
                    der = writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
                    fingerprint = cert_fingerprint(der) if der else None
                    if fingerprint is None:
                        self.stats.tls_failures += 1
                        return
                src = self.resolve(address, fingerprint)
                if src is None:
                    self._unknown(address, "tls" if tls else "tcp")
                    return
                frames = framing.frames(
                    reader, self.settings.max_message_bytes, self.settings.idle_timeout_s
                )
                async for raw, truncated in frames:
                    self.receive(src, address, raw, truncated=truncated)
            finally:
                self._connections -= 1
        except framing.FramingError:
            self.stats.framing_errors += 1
        except (TimeoutError, ConnectionError, ssl.SSLError, OSError):
            pass  # idle, reset or broken: the sender reconnects
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await asyncio.wait_for(writer.wait_closed(), 5)

    def datagram(self, data: bytes, address: str) -> None:
        src = self.resolve(address, None)
        if src is None:
            self._unknown(address, "udp")
            return
        cap = self.settings.max_message_bytes
        for line in data.split(b"\n") if b"\n" in data.rstrip(b"\n") else [data]:
            line = line.rstrip(b"\r\n")
            if line:
                self.receive(src, address, line[:cap], truncated=len(line) > cap)

    def receive(self, src: SourceRuntime, address: str, raw: bytes, *, truncated: bool) -> None:
        """Parse one message for its source and queue the result."""
        now = datetime.now(UTC)
        rate = self._rates.get(address)
        if rate is None:
            rate = self._rates[address] = SlidingWindow(self.settings.max_messages_per_min)
        pending = self._pending[src.name]
        if not rate.hit(now):
            self.stats.rate_limited += 1
            pending.rejected["rate_limited"] += 1
            return
        self.stats.messages[src.name] += 1
        pending.messages += 1
        message = header.parse(raw, truncated=truncated)
        try:
            events = src.plugin.parse_syslog(message, src.options)
            unread = not events and src.plugin.unread(message, src.options)
        except PayloadError as exc:
            pending.rejected["invalid_payload"] += 1
            log.info(
                "syslog_message_rejected",
                source=src.name,
                error_code=exc.code,
                detail=redact_ips(str(exc))[:200],
            )
            return
        except Exception:  # a plugin bug must not stop the listener
            pending.rejected["parser_error"] += 1
            log.exception("syslog_parser_failed", source=src.name)
            return
        found = [e for e in events if isinstance(e, EventIn)]
        pending.observations.extend(o for o in events if isinstance(o, ObservationIn))
        if found:
            pending.events.extend(found)
        elif unread:
            pending.unread[program_name(message.app_name)] += 1
        else:  # observations are not events: the message counts as filtered (ADR 0035)
            pending.filtered += 1
        if max(len(pending.events), len(pending.observations)) >= MAX_PENDING_PER_SOURCE:
            asyncio.get_running_loop().create_task(self.flush())

    # --- writing ----------------------------------------------------------------------------

    async def _flush_loop(self) -> None:
        while True:
            await asyncio.sleep(FLUSH_S)
            try:
                await self.flush()
            except Exception:
                log.exception("syslog_flush_failed")

    async def flush(self) -> None:
        batches, self._pending = self._pending, defaultdict(_Pending)
        now = datetime.now(UTC)
        sources = self._sources()
        for name, batch in batches.items():
            src = sources.get(name)
            if src is None:  # paused or retired meanwhile
                continue
            result = await self.pipeline.process(
                src,
                batch.events,
                raw=None,  # syslog bodies are not stored (ADR 0032)
                received_at=now,
                filtered=batch.filtered,
                unread=batch.unread,
                rejected=batch.rejected,
                observations=batch.observations,
            )
            if batch.messages:
                accepted = result.accepted + result.deduplicated + result.aggregated
                await self.freshness.mark_alive(name, now, with_events=accepted > 0)

    def unknown_senders(self, within: timedelta = UNKNOWN_SHOWN_FOR) -> list[dict[str, Any]]:
        """Senders bound to no source seen recently, newest first: what the live check
        of a syslog source shows when its devices send from another address."""
        since = datetime.now(UTC) - within
        recent = sorted(
            ((at, a, n, t) for a, (at, n, t) in self._unknown_recent.items() if at >= since),
            reverse=True,
        )
        return [
            {"address": a, "at": at, "count": n, "transport": t}
            for at, a, n, t in recent[:MAX_UNKNOWN_SHOWN]
        ]

    def public(self) -> dict[str, Any]:
        s = self.stats
        return {
            "listening": dict(self.ports),
            "messages": dict(s.messages),
            "unknown_sender": s.unknown_sender,
            "ambiguous_sender": s.ambiguous_sender,
            "rate_limited": s.rate_limited,
            "framing_errors": s.framing_errors,
            "connections_refused": s.connections_refused,
            "tls_failures": s.tls_failures,
        }


class _Udp(asyncio.DatagramProtocol):
    def __init__(self, listener: SyslogListener) -> None:
        self.listener = listener

    def datagram_received(self, data: bytes, addr: Any) -> None:
        self.listener.datagram(data, str(addr[0]))
