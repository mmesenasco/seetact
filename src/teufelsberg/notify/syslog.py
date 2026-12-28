# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Syslog output for SIEMs (ADR 0013): RFC 5424 frames with a CEF or JSON message.

Pure rendering plus a small sender. Everything that can come from ingested data
has already been clipped in the notification event (no control characters); CEF
escaping is applied on top, so a value can never open a new field or header.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import socket
import ssl
from datetime import UTC, datetime
from typing import Any

from teufelsberg import __version__
from teufelsberg.config import SyslogSettings
from teufelsberg.notify.event import clip

APP_NAME = "teufelsberg"
MAX_UDP = 2048  # RFC 5426: receivers must accept 480, should accept 2048
MAX_FRAME = 8192
# RFC 5424 severity per alert level; a degraded confidence is a warning.
LEVEL_SEVERITY = {1: 6, 2: 5, 3: 4, 4: 3, 5: 2}
CONFIDENCE_SEVERITY = {"ok": 6, "degraded": 4, "unknown": 4}


def _level(event: dict[str, Any]) -> int:
    lv = event.get("level") or {}
    return int(lv.get("to") or lv.get("current") or 1)


def severity(event: dict[str, Any]) -> int:
    if event["type"] == "level_changed":
        return LEVEL_SEVERITY.get(_level(event), 6)
    if event["type"] == "confidence_changed":
        return CONFIDENCE_SEVERITY.get(str(event.get("confidence")), 4)
    if event["type"] == "exception_changed":
        return 5  # notice: a person changed what counts (ADR 0038)
    if event["type"] == "self_signal":
        return 4  # warning: an action on seetact itself (ADR 0065)
    return 6


def cef_header(value: Any) -> str:
    return clip(value, 200).replace("\\", "\\\\").replace("|", "\\|")


def cef_ext(value: Any) -> str:
    text = clip(value, 1000)
    return text.replace("\\", "\\\\").replace("=", "\\=")


def cef(event: dict[str, Any]) -> str:
    """ArcSight CEF:0; CEF severity 0-10 is the level times two."""
    kind = event["type"]
    lv = event.get("level") or {}
    if kind == "level_changed":
        name = f"Alert level {lv.get('from') or '-'} to {lv.get('to')}"
        cef_sev = 2 * int(lv.get("to") or 1)
    elif kind == "confidence_changed":
        name = f"Confidence {event.get('previous_confidence') or '-'} to {event['confidence']}"
        cef_sev = 6 if event["confidence"] != "ok" else 2
    elif kind in ("action_taken", "action_waiting"):
        done = kind == "action_taken"
        name = f"seetact {'acted' if done else 'will act'} on its own: {event['action']['id']}"
        cef_sev = 7
    elif kind == "exception_changed":
        name = f"Exception {event['exception']['action']}"
        cef_sev = 3
    elif kind == "self_signal":
        name = f"Action on seetact {event.get('signal', '')}"
        cef_sev = 7
    else:
        name = "Test message"
        cef_sev = 0
    ext: list[tuple[str, Any]] = [
        ("rt", int(datetime.fromisoformat(event["at"]).timestamp() * 1000)),
        ("cs1Label", "site"),
        ("cs1", event["site"]),
        ("msg", event.get("reason", {}).get("text", "")),
        ("cs2Label", "reasonTemplate"),
        ("cs2", event.get("reason", {}).get("template", "")),
    ]
    if kind == "level_changed":
        ext += [
            ("cn1Label", "levelFrom"),
            ("cn1", lv.get("from") if lv.get("from") is not None else ""),
            ("cn2Label", "levelTo"),
            ("cn2", lv.get("to")),
            ("cs3Label", "confidence"),
            ("cs3", event.get("confidence", "")),
            ("cs4Label", "triggers"),
            ("cs4", ",".join(event.get("triggers", []))),
        ]
    elif kind == "confidence_changed":
        ext += [
            ("cn2Label", "level"),
            ("cn2", lv.get("current")),
            ("cs3Label", "confidence"),
            ("cs3", event.get("confidence", "")),
            ("cs4Label", "staleSources"),
            ("cs4", ",".join(event.get("stale_sources", []))),
        ]
    elif kind == "self_signal":
        ext += [("cs3Label", "sites"), ("cs3", ",".join(event.get("sites", [])))]
    elif kind in ("action_taken", "action_waiting"):
        a = event["action"]
        ext += [("cs3Label", "action"), ("cs3", a.get("id", ""))]
        ext += [("cs4Label", "target"), ("cs4", a.get("target") or "")]
    elif kind == "exception_changed":
        x = event["exception"]
        ext += [
            ("cs3Label", "source"),
            ("cs3", x.get("source", "")),
            ("cs4Label", "types"),
            ("cs4", ",".join(x.get("types", []))),
        ]
    if event.get("link"):
        ext.append(("request", event["link"]))
    header = "|".join(
        [
            "CEF:0",
            "Teufelsberg",  # CEF vendor: a wire identifier SIEM parsers match on
            "seetact",
            cef_header(__version__),
            cef_header(kind),
            cef_header(name),
            str(cef_sev),
        ]
    )
    extension = " ".join(f"{k}={cef_ext(v)}" for k, v in ext if v != "" and v is not None)
    return f"{header}|{extension}"


def message(event: dict[str, Any], settings: SyslogSettings, msgid: str) -> bytes:
    """One RFC 5424 message: ``<PRI>1 TIMESTAMP HOST APP PROCID MSGID - MSG``."""
    pri = settings.facility * 8 + severity(event)
    at = datetime.fromisoformat(event["at"]).astimezone(UTC)
    stamp = at.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    host = settings.hostname or clip(socket.gethostname(), 255).replace(" ", "-") or "-"
    body = cef(event) if settings.format == "cef" else json.dumps(event, sort_keys=True)
    head = f"<{pri}>1 {stamp} {host} {APP_NAME} - {clip(msgid, 32).replace(' ', '-')} - "
    data = (head + body).encode("utf-8")
    limit = MAX_UDP if settings.transport == "udp" else MAX_FRAME
    # cut on a character boundary, never inside a UTF-8 sequence
    return data[:limit].decode("utf-8", errors="ignore").encode("utf-8")


def frame(data: bytes) -> bytes:
    """RFC 6587 octet counting, for TCP and TLS."""
    return str(len(data)).encode() + b" " + data


async def deliver(settings: SyslogSettings, data: bytes, timeout_s: int) -> str | None:
    """Send one message; ``None`` or a snake_case error code."""
    host, port = settings.host.strip("[]"), settings.effective_port
    try:
        if settings.transport == "udp":
            loop = asyncio.get_running_loop()
            transport, _ = await asyncio.wait_for(
                loop.create_datagram_endpoint(asyncio.DatagramProtocol, remote_addr=(host, port)),
                timeout_s,
            )
            try:
                transport.sendto(data)
            finally:
                transport.close()
            return None
        context = None
        if settings.transport == "tls":
            context = ssl.create_default_context(
                cafile=str(settings.ca_file) if settings.ca_file else None
            )
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=context), timeout_s
        )
        try:
            writer.write(frame(data))
            await asyncio.wait_for(writer.drain(), timeout_s)
        finally:
            writer.close()
            with contextlib.suppress(OSError, TimeoutError):
                await asyncio.wait_for(writer.wait_closed(), timeout_s)
    except ssl.SSLError:
        return "tls_error"
    except TimeoutError:
        return "timeout"
    except OSError:
        return "connect_error"
    return None
