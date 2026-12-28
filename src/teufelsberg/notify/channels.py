# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Notification channels: secrets loaded once at startup, one ``send`` per kind.

``send`` returns ``None`` on success or a short snake_case error code. Codes,
never receiver messages, reach the database and logs: a receiver's response is
third-party text.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import smtplib
import ssl
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx2 as httpx

from teufelsberg import __version__
from teufelsberg.config import ConfigError, NotificationSettings, Settings, check_channel_url
from teufelsberg.notify import render, syslog

SIGNATURE_HEADER = "X-Teufelsberg-Signature"
TIMESTAMP_HEADER = "X-Teufelsberg-Timestamp"
DELIVERY_HEADER = "X-Teufelsberg-Delivery"


@dataclass(frozen=True)
class Channel:
    settings: NotificationSettings
    url: str | None = None
    secret: bytes | None = None
    smtp_password: str | None = None

    @property
    def name(self) -> str:
        return self.settings.name

    def wants(self, site: str, kind: str, level_touched: int | None = None) -> bool:
        s = self.settings
        if s.sites and site not in s.sites:
            return False
        if kind not in s.changes:
            return False
        return level_touched is None or level_touched >= s.min_level


def _read(path: Path, what: str, name: str) -> str:
    try:
        value = path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise ConfigError(
            f"notifications.{name}: cannot read the {what} file {str(path)!r}: {exc.strerror}"
        ) from exc
    if not value:
        raise ConfigError(f"notifications.{name}: the {what} file {str(path)!r} is empty")
    return value


def load_channels(settings: Settings) -> dict[str, Channel]:
    """Read every channel's secrets; a missing or invalid one stops startup."""
    out: dict[str, Channel] = {}
    for n in settings.notifications:
        url = n.url
        if n.url_file is not None:
            url = _read(n.url_file, "URL", n.name)
            try:
                check_channel_url(url, allow_http=n.allow_http)
            except ValueError as exc:
                raise ConfigError(f"notifications.{n.name}: url_file: {exc}") from exc
        secret = _read(n.secret_file, "secret", n.name).encode() if n.secret_file else None
        if secret is not None and len(secret) < 16:
            raise ConfigError(f"notifications.{n.name}: the HMAC key needs at least 16 characters")
        password = None
        if n.smtp is not None and n.smtp.password_file is not None:
            password = _read(n.smtp.password_file, "SMTP password", n.name)
        out[n.name] = Channel(n, url, secret, password)
    return out


def sign(secret: bytes, timestamp: str, body: bytes) -> str:
    """``v1=`` + hex HMAC-SHA256 over ``timestamp.body``."""
    mac = hmac.new(secret, timestamp.encode() + b"." + body, hashlib.sha256)
    return "v1=" + mac.hexdigest()


def _http_request(
    channel: Channel, event: dict[str, Any], delivery_id: str
) -> tuple[bytes, dict[str, str]]:
    headers = {
        "Content-Type": "application/json",
        "User-Agent": f"teufelsberg/{__version__}",
    }
    kind = channel.settings.kind
    if kind == "webhook":
        body = render.webhook_body(event, delivery_id)
        timestamp = str(int(time.time()))
        assert channel.secret is not None
        headers[TIMESTAMP_HEADER] = timestamp
        headers[DELIVERY_HEADER] = delivery_id
        headers[SIGNATURE_HEADER] = sign(channel.secret, timestamp, body)
    elif kind == "teams":
        body = render.teams_body(event)
    else:
        body = render.slack_body(event)
    return body, headers


async def send(
    channel: Channel,
    event: dict[str, Any],
    delivery_id: str,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
) -> str | None:
    if channel.settings.kind == "email":
        return await asyncio.to_thread(_send_email, channel, event)
    if channel.settings.kind == "syslog":
        cfg = channel.settings.syslog
        assert cfg is not None
        return await syslog.deliver(
            cfg, syslog.message(event, cfg, delivery_id), channel.settings.timeout_s
        )
    body, headers = _http_request(channel, event, delivery_id)
    assert channel.url is not None
    try:
        async with httpx.AsyncClient(
            transport=transport,
            timeout=channel.settings.timeout_s,
            follow_redirects=False,
            verify=True,
        ) as client:
            response = await client.post(channel.url, content=body, headers=headers)
    except httpx.TimeoutException:
        return "timeout"
    except httpx.ConnectError:
        return "connect_error"
    except httpx.HTTPError:
        return "http_error"
    if 200 <= response.status_code < 300:
        return None
    return f"http_{response.status_code}"


def _send_email(channel: Channel, event: dict[str, Any]) -> str | None:
    smtp = channel.settings.smtp
    assert smtp is not None
    msg = render.email_message(event, smtp.sender, channel.settings.to)
    context = ssl.create_default_context()
    try:
        client: smtplib.SMTP
        if smtp.security == "tls":
            client = smtplib.SMTP_SSL(smtp.host, smtp.port, timeout=smtp.timeout_s, context=context)
        else:
            client = smtplib.SMTP(smtp.host, smtp.port, timeout=smtp.timeout_s)
        with client:
            if smtp.security == "starttls":
                client.starttls(context=context)
            if smtp.username is not None:
                assert channel.smtp_password is not None
                client.login(smtp.username, channel.smtp_password)
            client.send_message(msg)
    except smtplib.SMTPAuthenticationError:
        return "smtp_auth"
    except smtplib.SMTPRecipientsRefused:
        return "smtp_recipients_refused"
    except smtplib.SMTPNotSupportedError:
        return "smtp_starttls_unsupported"
    except smtplib.SMTPException:
        return "smtp_error"
    except ssl.SSLError:
        return "tls_error"
    except TimeoutError:
        return "timeout"
    except OSError:
        return "connect_error"
    return None
