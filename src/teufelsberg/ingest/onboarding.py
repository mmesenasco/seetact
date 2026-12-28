# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Onboarding status of a push source: has the newest token been used yet,
and if a push was refused, why.

The answer comes from three facts already kept for other reasons: the token's
``last_used_at``, the source's ``last_success_at`` (sources with only a secret
file), and the last rejection recorded on the source row. Whichever happened
last wins, so fixing a mistake turns "rejected" into "received" without any
reset.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Literal

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from teufelsberg.db.models import IngestToken, Source
from teufelsberg.i18n import _

# Same reason again within this interval does not rewrite the row: a flood of bad
# pushes costs one UPDATE per source every few seconds at most.
RECORD_INTERVAL_S = 10.0

Status = Literal["waiting", "received", "rejected"]


class RejectionRecorder:
    """Writes the last rejection to the source row, throttled per source."""

    def __init__(self, sessionmaker: async_sessionmaker[AsyncSession]) -> None:
        self.sessionmaker = sessionmaker
        self._last: dict[str, tuple[str, float]] = {}

    async def record(self, source_id: str, reason: str, ip: str, at: datetime) -> None:
        now = time.monotonic()
        previous = self._last.get(source_id)
        if previous and previous[0] == reason and now - previous[1] < RECORD_INTERVAL_S:
            return
        self._last[source_id] = (reason, now)
        async with self.sessionmaker.begin() as s:
            row = await s.get(Source, source_id)
            if row is not None:
                row.last_rejected_at = at
                row.last_rejection = reason[:40]
                row.last_rejection_ip = ip[:64]

    def forget(self, source_id: str) -> None:
        """After an accepted push: the next rejection is news again."""
        self._last.pop(source_id, None)


def clear_rejection(row: Source) -> None:
    row.last_rejected_at = None
    row.last_rejection = None
    row.last_rejection_ip = None


@dataclass(frozen=True)
class OnboardingStatus:
    status: Status
    at: datetime | None  # when it was received or rejected
    reason: str | None = None
    seen_from: str | None = None  # the address a rejected push came from
    token_id: str | None = None
    token_name: str | None = None

    def public(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "at": self.at.isoformat() if self.at else None,
            "reason": self.reason,
            "seen_from": self.seen_from,
            "token_id": self.token_id,
            "token_name": self.token_name,
        }


async def onboarding_status(
    session: AsyncSession, row: Source, token_id: str | None = None
) -> OnboardingStatus | None:
    """``None`` when ``token_id`` names no token of this source. Without it, the
    newest active token is followed, which is the one just handed out."""
    query = select(IngestToken).where(IngestToken.source_id == row.id)
    if token_id is not None:
        token = (await session.execute(query.where(IngestToken.id == token_id))).scalar()
        if token is None:
            return None
    else:
        token = (
            await session.execute(
                query.where(IngestToken.revoked_at.is_(None))
                .order_by(IngestToken.created_at.desc())
                .limit(1)
            )
        ).scalar()
    since = token.created_at if token else None
    received = token.last_used_at if token else row.last_success_at
    tid, tname = (token.id, token.name) if token else (None, None)

    rejected = row.last_rejected_at
    if (
        rejected is not None
        and (since is None or rejected >= since)
        and (received is None or rejected > received)
    ):
        return OnboardingStatus(
            "rejected", rejected, row.last_rejection, row.last_rejection_ip, tid, tname
        )
    if received is not None:
        return OnboardingStatus("received", received, token_id=tid, token_name=tname)
    return OnboardingStatus("waiting", None, token_id=tid, token_name=tname)


@dataclass(frozen=True)
class SyslogCheck:
    """Live check of a syslog source: no token, so "received" is any message from one
    of its senders, and what goes wrong is a device sending from another address."""

    status: Literal["waiting", "received", "not_listening"]
    at: datetime | None
    senders: tuple[str, ...]
    ports: tuple[str, ...]  # "tcp 5514", "tls 6514"
    unknown: tuple[dict[str, Any], ...]  # senders bound to no source, last hour

    def public(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "at": self.at.isoformat() if self.at else None,
            "senders": list(self.senders),
            "listening": list(self.ports),
            "unknown_senders": [{**u, "at": u["at"].isoformat()} for u in self.unknown],
        }


def syslog_check(
    row: Source, listening: dict[str, int], unknown: list[dict[str, Any]]
) -> SyslogCheck:
    senders = (row.definition or {}).get("senders") or {}
    names = tuple(
        [str(a) for a in senders.get("addresses") or []]
        + [f"{str(c)[:12]}…" for c in senders.get("cert_sha256") or []]
    )
    ports = tuple(f"{t} {p}" for t, p in sorted(listening.items()))
    if row.last_success_at is not None:
        return SyslogCheck("received", row.last_success_at, names, ports, tuple(unknown))
    if not listening:
        return SyslogCheck("not_listening", None, names, ports, ())
    return SyslogCheck("waiting", None, names, ports, tuple(unknown))


def describe_syslog(check: SyslogCheck, source: str) -> str:
    if check.status == "received":
        return _("Received: {source} is getting messages from its devices.").format(source=source)
    if check.status == "not_listening":
        return _(
            "The syslog listener is not listening, so {source} cannot receive anything. "
            "Set syslog.tcp_port (or tls_port) in the configuration and restart."
        ).format(source=source)
    return _("Waiting for the first message from {senders} on {ports}.").format(
        senders=", ".join(check.senders), ports=", ".join(check.ports)
    )


def describe_unknown(check: SyslogCheck) -> str | None:
    """Devices that sent but are not a sender of any source: usually this source's
    device seen from another address (a second interface, NAT)."""
    if not check.unknown or check.status == "received":
        return None
    return _(
        "In the last hour, messages also arrived from {addresses}, which is not a sender "
        "of any source and was dropped. If that is this device, add the address to the "
        "senders below."
    ).format(addresses=", ".join(u["address"] for u in check.unknown))


def describe(status: OnboardingStatus, source: str) -> str:
    """One sentence for the operator: what happened and what to do next. Shared by
    the CLI and, later, the setup wizard."""
    if status.status == "received":
        return _("Received: {source} is connected.").format(source=source)
    if status.status == "waiting":
        return _("Waiting for the first push to {source} with the new token.").format(source=source)
    advice = {
        "malformed_token": _(
            "The token arrived damaged, usually by a copy that added characters "
            "(such as backslashes before underscores). Copy it again as plain text, "
            "or test it with: seetact source-token check {source}"
        ),
        "unknown_source_or_auth": _(
            "The token is not valid for {source}: it is wrong, revoked or expired, "
            "or belongs to another source."
        ),
        "ip_not_allowed": _(
            "The push came from {ip}, which is not in the allowed_ips of {source}. "
            "Add that address, or correct it on the sending side."
        ),
        "invalid_payload": _(
            "The token was accepted but {source} could not read the content. "
            "Check the sending tool's format settings against the setup snippet."
        ),
        "hard_limit": _("The token was accepted but {source} is over its hard rate limit."),
        "body_too_large": _(
            "The token was accepted but the request exceeded max_body_bytes of {source}."
        ),
    }.get(
        status.reason or "",
        _("A push to {source} was rejected ({reason})."),
    )
    return _("Rejected: {advice}").format(
        advice=advice.format(source=source, ip=status.seen_from or "?", reason=status.reason)
    )
