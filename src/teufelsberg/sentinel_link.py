# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""seetact's side of the sentinel (ADR 0065): the signed heartbeat.

Every ``sentinel.interval_s`` (60 s by default), and at once when an event about seetact
itself is created, seetact sends ``teufelsberg.heartbeat/1`` to ``sentinel.url``: the head
of every evidence chain, the level and confidence of every site, the certificate it
serves, and a summary (type, sites, count) of the new events about itself. No address,
name or account. A sentinel that stops confirming is shown under *Needs attention*.
"""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from collections.abc import Mapping
from datetime import datetime
from typing import Any

import httpx2 as httpx
import structlog
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from teufelsberg import __version__
from teufelsberg.config import SentinelLinkSettings
from teufelsberg.db.models import (
    AuditEntry,
    ChainHead,
    ConfidenceChange,
    Event,
    LevelChange,
    SiteState,
)
from teufelsberg.self_signals import CATEGORY as SELF_CATEGORY
from teufelsberg.sentinel.protocol import (
    SCHEMA,
    SIGNATURE_HEADER,
    TIMESTAMP_HEADER,
    Question,
    Reply,
    sign,
    verify,
)
from teufelsberg.vault import Vault

log = structlog.get_logger("teufelsberg.sentinel_link")

TIMEOUT_S = 5.0


class SentinelLink:
    def __init__(
        self,
        settings: SentinelLinkSettings,
        sessionmaker: async_sessionmaker[AsyncSession],
        vault: Vault,
        site_ids: Mapping[str, str],
        started_at: datetime,
        *,
        certificate: str | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        boot: str | None = None,
    ) -> None:
        assert settings.url is not None
        assert settings.secret is not None
        self.url = settings.url
        self.secret = settings.secret.get_secret_value().encode("utf-8")
        self.interval_s = settings.interval_s
        self.sessionmaker = sessionmaker
        self.site_ids = site_ids
        self.instance = vault.keyed_hash("sentinel.instance")[:32]
        self.boot = boot or uuid.uuid4().hex  # the start that asked for the vault share
        self.counter = 0
        self.certificate = certificate
        self.transport = transport
        self.started_at = started_at
        self.signals_since = started_at  # self events after this are summarized
        self.last_ok_at: datetime | None = None
        self.last_error: str | None = None
        self.wake = asyncio.Event()
        self.questions: list[Question] = []  # the sentinel's, answered on the next heartbeat

    async def build(self, now: datetime) -> tuple[dict[str, Any], datetime]:
        """The heartbeat, and the time up to which it summarizes self events."""
        names = {v: k for k, v in self.site_ids.items()}
        async with self.sessionmaker() as s:
            chains = {
                h.chain_id: {"seq": h.seq, "head": h.head_hash}
                for h in (await s.scalars(select(ChainHead))).all()
            }
            sites: dict[str, dict[str, Any]] = {
                name: {"confidence": "unknown"} for name in self.site_ids
            }
            for st in (await s.scalars(select(SiteState))).all():
                if st.site_id in names:
                    sites[names[st.site_id]] = {"level": st.level, "confidence": st.confidence}
            rows = (
                await s.execute(
                    select(Event.type, Event.site_id, func.count())
                    .where(
                        Event.category == SELF_CATEGORY,
                        Event.received_at > self.signals_since,
                        Event.received_at <= now,
                    )
                    .group_by(Event.type, Event.site_id)
                )
            ).all()
            answers = [await self._answer(s, q) for q in self.questions[:4]]
        by_type: dict[str, tuple[set[str], int]] = {}
        for kind, site_id, n in rows:
            seen, count = by_type.get(str(kind), (set(), 0))
            seen.add(names.get(site_id, "?"))
            by_type[str(kind)] = (seen, max(count, int(n)))
        signals = [
            {"type": kind, "sites": sorted(seen)[:50], "count": count}
            for kind, (seen, count) in sorted(by_type.items())
        ][:100]
        return (
            {
                "schema": SCHEMA,
                "instance": self.instance,
                "boot": self.boot,
                "version": __version__[:40],
                "counter": self.counter,
                "sent_at": now.isoformat(),
                "interval_s": self.interval_s,
                "chains": chains,
                "sites": sites,
                "certificate": self.certificate,
                "signals": signals,
                "answers": answers,
            },
            now,
        )

    @staticmethod
    async def _answer(s: AsyncSession, q: Question) -> dict[str, Any]:
        """The hash of the entry at ``q.seq`` of ``q.chain``, from whichever evidence table
        holds it; or none, and whether retention removed it."""
        for table in (AuditEntry, LevelChange, ConfidenceChange):
            found = await s.scalar(
                select(table.row_hash).where(table.chain_id == q.chain, table.seq == q.seq)
            )
            if found is not None:
                return {"chain": q.chain, "seq": q.seq, "hash": found}
        first = [
            await s.scalar(select(func.min(t.seq)).where(t.chain_id == q.chain))
            for t in (AuditEntry, LevelChange, ConfidenceChange)
        ]
        kept = [x for x in first if x is not None]
        truncated = bool(kept) and q.seq < min(kept)
        return {"chain": q.chain, "seq": q.seq, "hash": None, "truncated": truncated}

    def _read_reply(self, response: httpx.Response) -> None:
        """The sentinel's questions, if its reply is signed with the shared secret."""
        body = response.content
        if not body:
            return
        stamp = response.headers.get(TIMESTAMP_HEADER, "")
        signature = response.headers.get(SIGNATURE_HEADER, "")
        if not verify(self.secret, stamp, body, signature, time.time()):
            log.warning("sentinel_reply_unsigned")
            return
        try:
            self.questions = Reply.model_validate(json.loads(body)).ask
        except ValueError:
            log.warning("sentinel_reply_invalid")

    async def send(self, now: datetime) -> str | None:
        """One heartbeat: ``None`` when the sentinel took it, else a short error code."""
        payload, until = await self.build(now)
        body = json.dumps(payload, sort_keys=True).encode()
        stamp = str(int(time.time()))
        headers = {
            "Content-Type": "application/json",
            TIMESTAMP_HEADER: stamp,
            SIGNATURE_HEADER: sign(self.secret, stamp, body),
        }
        self.counter += 1
        try:
            async with httpx.AsyncClient(
                transport=self.transport, timeout=TIMEOUT_S, follow_redirects=False, verify=True
            ) as client:
                response = await client.post(self.url, content=body, headers=headers)
        except httpx.TimeoutException:
            error: str | None = "timeout"
        except httpx.ConnectError:
            error = "connect_error"
        except httpx.HTTPError:
            error = "http_error"
        else:
            error = None if 200 <= response.status_code < 300 else f"http_{response.status_code}"
        if error is None:
            self.last_ok_at = now
            self.signals_since = until  # summarized; otherwise sent again next time
            self.questions = []  # answered
            self._read_reply(response)
        else:
            log.warning("sentinel_heartbeat_failed", error=error)
        self.last_error = error
        return error

    def silent_since(self, now: datetime) -> datetime | None:
        """When the sentinel stopped confirming, if it has for three intervals."""
        last = self.last_ok_at or self.started_at
        if (now - last).total_seconds() > 3 * self.interval_s:
            return last
        return None


# --- the vault share (ADR 0069) --------------------------------------------------------------

SHARE_REASONS = {
    "withheld": "the sentinel keeps its share after a compromise; a person must release it "
    "on the sentinel's node, or mount the recovery share",
    "busy": "another seetact still sends heartbeats to the sentinel; the share comes once it "
    "has stopped",
    "none": "the sentinel keeps no share: import share B there",
}


def share_url(url: str) -> str:
    """The sentinel's share endpoint, next to its heartbeat endpoint."""
    return url.rsplit("/", 1)[0] + "/share"


async def ask_share(
    settings: SentinelLinkSettings,
    boot: str,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
) -> tuple[str | None, str]:
    """Share B for this start (ADR 0069): the share text, or None and why (a code)."""
    from teufelsberg.sentinel.protocol import SHARE_REQUEST_SCHEMA, ShareAnswer
    from teufelsberg.sentinel.sharing import SharingError, new_requester, open_from

    assert settings.url is not None
    assert settings.secret is not None
    secret = settings.secret.get_secret_value().encode("utf-8")
    private, public = new_requester()
    body = json.dumps(
        {
            "schema": SHARE_REQUEST_SCHEMA,
            "boot": boot,
            "sent_at": datetime.now().astimezone().isoformat(),
            "key": public,
        },
        sort_keys=True,
    ).encode()
    stamp = str(int(time.time()))
    headers = {
        "Content-Type": "application/json",
        TIMESTAMP_HEADER: stamp,
        SIGNATURE_HEADER: sign(secret, stamp, body),
    }
    try:
        async with httpx.AsyncClient(
            transport=transport, timeout=TIMEOUT_S, follow_redirects=False, verify=True
        ) as client:
            response = await client.post(share_url(settings.url), content=body, headers=headers)
    except httpx.TimeoutException:
        return None, "timeout"
    except httpx.ConnectError:
        return None, "connect_error"
    except httpx.HTTPError:
        return None, "http_error"
    if not response.content or not verify(
        secret,
        response.headers.get(TIMESTAMP_HEADER, ""),
        response.content,
        response.headers.get(SIGNATURE_HEADER, ""),
        time.time(),
    ):
        return None, f"http_{response.status_code}"
    try:
        answer = ShareAnswer.model_validate(json.loads(response.content))
    except ValueError:
        return None, "invalid_answer"
    if answer.boot != boot:
        return None, "invalid_answer"
    if answer.refused is not None:
        return None, answer.refused
    try:
        return open_from(private, boot, answer.model_dump()), "ok"
    except SharingError:
        return None, "invalid_answer"
