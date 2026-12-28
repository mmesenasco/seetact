# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Microsoft 365 collector: the unified audit log, read-only (ADR 0039).

Pulls ``Audit.AzureActiveDirectory`` and ``Audit.Exchange`` from the Office 365
Management Activity API with one application permission, ``ActivityFeed.Read``. Only
an allow-list of security operations becomes events (``mapping``); the rest is dropped
before ingestion (ADR 0013).

The cursor (ADR 0014 amendment): per content type, the time up to which content blobs
were read, minus an overlap because a blob can be listed a little after its creation
time; blobs inside the overlap are recognised by a short hash of their id. A missing
state means reading a bounded window (``first_lookback_s``), never everything.
"""

from __future__ import annotations

import hashlib
from collections import deque
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Any, ClassVar, Literal

import httpx2 as httpx
from pydantic import BaseModel, ConfigDict, Field, model_validator

from teufelsberg.collectors.m365.client import Content, M365Error, ManagementClient
from teufelsberg.collectors.m365.mapping import to_event
from teufelsberg.i18n import N_
from teufelsberg.plugins.api import CollectorPlugin, EventIn, FileRef, PluginContext

CONTENT_TYPES = ("Audit.AzureActiveDirectory", "Audit.Exchange")
GUID = r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
OVERLAP = timedelta(minutes=15)
MAX_WINDOW = timedelta(hours=24)  # API limit for one content listing
RETENTION = timedelta(days=7)  # content older than this cannot be read
MAX_EDGE_IDS = 100  # per content type, keeps the state under 4 KB
SEEN_RECORDS = 20_000
RESTART_SUBSCRIPTION_AFTER_S = 15 * 60  # the API wants 15 minutes between starts


class M365Options(BaseModel):
    """Exactly one of ``certificate_file`` (recommended) and ``client_secret_file``."""

    model_config = ConfigDict(extra="forbid")
    tenant_id: str = Field(
        pattern=GUID,
        title=N_("Tenant ID"),
        description=N_("The directory (tenant) ID of the Microsoft 365 organization."),
    )
    client_id: str = Field(
        pattern=GUID,
        title=N_("Application (client) ID"),
        description=N_("The ID of the app registration that reads the audit log."),
    )
    certificate_file: FileRef | None = Field(
        default=None,
        title=N_("Certificate and private key"),
        description=N_("PEM, recommended. Set this or a client secret, not both."),
    )
    client_secret_file: FileRef | None = Field(
        default=None,
        title=N_("Client secret"),
        description=N_("Only when you do not use a certificate."),
    )
    # The tenant GUID of whoever runs the collector, for Microsoft's throttling quota;
    # by default the customer's own tenant.
    publisher_id: str | None = Field(
        default=None,
        pattern=GUID,
        title=N_("Publisher tenant ID"),
        description=N_(
            "The tenant ID of whoever runs this collector, for Microsoft's throttling quota. "
            "Empty: the organization's own tenant."
        ),
    )
    poll_interval_s: float = Field(
        default=300,
        ge=60,
        le=3600,
        title=N_("Check every"),
        description=N_("How often the audit log is read."),
    )
    first_lookback_s: float = Field(
        default=3600,
        ge=300,
        le=7 * 24 * 3600 - 3600,
        title=N_("First look back"),
        description=N_("How far back the first read goes."),
    )

    @model_validator(mode="after")
    def _one_credential(self) -> M365Options:
        if (self.certificate_file is None) == (self.client_secret_file is None):
            raise ValueError("set exactly one of certificate_file and client_secret_file")
        return self


def _short(content_id: str) -> str:
    return hashlib.sha256(content_id.encode()).hexdigest()[:12]


def _iso(when: datetime) -> str:
    return when.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _from_iso(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError:
        return None


class Reader:
    """One polling pass over the content types; the plugin's state goes in and out."""

    def __init__(self, client: ManagementClient, lookback: timedelta) -> None:
        self.client = client
        self.lookback = lookback
        self.seen: deque[str] = deque(maxlen=SEEN_RECORDS)
        self._seen_set: set[str] = set()
        self.dropped = 0
        self.max_delay_s = 0.0

    def _new_record(self, record_id: str) -> bool:
        if not record_id:
            return True
        if record_id in self._seen_set:
            return False
        if len(self.seen) == self.seen.maxlen:
            self._seen_set.discard(self.seen[0])
        self.seen.append(record_id)
        self._seen_set.add(record_id)
        return True

    def events(self, records: list[dict[str, Any]], now: datetime) -> list[EventIn]:
        out = []
        for record in records:
            if not self._new_record(str(record.get("Id", ""))[:64]):
                continue
            event = to_event(record)
            if event is None:
                self.dropped += 1
                continue
            delay = (now - event.observed_at).total_seconds()
            self.max_delay_s = max(self.max_delay_s, delay)
            out.append(event)
        return out

    async def poll(
        self, state: dict[str, Any], now: datetime, submit: Any
    ) -> tuple[dict[str, Any], list[str]]:
        """Read every content type from its cursor to now. Returns the new state and the
        gaps found (content older than Microsoft keeps, never read)."""
        cursors = dict(state.get("cursor") or {})
        edges = {k: list(v) for k, v in (state.get("edge") or {}).items()}
        gaps = []
        for ct in CONTENT_TYPES:
            start = _from_iso(cursors.get(ct)) or now - self.lookback
            floor = now - RETENTION + timedelta(minutes=10)
            if start < floor:
                gaps.append(ct)
                start = floor
            known = set(edges.get(ct, []))
            blobs: list[Content] = []
            window = start
            while window < now:
                end = min(window + MAX_WINDOW, now)
                blobs += await self.client.list_content(ct, window, end)
                window = end
            blobs.sort(key=lambda c: c.created)
            new_cursor = max(now - OVERLAP, start)
            keep: list[str] = []
            for blob in blobs:
                short = _short(blob.content_id)
                if short not in known:
                    await submit(self.events(await self.client.fetch(blob), now))
                if blob.created >= new_cursor:  # may be listed again next time
                    keep.append(short)
            cursors[ct] = _iso(new_cursor)
            edges[ct] = keep[-MAX_EDGE_IDS:]
        return {"cursor": cursors, "edge": edges}, gaps


class M365Collector(CollectorPlugin):
    name: ClassVar[str] = "m365"
    version: ClassVar[str] = "1"
    mode: ClassVar[Literal["push", "pull"]] = "pull"
    source_class: ClassVar[str] = "identity"
    normalized_attributes: ClassVar[frozenset[str] | None] = frozenset(
        {"outcome", "change", "mfa", "user"}
    )
    title: ClassVar[str] = "Microsoft 365"
    tagline: ClassVar[str] = "Sign-ins, MFA, admin roles, mail forwarding"
    summary: ClassVar[str] = (
        "Sign-ins, MFA denials, admin roles and mail forwarding rules from your tenant's "
        "audit log, read-only."
    )
    options_model: ClassVar[type[BaseModel]] = M365Options
    default_store_raw: ClassVar[bool] = False  # records name accounts

    def default_freshness_s(self, options: Mapping[str, Any]) -> int:
        # A successful poll is a heartbeat, even with nothing new; three missed polls
        # (at least half an hour) mean the collector cannot read the tenant.
        return max(1800, int(3 * float(options.get("poll_interval_s", 300))))

    def client(self, ctx: PluginContext, transport: Any = None) -> ManagementClient:
        o = ctx.options
        pem = ctx.secret("certificate_file").encode() if o.get("certificate_file") else None
        secret = ctx.secret("client_secret_file") if o.get("client_secret_file") else None
        return ManagementClient(
            str(o["tenant_id"]),
            str(o["client_id"]),
            secret=secret,
            certificate_pem=pem,
            publisher_id=o.get("publisher_id"),
            transport=transport,
        )

    async def run(self, ctx: PluginContext, transport: Any = None) -> None:
        o = ctx.options
        reader = Reader(self.client(ctx, transport), timedelta(seconds=o["first_lookback_s"]))
        interval = float(o["poll_interval_s"])
        subscribed_at: datetime | None = None
        while True:
            now = datetime.now(UTC)
            try:
                if subscribed_at is None:
                    started = await reader.client.ensure_subscriptions(CONTENT_TYPES)
                    subscribed_at = now
                    if started:
                        ctx.log.info(
                            "m365_subscription_started",
                            content_types=",".join(started),
                            note="first content can take up to 12 hours",
                        )
                state, gaps = await reader.poll(await ctx.load_state(), now, ctx.submit)
                await ctx.save_state(state)
                if gaps:
                    await ctx.report_error(
                        "audit content older than 7 days was never read: "
                        "Microsoft no longer keeps it",
                        code="m365_gap",
                    )
                else:
                    await ctx.heartbeat()
                ctx.log.info(
                    "m365_poll",
                    dropped=reader.dropped,
                    max_delay_s=round(reader.max_delay_s),
                )
                reader.dropped, reader.max_delay_s = 0, 0.0
            except M365Error as exc:
                if exc.code in ("m365_no_subscription", "m365_subscription_disabled"):
                    elapsed = (now - subscribed_at).total_seconds() if subscribed_at else 1e9
                    if elapsed >= RESTART_SUBSCRIPTION_AFTER_S:
                        subscribed_at = None
                await ctx.report_error(str(exc), code=exc.code)
            except httpx.HTTPError:
                await ctx.report_error(
                    "cannot reach Microsoft 365 (network or DNS)", code="m365_unreachable"
                )
            if await ctx.pause(interval):
                return
