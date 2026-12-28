# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""ORM models for v0.1 (docs/design/data-model.md).

Portable SQL only: tested on SQLite and PostgreSQL. All timestamps are stored
and returned as timezone-aware UTC.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any, ClassVar

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    MetaData,
    String,
    Text,
    TypeDecorator,
    UniqueConstraint,
    false,
)
from sqlalchemy.engine import Dialect
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.sql.elements import ColumnElement

NAMING = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


def new_id() -> str:
    return str(uuid.uuid4())


def utcnow() -> datetime:
    return datetime.now(UTC)


class UTCDateTime(TypeDecorator[datetime]):
    """Timezone-aware UTC datetimes on every backend (SQLite returns naive values)."""

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            raise ValueError("naive datetime; use timezone-aware UTC values")
        value = value.astimezone(UTC)
        return value.replace(tzinfo=None) if dialect.name == "sqlite" else value

    def process_result_value(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        if value is None:
            return None
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


class Base(DeclarativeBase):
    metadata = MetaData(naming_convention=NAMING)
    type_annotation_map: ClassVar[dict[Any, Any]] = {
        datetime: UTCDateTime(),
        dict[str, Any]: JSON,
        list[Any]: JSON,
    }


ID = String(36)


# --- Sites and sources -------------------------------------------------------


class Site(Base):
    __tablename__ = "site"
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(100), unique=True)
    internal_networks: Mapped[list[Any]] = mapped_column(default=list)
    protected_ranges: Mapped[list[Any]] = mapped_column(default=list)
    vault_key_id: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class SiteBranding(Base):
    """The organisation shown on a site's reports, if its admin wants it: a name and a
    logo (PNG or JPEG, checked when stored). Served only behind login."""

    __tablename__ = "site_branding"
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"), primary_key=True)
    organisation: Mapped[str] = mapped_column(String(120), default="")
    show_on_reports: Mapped[bool] = mapped_column(default=False)
    logo: Mapped[bytes | None] = mapped_column(LargeBinary)
    logo_type: Mapped[str | None] = mapped_column(String(20))
    logo_sha256: Mapped[str | None] = mapped_column(String(64))
    logo_width: Mapped[int | None] = mapped_column(Integer)
    logo_height: Mapped[int | None] = mapped_column(Integer)
    revision: Mapped[int] = mapped_column(Integer, default=0)
    updated_at: Mapped[datetime]
    updated_by: Mapped[str] = mapped_column(String(36))


CORE_ORIGIN = "core"  # a source the core owns (ADR 0065): never listed or managed


class Source(Base):
    __tablename__ = "source"
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"), index=True)
    plugin_type: Mapped[str] = mapped_column(String(100))
    role: Mapped[str] = mapped_column(String(20))
    mode: Mapped[str] = mapped_column(String(10))
    config_ref: Mapped[str] = mapped_column(String(200), unique=True)  # the source name
    expected_freshness_s: Mapped[int] = mapped_column(Integer)
    # pending | ok | stale | error | disabled (paused) | retired (removed), ADR 0020
    status: Mapped[str] = mapped_column(String(20), default="pending")
    origin: Mapped[str] = mapped_column(String(10), default="config")  # config | runtime
    # The source settings (no secrets): authoritative for runtime sources, a snapshot
    # of the YAML for config sources.
    definition: Mapped[dict[str, Any] | None]
    revision: Mapped[int] = mapped_column(Integer, default=1)
    created_by: Mapped[str | None] = mapped_column(String(64))
    updated_at: Mapped[datetime | None]
    last_event_at: Mapped[datetime | None]
    last_success_at: Mapped[datetime | None]
    last_heartbeat_at: Mapped[datetime | None]  # POST /ingest/<source>/heartbeat (ADR 0050)
    last_error_at: Mapped[datetime | None]
    last_error: Mapped[str | None] = mapped_column(String(500))
    # What the last error was, for the words the pages show: its snake_case code, the HTTP
    # status the tool answered with, and, when it asked to wait, until when (a read
    # is not tried before; "Fetch now" is refused meanwhile).
    last_error_code: Mapped[str | None] = mapped_column(String(64))
    last_error_status: Mapped[int | None] = mapped_column(Integer)
    retry_after_until: Mapped[datetime | None]
    # Last push rejected for this source (onboarding status): operational, not
    # evidence (that is the ``ingest.rejected`` audit entry). Cleared by the next
    # accepted push, so the address seen is kept only while it explains a failure.
    last_rejected_at: Mapped[datetime | None]
    last_rejection: Mapped[str | None] = mapped_column(String(40))
    last_rejection_ip: Mapped[str | None] = mapped_column(String(64))
    # The plugin's own small state, a cursor for instance (ADR 0014 amendment): opaque
    # to the core, at most MAX_STATE_BYTES, never personal data.
    plugin_state: Mapped[dict[str, Any] | None]

    @classmethod
    def managed(cls) -> ColumnElement[bool]:
        """Sources people see and manage: not the core's own internal ones (ADR 0065)."""
        return cls.origin != CORE_ORIGIN


# --- Operational data ----------------------------------------------------------


class Event(Base):
    __tablename__ = "event"
    __table_args__ = (
        Index("ix_event_site_received", "site_id", "received_at"),
        Index("ix_event_dedup", "dedup_key", "last_seen_at"),
        Index("ix_event_last_seen", "last_seen_at", "id"),  # the event list, newest repeat first
    )
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"))
    source_id: Mapped[str] = mapped_column(ForeignKey("source.id"), index=True)
    observed_at: Mapped[datetime]
    received_at: Mapped[datetime]
    last_seen_at: Mapped[datetime]
    count: Mapped[int] = mapped_column(Integer, default=1)
    aggregated: Mapped[bool] = mapped_column(Boolean, default=False)
    category: Mapped[str] = mapped_column(String(40), index=True)
    type: Mapped[str] = mapped_column(String(80))
    severity: Mapped[int] = mapped_column(Integer, default=0)
    actor: Mapped[str | None] = mapped_column(String(255), index=True)
    actor_internal: Mapped[bool] = mapped_column(Boolean, default=False)
    target: Mapped[str | None] = mapped_column(String(255))
    # The external address the event involved (ADR 0040): the actor when it is outside,
    # else the destination it reached. Personal data handled like ``actor``.
    peer: Mapped[str | None] = mapped_column(String(64), index=True, default=None)
    attributes: Mapped[dict[str, Any]] = mapped_column(default=dict)
    dedup_key: Mapped[str] = mapped_column(String(64))
    config_version: Mapped[str] = mapped_column(String(64))
    raw_ref: Mapped[str | None] = mapped_column(String(255))
    # a person said it was not real (ADR 0030); the decision itself is on the audit chain
    dismissed_at: Mapped[datetime | None]
    dismissed_by: Mapped[str | None] = mapped_column(String(36))
    dismissed_category: Mapped[str | None] = mapped_column(String(30))
    dismissed_reason: Mapped[str | None] = mapped_column(String(500))
    # the scoped exception that made it expected (ADR 0038); kept after the exception ends
    expected_by: Mapped[str | None] = mapped_column(String(36))


class SourceCredential(Base):
    """An outbound credential of a source (ADR 0020): a key the source presents to the
    tool it reads. AES-GCM with a key derived from the vault key; bound to its source
    and option. Write-only: nothing reads it back but the source's own plugin."""

    __tablename__ = "source_credential"
    __table_args__ = (UniqueConstraint("source_id", "option"),)
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    source_id: Mapped[str] = mapped_column(ForeignKey("source.id"), index=True)
    option: Mapped[str] = mapped_column(String(64))
    nonce: Mapped[bytes] = mapped_column(LargeBinary(12))
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary)
    changed_at: Mapped[datetime]
    changed_by: Mapped[str] = mapped_column(String(100))


class NotificationChannel(Base):
    """A notification channel created from the API or the UI (ADR 0045). Channels in the
    YAML are not stored here. ``config`` holds the channel's settings without its secrets,
    which are in ``channel_credential``; recipients' addresses are kept here only."""

    __tablename__ = "notification_channel"
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(63), unique=True)
    kind: Mapped[str] = mapped_column(String(16))
    config: Mapped[dict[str, Any]] = mapped_column(JSON)
    revision: Mapped[int] = mapped_column(Integer, default=1)
    created_at: Mapped[datetime]
    created_by: Mapped[str] = mapped_column(String(100))
    updated_at: Mapped[datetime]
    updated_by: Mapped[str] = mapped_column(String(100))


class ChannelCredential(Base):
    """A secret of a runtime notification channel (ADR 0045): the Teams or Slack URL,
    the webhook's HMAC key, the SMTP password. AES-GCM with a key derived from the vault
    key for this purpose only, bound to its channel and field. Never read back."""

    __tablename__ = "channel_credential"
    __table_args__ = (UniqueConstraint("channel_id", "field"),)
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    channel_id: Mapped[str] = mapped_column(
        ForeignKey("notification_channel.id", ondelete="CASCADE"), index=True
    )
    field: Mapped[str] = mapped_column(String(32))
    nonce: Mapped[bytes] = mapped_column(LargeBinary(12))
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary)
    changed_at: Mapped[datetime]
    changed_by: Mapped[str] = mapped_column(String(100))


class AiConnection(Base):
    """An AI connection created from the API or the UI (ADR 0047). Connections in the
    YAML are not stored here. ``config`` holds a ``ConnectionSpec`` without its key, which
    is in ``ai_credential``. Instance-wide, like notification channels (ADR 0045)."""

    __tablename__ = "ai_connection"
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(63), unique=True)
    config: Mapped[dict[str, Any]] = mapped_column(JSON)
    revision: Mapped[int] = mapped_column(Integer, default=1)
    created_at: Mapped[datetime]
    created_by: Mapped[str] = mapped_column(String(100))
    updated_at: Mapped[datetime]
    updated_by: Mapped[str] = mapped_column(String(100))


class AiCredential(Base):
    """The API key of a runtime AI connection (ADR 0047): AES-GCM under a key derived
    from the vault key for this purpose only, bound to its connection and field. Never
    read back."""

    __tablename__ = "ai_credential"
    __table_args__ = (UniqueConstraint("connection_id", "field"),)
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    connection_id: Mapped[str] = mapped_column(
        ForeignKey("ai_connection.id", ondelete="CASCADE"), index=True
    )
    field: Mapped[str] = mapped_column(String(32))
    nonce: Mapped[bytes] = mapped_column(LargeBinary(12))
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary)
    changed_at: Mapped[datetime]
    changed_by: Mapped[str] = mapped_column(String(100))


class AiUsage(Base):
    """Calls, tokens and cost of one AI connection in one calendar month (UTC), for its
    budget (ADR 0047). Keyed by connection name, so YAML connections count too. Cost in
    millionths of the connection's currency."""

    __tablename__ = "ai_usage"
    __table_args__ = (UniqueConstraint("connection", "month"),)
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    connection: Mapped[str] = mapped_column(String(63))
    month: Mapped[str] = mapped_column(String(7))  # YYYY-MM
    calls: Mapped[int] = mapped_column(Integer, default=0)
    input_tokens: Mapped[int] = mapped_column(BigInteger, default=0)
    output_tokens: Mapped[int] = mapped_column(BigInteger, default=0)
    cost_micros: Mapped[int] = mapped_column(BigInteger, default=0)
    updated_at: Mapped[datetime]


class AiTriage(Base):
    """One AI triage of an episode, or the reason there is none (ADR 0047, point 7).

    The episode is not stored: it is found again from its first event. The input is the
    one sent, aliases only; the answer is the validated one. Retention follows events.
    """

    __tablename__ = "ai_triage"
    __table_args__ = (
        Index("ix_ai_triage_episode", "site_id", "first_event_id"),
        Index("ix_ai_triage_site_created", "site_id", "created_at"),
    )
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    site_id: Mapped[str] = mapped_column(ID, ForeignKey("site.id"))
    first_event_id: Mapped[str] = mapped_column(String(36))
    event_ids: Mapped[list[str]] = mapped_column(JSON, default=list)  # at most 50
    trigger: Mapped[str] = mapped_column(String(10))  # auto | manual
    # triage, or validator: a blind second opinion on the triage ``validates_id`` names,
    # with the verdict code computes (agrees | partly | disagrees; ADR 0048 point 3)
    # or investigation (ADR 0060): rounds of checks after the triage ``based_on_id``
    role: Mapped[str] = mapped_column(String(16), default="triage", server_default="triage")
    validates_id: Mapped[str | None] = mapped_column(String(36), index=True)
    based_on_id: Mapped[str | None] = mapped_column(String(36), index=True)
    verdict: Mapped[str | None] = mapped_column(String(10))
    requested_by: Mapped[str | None] = mapped_column(String(36))  # a user id (manual)
    # ok | failed | over_budget | skipped; running while an investigation runs
    status: Mapped[str] = mapped_column(String(12))
    reason: Mapped[str | None] = mapped_column(String(40))  # an error or skip code
    # for a discarded answer: the aliases it cited that the episode does not hold
    reason_detail: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    connection: Mapped[str | None] = mapped_column(String(63))
    model: Mapped[str | None] = mapped_column(String(100))
    location_requested: Mapped[str | None] = mapped_column(String(10))
    location_reported: Mapped[str | None] = mapped_column(String(20))
    location_check: Mapped[str | None] = mapped_column(String(12))
    input: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    input_sha256: Mapped[str | None] = mapped_column(String(64))
    answer: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    answer_sha256: Mapped[str | None] = mapped_column(String(64))
    fingerprint: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    input_tokens: Mapped[int] = mapped_column(BigInteger, default=0)
    output_tokens: Mapped[int] = mapped_column(BigInteger, default=0)
    cost_micros: Mapped[int | None] = mapped_column(BigInteger)
    latency_ms: Mapped[int | None] = mapped_column(Integer)
    request_id: Mapped[str | None] = mapped_column(String(200))
    created_at: Mapped[datetime]


class AiCheck(Base):
    """One check an AI investigation ran (ADR 0060, point 5): what the model asked, as
    aliases, and the result as sent. Deleted with its investigation."""

    __tablename__ = "ai_check"
    __table_args__ = (Index("ix_ai_check_investigation", "investigation_id", "ref"),)
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    site_id: Mapped[str] = mapped_column(ID, ForeignKey("site.id"))
    investigation_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("ai_triage.id", ondelete="CASCADE")
    )
    round: Mapped[int] = mapped_column(Integer)
    ref: Mapped[str] = mapped_column(String(8))  # c1, c2, ...
    name: Mapped[str] = mapped_column(String(40))
    params: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    result: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    latency_ms: Mapped[int | None] = mapped_column(Integer)
    # the values behind the aliases this check introduced, for the episode page only:
    # never sent, deleted with the investigation, never an account
    aliases: Mapped[dict[str, str]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime]


class IocIndicator(Base):
    """One address or network an indicator feed lists now (ADR 0040). Third-party
    data, replaced whole by each fetch of its feed; the list, never redistributed."""

    __tablename__ = "ioc_indicator"
    __table_args__ = (UniqueConstraint("source_id", "value"),)
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"), index=True)
    source_id: Mapped[str] = mapped_column(ForeignKey("source.id"))
    value: Mapped[str] = mapped_column(String(64))  # a network in canonical form
    added_at: Mapped[datetime]
    # the source names it a command-and-control server (TAXII, MISP; ADR 0052)
    c2: Mapped[bool] = mapped_column(Boolean, default=False)
    # what the source says about it: confidence, labels, names, title, first seen
    context: Mapped[dict[str, Any] | None]


class IngestWindow(Base):
    """Per-source counters for one open hourly window; closed into an ``ingest.rollup`` entry."""

    __tablename__ = "ingest_window"
    source_id: Mapped[str] = mapped_column(ForeignKey("source.id"), primary_key=True)
    window_start: Mapped[datetime] = mapped_column(primary_key=True)
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"), index=True)
    accepted: Mapped[int] = mapped_column(Integer, default=0)
    deduplicated: Mapped[int] = mapped_column(Integer, default=0)
    aggregated: Mapped[int] = mapped_column(Integer, default=0)
    rejected: Mapped[int] = mapped_column(Integer, default=0)
    filtered: Mapped[int] = mapped_column(Integer, default=0)  # syslog: not a security event
    # syslog: lines the plugin does not understand (``CollectorPlugin.unread``)
    not_recognised: Mapped[int] = mapped_column(Integer, default=0)


class UnreadProgram(Base):
    """Whose syslog lines a plugin did not understand, by hour, for a day: the program's
    name and how many lines, never their text (a password can be typed as a user name)."""

    __tablename__ = "unread_program"
    source_id: Mapped[str] = mapped_column(ForeignKey("source.id"), primary_key=True)
    window_start: Mapped[datetime] = mapped_column(primary_key=True)
    program: Mapped[str] = mapped_column(String(40), primary_key=True)
    lines: Mapped[int] = mapped_column(Integer, default=0)


class RollupState(Base):
    __tablename__ = "rollup_state"
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"), primary_key=True)
    next_window_start: Mapped[datetime]


class InventoryItem(Base):
    __tablename__ = "inventory_item"
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"), index=True)
    vendor: Mapped[str] = mapped_column(String(200))
    product: Mapped[str] = mapped_column(String(200))
    version: Mapped[str | None] = mapped_column(String(100))
    aliases: Mapped[list[Any]] = mapped_column(default=list)
    # First KEV evaluation done: until then, matches are the baseline (one summary
    # event); afterwards each new match is its own event, even if the first found none.
    kev_evaluated_at: Mapped[datetime | None]
    # Reachable from the internet (declared): KEV matches on it weigh as exposed.
    exposed: Mapped[bool] = mapped_column(Boolean, default=False)
    # First CSAF evaluation done: the same baseline rule as KEV.
    csaf_evaluated_at: Mapped[datetime | None]
    # Where the device runs (ADR 0035): binds the product to assets. Personal data.
    addresses: Mapped[list[Any]] = mapped_column(default=list)
    hostnames: Mapped[list[Any]] = mapped_column(default=list)
    # config: the YAML, authoritative for its items; import: a CSV file (ADR 0035);
    # manual: a person; source: reported by a connected device about itself (ADR 0061).
    origin: Mapped[str] = mapped_column(String(10), default="config")
    # First EUVD evaluation done: the same baseline rule as KEV.
    euvd_evaluated_at: Mapped[datetime | None]
    # Bumped by each change through the API: a change made on an older revision is refused.
    revision: Mapped[int] = mapped_column(default=1)
    # CPE 2.3 formatted strings without version (ADR 0051): KEV through NVD.
    cpes: Mapped[list[Any]] = mapped_column(default=list)
    # PURLs without version (ADR 0051): CSAF advisories that name packages.
    purls: Mapped[list[Any]] = mapped_column(default=list)
    # origin ``source`` (ADR 0061): the source that reports this product about itself;
    # the item follows the source's senders and goes when the source is retired.
    source_id: Mapped[str | None] = mapped_column(String(36), index=True)


class CatalogueName(Base):
    """A vendor and product name a vulnerability catalogue uses, with how many of its
    entries carry it (feeds/names.py): suggestions when a product is declared. Public
    data, replaced at each poll of its source; no personal data."""

    __tablename__ = "catalogue_name"
    __table_args__ = (UniqueConstraint("source_id", "vendor", "product"),)
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"), index=True)
    source_id: Mapped[str] = mapped_column(ForeignKey("source.id"))
    catalogue: Mapped[str] = mapped_column(String(10))  # kev, euvd, csaf
    vendor: Mapped[str] = mapped_column(String(200))
    product: Mapped[str] = mapped_column(String(200))
    entries: Mapped[int] = mapped_column(default=0)
    seen_at: Mapped[datetime] = mapped_column(default=utcnow)


class Asset(Base):
    """A device on an internal network (ADR 0027 layer 0, ADR 0035, ADR 0053).

    Address, MAC address and hostname are personal data: a discovered device goes
    when it has not been seen within the event retention window. A device a person
    declared (``declared_at`` set) stays until they remove it. Zone, precision and
    criticality are computed when read (teufelsberg.assets)."""

    __tablename__ = "asset"
    __table_args__ = (
        UniqueConstraint("site_id", "mac"),
        Index("ix_asset_site_ip", "site_id", "ip"),
    )
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"))
    ip: Mapped[str | None] = mapped_column(String(45))
    mac: Mapped[str | None] = mapped_column(String(17))
    hostname: Mapped[str | None] = mapped_column(String(253))
    seen_via: Mapped[list[Any]] = mapped_column(default=list)  # events | dhcp | arp
    criticality_override: Mapped[str | None] = mapped_column(String(10))
    first_seen_at: Mapped[datetime] = mapped_column(default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(default=utcnow, index=True)
    # ADR 0053: set when a person declared the device; it then never expires
    declared_at: Mapped[datetime | None] = mapped_column(default=None)
    name: Mapped[str | None] = mapped_column(String(64), default=None)
    exposed: Mapped[bool] = mapped_column(Boolean, default=False)
    # who declared it: "config" (the configuration file, read-only in the UI) or "person"
    declared_by: Mapped[str | None] = mapped_column(String(10), default=None)
    # ADR 0053, amended: the other host names and addresses it answers to, and the sites
    # it serves from behind a reverse proxy, as a person said. Personal data.
    other_names: Mapped[list[Any]] = mapped_column(default=list)
    serves: Mapped[list[Any]] = mapped_column(default=list)


class NamePairRefused(Base):
    """A person said that a name is not a device's: seetact does not propose it again.
    ``other`` is the device's id, or the public address the name was seen with."""

    __tablename__ = "name_pair_refused"
    __table_args__ = (UniqueConstraint("site_id", "name", "other"),)
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"))
    name: Mapped[str] = mapped_column(String(253))
    other: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class KevMatch(Base):
    __tablename__ = "kev_match"
    __table_args__ = (UniqueConstraint("inventory_item_id", "cve_id"),)
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"))
    inventory_item_id: Mapped[str] = mapped_column(ForeignKey("inventory_item.id"))
    cve_id: Mapped[str] = mapped_column(String(30))
    first_seen_at: Mapped[datetime] = mapped_column(default=utcnow)
    baseline: Mapped[bool] = mapped_column(Boolean, default=False)
    version_certain: Mapped[bool] = mapped_column(Boolean, default=True)
    # what made the match (ADR 0051): "cpe" (NVD lists the product's CPE) or "name"
    basis: Mapped[str] = mapped_column(String(10), default="name")


class NvdCpeCache(Base):
    """NVD's answer for one CPE: the KEV CVEs that concern it, with the version ranges
    NVD lists (ADR 0051). Public data, kept per site; refreshed once a day."""

    __tablename__ = "nvd_cpe_cache"
    __table_args__ = (UniqueConstraint("site_id", "cpe"),)
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"))
    cpe: Mapped[str] = mapped_column(String(300))
    fetched_at: Mapped[datetime | None]  # the last answer; None: never answered
    checked_at: Mapped[datetime]  # the last attempt
    cves: Mapped[dict[str, Any]] = mapped_column(default=dict)  # cve -> [range]


class EuvdMatch(Base):
    """An ENISA EUVD exploited vulnerability matched to an item (feeds/euvd.py)."""

    __tablename__ = "euvd_match"
    __table_args__ = (UniqueConstraint("inventory_item_id", "euvd_id"),)
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"))
    inventory_item_id: Mapped[str] = mapped_column(ForeignKey("inventory_item.id"))
    euvd_id: Mapped[str] = mapped_column(String(30))
    cve_id: Mapped[str] = mapped_column(String(30))
    first_seen_at: Mapped[datetime] = mapped_column(default=utcnow)
    baseline: Mapped[bool] = mapped_column(Boolean, default=False)
    version_certain: Mapped[bool] = mapped_column(Boolean, default=True)
    # Already a KEV match of the same item when found: recorded, no event of its own.
    in_kev: Mapped[bool] = mapped_column(Boolean, default=False)


class CsafAdvisory(Base):
    """A vendor advisory kept in the compact form matching needs (feeds/csaf.py)."""

    __tablename__ = "csaf_advisory"
    __table_args__ = (UniqueConstraint("source_id", "tracking_id"),)
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"), index=True)
    source_id: Mapped[str] = mapped_column(ForeignKey("source.id"))
    provider: Mapped[str] = mapped_column(String(100))
    tracking_id: Mapped[str] = mapped_column(String(200))
    revision: Mapped[str] = mapped_column(String(100))
    title: Mapped[str] = mapped_column(String(300))
    url: Mapped[str] = mapped_column(String(2048))
    cvss: Mapped[float | None]
    cves: Mapped[list[Any]] = mapped_column(default=list)
    # [{"vendor", "product", "version", "range"}], names normalised, affected only
    products: Mapped[list[Any]] = mapped_column(default=list)
    ot: Mapped[bool] = mapped_column(Boolean, default=False)
    released_at: Mapped[datetime | None]
    fetched_at: Mapped[datetime] = mapped_column(default=utcnow)
    # A valid OpenPGP signature by the provider's pinned key (ADR 0036).
    signature_verified: Mapped[bool] = mapped_column(Boolean, default=False)


class ScopedException(Base):
    """A person expects one actor's events of given types on one source (ADR 0038).

    Configuration, not evidence: the actor address is in clear while the exception
    lives and the row is deleted when it is removed or expires. The audit chain
    holds vault tokens only.
    """

    __tablename__ = "scoped_exception"
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"), index=True)
    source_id: Mapped[str] = mapped_column(ForeignKey("source.id"))
    actor: Mapped[str] = mapped_column(String(64))  # an address, or a network off decoys
    types: Mapped[list[Any]] = mapped_column(default=list)
    target: Mapped[str | None] = mapped_column(String(255))
    reason: Mapped[str] = mapped_column(String(500))
    created_by: Mapped[str] = mapped_column(String(36))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    renewed_at: Mapped[datetime | None]
    expires_at: Mapped[datetime] = mapped_column(index=True)
    match_count: Mapped[int] = mapped_column(Integer, default=0)
    last_matched_at: Mapped[datetime | None]


class Case(Base):
    """A case: the unit of work of ADR 0071, and the incident register of ADR 0008.

    ``draft`` → ``open`` → ``contained`` → ``closed``, or ``draft`` → ``discarded``. A
    draft is not an incident: it becomes one when a person opens it and gives the time
    the organisation became aware. Title, question and notes are a person's words and
    may hold personal data; the audit chain holds them only as vault tokens.
    """

    __tablename__ = "incident_case"  # "case" is a reserved word in SQL
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"), index=True)
    state: Mapped[str] = mapped_column(String(16), index=True)
    title: Mapped[str] = mapped_column(String(200))
    question: Mapped[str | None] = mapped_column(String(1000))
    origin: Mapped[str] = mapped_column(String(16))  # person | level
    manager_id: Mapped[str | None] = mapped_column(String(36))
    created_by: Mapped[str | None] = mapped_column(String(36))  # None: seetact opened it
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(default=utcnow)
    became_aware_at: Mapped[datetime | None]
    contained_at: Mapped[datetime | None]
    closed_at: Mapped[datetime | None] = mapped_column(index=True)
    # how the step Contain ended: stopped | nothing (there was nothing to stop)
    containment: Mapped[str | None] = mapped_column(String(8))
    # did a person expect the activity: yes | no | unknown (ADR 0075)
    expected: Mapped[str | None] = mapped_column(String(8))
    # what seetact knew when a person decided on the draft: one line for each question,
    # without addresses or a person's words, so it may outlive the events
    assessed: Mapped[dict[str, Any] | None]
    # how it ended, from the closed list ``cases.OUTCOMES`` (ADR 0075); null on a case that
    # is not over, or that ended before the list existed
    outcome: Mapped[str | None] = mapped_column(String(24))
    reason: Mapped[str | None] = mapped_column(String(500))  # in words, when a person adds it


class CaseLink(Base):
    """An episode in a case, named by its first event (ADR 0037, 0071)."""

    __tablename__ = "case_link"
    __table_args__ = (UniqueConstraint("case_id", "kind", "ref"),)
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    case_id: Mapped[str] = mapped_column(ForeignKey("incident_case.id"), index=True)
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"))
    kind: Mapped[str] = mapped_column(String(16))  # episode
    ref: Mapped[str] = mapped_column(String(64), index=True)
    added_by: Mapped[str | None] = mapped_column(String(36))
    added_at: Mapped[datetime] = mapped_column(default=utcnow)


class Campaign(Base):
    """Episodes tied by declared reasons (ADR 0077). It holds references only: what it was
    about goes with the events. ``founder``: the episode others are compared with."""

    __tablename__ = "campaign"
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"), index=True)
    founder: Mapped[str] = mapped_column(String(36))
    first_seen_at: Mapped[datetime]
    last_seen_at: Mapped[datetime] = mapped_column(index=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    created_by: Mapped[str | None] = mapped_column(String(36))  # None: the rules
    merged_into: Mapped[str | None] = mapped_column(String(36))  # a person joined two


class CampaignEpisode(Base):
    """An episode in a campaign, named by its first event, and why it is there."""

    __tablename__ = "campaign_episode"
    ref: Mapped[str] = mapped_column(ID, primary_key=True)
    campaign_id: Mapped[str] = mapped_column(ForeignKey("campaign.id"), index=True)
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"), index=True)
    reasons: Mapped[list[Any]] = mapped_column(default=list)
    added_at: Mapped[datetime] = mapped_column(default=utcnow)
    added_by: Mapped[str | None] = mapped_column(String(36))  # None: the rules


class EpisodeRelation(Base):
    """Two episodes that may be one story (``suspected``), or that a person said are not
    (``apart``)."""

    __tablename__ = "episode_relation"
    __table_args__ = (UniqueConstraint("ref", "other"),)
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"), index=True)
    ref: Mapped[str] = mapped_column(ID, index=True)
    other: Mapped[str] = mapped_column(ID, index=True)
    state: Mapped[str] = mapped_column(String(10))
    reasons: Mapped[list[Any]] = mapped_column(default=list)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    decided_by: Mapped[str | None] = mapped_column(String(36))


class CaseNote(Base):
    """A person's note on a case: append-only, never edited."""

    __tablename__ = "case_note"
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    case_id: Mapped[str] = mapped_column(ForeignKey("incident_case.id"), index=True)
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"))
    author_id: Mapped[str | None] = mapped_column(String(36))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    text: Mapped[str] = mapped_column(Text)


class CaseTask(Base):
    """One run of one AI role for a case, dispatched by the case coordinator (ADR 0071).

    ``queued`` until the role answers, then ``done``, ``failed`` or ``skipped`` with the
    reason; ``ai_triage_id`` names the record the role wrote (triage or investigation)."""

    __tablename__ = "case_task"
    __table_args__ = (Index("ix_case_task_case_created", "case_id", "created_at"),)
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    case_id: Mapped[str] = mapped_column(ForeignKey("incident_case.id"))
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"), index=True)
    kind: Mapped[str] = mapped_column(String(16))  # triage | investigation
    episode: Mapped[str] = mapped_column(String(64))  # the episode's first event
    based_on: Mapped[str | None] = mapped_column(String(36))  # the triage an investigation reads
    wake: Mapped[str] = mapped_column(String(24))  # what woke the case
    state: Mapped[str] = mapped_column(String(12), index=True)
    reason: Mapped[str | None] = mapped_column(String(40))
    ai_triage_id: Mapped[str | None] = mapped_column(String(36))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    finished_at: Mapped[datetime | None]


class ActionProposal(Base):
    """An action the AI role ``response`` proposed for a case (ADR 0072), and what became
    of it: ``proposed`` → ``approved`` | ``rejected`` | ``expired`` | ``withdrawn`` (its
    case ended first), or ``refused`` when seetact's checks on the target turned it down.
    The target is a vault token, never a clear value; ``target_alias`` is what the model
    named. Until an actuator exists, an approval is recorded and nothing runs
    (``executable`` false)."""

    __tablename__ = "action_proposal"
    __table_args__ = (Index("ix_action_proposal_case", "case_id", "created_at"),)
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    case_id: Mapped[str] = mapped_column(ForeignKey("incident_case.id"))
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"), index=True)
    response_id: Mapped[str] = mapped_column(String(36))  # the ai_triage row of the role
    episode: Mapped[str] = mapped_column(String(64))
    action: Mapped[str] = mapped_column(String(32))
    target_alias: Mapped[str | None] = mapped_column(String(32))
    target_ref: Mapped[str | None] = mapped_column(String(80))  # a vault token
    reason: Mapped[str] = mapped_column(String(400))  # the model's words, aliases only
    guide_step: Mapped[str | None] = mapped_column(String(400))
    state: Mapped[str] = mapped_column(String(12), index=True)
    refused: Mapped[str | None] = mapped_column(String(32))
    executable: Mapped[bool] = mapped_column(default=False)
    # the second key (ADR 0072, point 6), computed by code from the validator's blind
    # answer: agrees (it proposed the same action on the same target) | differs |
    # unavailable (no validator, or it could not answer)
    second_key: Mapped[str | None] = mapped_column(String(12))
    validator_id: Mapped[str | None] = mapped_column(String(36))  # its ai_triage row
    # autonomy (ADR 0048): pending (runs at ``auto_at`` unless a person decides) |
    # approved (the envelope approved it) | held (a key was missing: ``autonomy_reason``) |
    # observed (observation only: what it would have done); None: no envelope
    autonomy: Mapped[str | None] = mapped_column(String(10))
    autonomy_reason: Mapped[str | None] = mapped_column(String(24))
    auto_at: Mapped[datetime | None]
    envelope_revision: Mapped[int | None] = mapped_column(Integer)
    decided_by: Mapped[str | None] = mapped_column(String(36))
    decided_at: Mapped[datetime | None]
    decision_reason: Mapped[str | None] = mapped_column(String(500))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    expires_at: Mapped[datetime]


class CsafProviderKey(Base):
    """A provider's signing key, pinned on first use (feeds/csaf.py, ADR 0036)."""

    __tablename__ = "csaf_provider_key"
    __table_args__ = (UniqueConstraint("source_id", "provider", "fingerprint"),)
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"))
    source_id: Mapped[str] = mapped_column(ForeignKey("source.id"))
    provider: Mapped[str] = mapped_column(String(100))
    fingerprint: Mapped[str] = mapped_column(String(64))
    first_seen_at: Mapped[datetime] = mapped_column(default=utcnow)
    # pinned: accepted; proposed: a valid signature by another key, waiting for a person.
    status: Mapped[str] = mapped_column(String(10), default="pinned")


class CsafCursor(Base):
    """How far a provider's change list has been read, per source."""

    __tablename__ = "csaf_cursor"
    __table_args__ = (UniqueConstraint("source_id", "provider"),)
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"))
    source_id: Mapped[str] = mapped_column(ForeignKey("source.id"))
    provider: Mapped[str] = mapped_column(String(100))
    last_change: Mapped[datetime]


class CsafMatch(Base):
    __tablename__ = "csaf_match"
    __table_args__ = (UniqueConstraint("inventory_item_id", "tracking_id"),)
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"))
    inventory_item_id: Mapped[str] = mapped_column(ForeignKey("inventory_item.id"))
    tracking_id: Mapped[str] = mapped_column(String(200))
    revision: Mapped[str] = mapped_column(String(100))
    first_seen_at: Mapped[datetime] = mapped_column(default=utcnow)
    baseline: Mapped[bool] = mapped_column(Boolean, default=False)
    version_certain: Mapped[bool] = mapped_column(Boolean, default=False)
    # what made the match (ADR 0051): "cpe" or "purl" from the advisory, or "name"
    basis: Mapped[str] = mapped_column(String(10), default="name")


class EpssScore(Base):
    """The EPSS score last seen for a CVE that matters to an inventory item (feeds/epss.py)."""

    __tablename__ = "epss_score"
    __table_args__ = (UniqueConstraint("inventory_item_id", "cve_id"),)
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"), index=True)
    inventory_item_id: Mapped[str] = mapped_column(ForeignKey("inventory_item.id"))
    cve_id: Mapped[str] = mapped_column(String(30))
    epss: Mapped[float]
    percentile: Mapped[float]
    above: Mapped[bool] = mapped_column(Boolean, default=False)  # over the threshold
    score_date: Mapped[str] = mapped_column(String(40))
    updated_at: Mapped[datetime] = mapped_column(default=utcnow)


class AdvisorySeen(Base):
    """An RSS/Atom advisory already read, so it is evaluated once (feeds/advisories.py)."""

    __tablename__ = "advisory_seen"
    __table_args__ = (UniqueConstraint("source_id", "entry_hash"),)
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"), index=True)
    source_id: Mapped[str] = mapped_column(ForeignKey("source.id"))
    entry_hash: Mapped[str] = mapped_column(String(64))  # sha256 of feed name + entry id
    seen_at: Mapped[datetime] = mapped_column(default=utcnow)


class Signal(Base):
    __tablename__ = "signal"
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"), index=True)
    rule_id: Mapped[str] = mapped_column(String(100))
    event_ids: Mapped[list[Any]] = mapped_column(default=list)
    score: Mapped[int] = mapped_column(Integer)  # integer milli-points: exact and portable
    created_at: Mapped[datetime]
    decay_half_life_s: Mapped[int] = mapped_column(Integer)
    expires_at: Mapped[datetime] = mapped_column(index=True)
    # which source (none for the virtual correlation source), which dimension,
    # and the entity it weighs on (a vault token when the entity is personal data).
    source_id: Mapped[str | None] = mapped_column(String(36))
    dimension: Mapped[str | None] = mapped_column(String(10))
    entity: Mapped[str | None] = mapped_column(String(255))


class SiteState(Base):
    __tablename__ = "site_state"
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"), primary_key=True)
    level: Mapped[int] = mapped_column(Integer, default=1)
    confidence: Mapped[str] = mapped_column(String(10), default="unknown")
    updated_at: Mapped[datetime] = mapped_column(default=utcnow)
    calibrating: Mapped[bool] = mapped_column(Boolean, default=True)
    acknowledgement_pending: Mapped[bool] = mapped_column(Boolean, default=False)


class Setting(Base):
    """A runtime setting (ADR 0031): only keys in ``teufelsberg.settings_store.KEYS``.
    A key also set in YAML or the environment is never read from here."""

    __tablename__ = "setting"
    key: Mapped[str] = mapped_column(String(80), primary_key=True)
    value: Mapped[Any] = mapped_column(JSON)
    revision: Mapped[int] = mapped_column(Integer, default=1)
    updated_at: Mapped[datetime]
    updated_by: Mapped[str] = mapped_column(String(36))


class DigestRun(Base):
    """One weekly digest slot of a site (ADR 0044): sent, or skipped on a fresh install.
    The unique slot makes the digest go out once, whatever restarts in between."""

    __tablename__ = "digest_run"
    __table_args__ = (UniqueConstraint("site_id", "slot_at"),)
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"))
    slot_at: Mapped[datetime]
    created_at: Mapped[datetime]
    status: Mapped[str] = mapped_column(String(10))  # sent | skipped
    late: Mapped[bool] = mapped_column(Boolean, default=False)
    channels: Mapped[int] = mapped_column(Integer, default=0)


class NotificationOutbox(Base):
    """A notification waiting for delivery (ADR 0028). Written in the same
    transaction as the change it reports, so a receiver outage loses nothing.
    Operational data, not evidence: rows are updated and purged after delivery."""

    __tablename__ = "notification_outbox"
    __table_args__ = (Index("ix_notification_outbox_due", "status", "next_attempt_at"),)
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"))
    channel: Mapped[str] = mapped_column(String(63))
    kind: Mapped[str] = mapped_column(String(20))  # level | confidence | exception | digest
    created_at: Mapped[datetime]
    status: Mapped[str] = mapped_column(String(10), default="pending")  # pending|delivered|failed
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    next_attempt_at: Mapped[datetime]
    delivered_at: Mapped[datetime | None]
    last_error: Mapped[str | None] = mapped_column(String(100))
    last_error_at: Mapped[datetime | None]
    payload: Mapped[dict[str, Any]] = mapped_column(default=dict)


class EngineInput(Base):
    """What the level engine consumed, in order (ADR 0022, replay). Operational data."""

    __tablename__ = "engine_input"
    __table_args__ = (UniqueConstraint("site_id", "seq"),)
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"))
    seq: Mapped[int] = mapped_column(Integer)
    at: Mapped[datetime]
    kind: Mapped[str] = mapped_column(String(20))
    payload: Mapped[dict[str, Any]] = mapped_column(default=dict)
    config_version: Mapped[str] = mapped_column(String(64))


class EngineSnapshot(Base):
    """The engine state after input ``input_seq``: a restart resumes from here."""

    __tablename__ = "engine_snapshot"
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"), primary_key=True)
    input_seq: Mapped[int] = mapped_column(Integer)
    at: Mapped[datetime]
    config_version: Mapped[str] = mapped_column(String(64))
    state: Mapped[dict[str, Any]] = mapped_column(default=dict)


class LevelShadow(Base):
    """The new count of ADR 0076 beside the one that decides: where it is in the input
    log, and its state there. ``current`` is the level that is shown, ``says`` why."""

    __tablename__ = "level_shadow"
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"), primary_key=True)
    version: Mapped[str] = mapped_column(String(64))
    since: Mapped[datetime]
    input_seq: Mapped[int] = mapped_column(Integer)
    at: Mapped[datetime]
    current: Mapped[int] = mapped_column(Integer)
    proposed: Mapped[int] = mapped_column(Integer)
    says: Mapped[dict[str, Any]] = mapped_column(default=dict)
    state: Mapped[dict[str, Any]] = mapped_column(default=dict)


class LevelComparison(Base):
    """A period in which the two counts gave different levels, and what each said."""

    __tablename__ = "level_comparison"
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"), index=True)
    started_at: Mapped[datetime]
    ended_at: Mapped[datetime | None]
    current: Mapped[int] = mapped_column(Integer)
    proposed: Mapped[int] = mapped_column(Integer)
    reason: Mapped[dict[str, Any]] = mapped_column(default=dict)


# --- Evidence (ADR 0012): immutable, hash-chained ------------------------------


class ChainHead(Base):
    __tablename__ = "chain_head"
    chain_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    seq: Mapped[int] = mapped_column(Integer, default=0)
    head_hash: Mapped[str] = mapped_column(String(64))


class EvidenceMixin:
    """Columns shared by all evidence tables; content hashed into the chain."""

    chain_fields: ClassVar[tuple[str, ...]] = ()

    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    chain_id: Mapped[str] = mapped_column(String(64), index=True)
    seq: Mapped[int] = mapped_column(Integer)
    prev_hash: Mapped[str] = mapped_column(String(64))
    row_hash: Mapped[str] = mapped_column(String(64))


class AuditEntry(EvidenceMixin, Base):
    __tablename__ = "audit_entry"
    __table_args__ = (UniqueConstraint("chain_id", "seq"),)
    chain_fields = ("site_id", "at", "actor_type", "actor_id", "action", "subject", "details")
    site_id: Mapped[str | None] = mapped_column(ForeignKey("site.id"))
    at: Mapped[datetime]
    actor_type: Mapped[str] = mapped_column(String(10))
    actor_id: Mapped[str] = mapped_column(String(100))
    action: Mapped[str] = mapped_column(String(80))
    subject: Mapped[str] = mapped_column(String(200), index=True)  # a case reads its history
    details: Mapped[dict[str, Any]] = mapped_column(default=dict)


class LevelChange(EvidenceMixin, Base):
    __tablename__ = "level_change"
    __table_args__ = (UniqueConstraint("chain_id", "seq"),)
    chain_fields = (
        "site_id",
        "from_level",
        "to_level",
        "at",
        "contributions",
        "reason_template",
        "reason_params",
        "config_version",
    )
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"))
    from_level: Mapped[int | None] = mapped_column(Integer)
    to_level: Mapped[int] = mapped_column(Integer)
    at: Mapped[datetime]
    contributions: Mapped[list[Any]] = mapped_column(default=list)
    reason_template: Mapped[str] = mapped_column(String(100))
    reason_params: Mapped[dict[str, Any]] = mapped_column(default=dict)
    config_version: Mapped[str] = mapped_column(String(64))


class ConfidenceChange(EvidenceMixin, Base):
    __tablename__ = "confidence_change"
    __table_args__ = (UniqueConstraint("chain_id", "seq"),)
    chain_fields = (
        "site_id",
        "from_state",
        "to_state",
        "at",
        "stale_source_ids",
        "reason_template",
        "reason_params",
        "config_version",
    )
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"))
    from_state: Mapped[str | None] = mapped_column(String(10))
    to_state: Mapped[str] = mapped_column(String(10))
    at: Mapped[datetime]
    stale_source_ids: Mapped[list[Any]] = mapped_column(default=list)
    reason_template: Mapped[str] = mapped_column(String(100))
    reason_params: Mapped[dict[str, Any]] = mapped_column(default=dict)
    config_version: Mapped[str] = mapped_column(String(64))


EVIDENCE_MODELS: tuple[type[EvidenceMixin], ...] = (AuditEntry, LevelChange, ConfidenceChange)


class PersonalData(Base):
    """The vault: the only place that holds the personal data evidence refers to, sealed
    with a key derived from the vault key (ADR 0068)."""

    __tablename__ = "personal_data"
    token: Mapped[str] = mapped_column(String(40), primary_key=True)
    site_id: Mapped[str | None] = mapped_column(ForeignKey("site.id"))
    kind: Mapped[str] = mapped_column(String(20))
    value: Mapped[str | None] = mapped_column(Text)  # sealed (ADR 0068) when ``sealed``
    sealed: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    lookup_hash: Mapped[str | None] = mapped_column(String(64), index=True)
    first_seen_at: Mapped[datetime] = mapped_column(default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(default=utcnow)
    erased_at: Mapped[datetime | None]


class VaultMeta(Base):
    """One row: a check value derived from the vault key (never the key itself).

    The server refuses to start when its key does not produce this value: with the
    wrong key, lookups would silently stop matching and pseudonyms would split.
    """

    __tablename__ = "vault_meta"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    key_check: Mapped[str] = mapped_column(String(64))
    rotated_at: Mapped[datetime | None]


# --- Accounts (ADR 0011, 0015) -------------------------------------------------


class User(Base):
    __tablename__ = "user"
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    login: Mapped[str] = mapped_column(String(100), unique=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    # viewer | analyst | admin on all sites, or None: roles on named sites only (ADR 0062)
    role: Mapped[str | None] = mapped_column(String(20))
    # may see personal data in clear (ADR 0034, 0062): granted per person, apart from the role
    identity: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    external_id: Mapped[str | None] = mapped_column(String(255))
    disabled: Mapped[bool] = mapped_column(Boolean, default=False)
    # a decoy account (ADR 0065): no password, no role; any sign-in with it is an event
    decoy: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    last_login_at: Mapped[datetime | None]
    erased_at: Mapped[datetime | None]  # the person left: login erased, the ID stays
    # second factor (ADR 0063): the TOTP secret sealed with a key derived from the vault
    # key, bound to the user's ID; the last time step used, so a code works only once
    totp_nonce: Mapped[bytes | None] = mapped_column(LargeBinary(12))
    totp_ciphertext: Mapped[bytes | None] = mapped_column(LargeBinary)
    totp_enabled_at: Mapped[datetime | None]
    totp_last_step: Mapped[int | None] = mapped_column(BigInteger)
    # created at a single sign-on: roles follow the provider's groups at each sign-in
    roles_from_provider: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=false()
    )
    # an emergency account (ADR 0063, point 4): signs in with its password even when
    # sign-in with a password is off; an admin of all sites with a second factor
    break_glass: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    break_glass_used_at: Mapped[datetime | None]
    break_glass_reviewed_at: Mapped[datetime | None]


class UserSiteRole(Base):
    """A person's role on one site (ADR 0062): at most one per site; on that site the
    higher of this and their role on all sites counts."""

    __tablename__ = "user_site_role"
    user_id: Mapped[str] = mapped_column(
        ForeignKey("user.id", ondelete="CASCADE"), primary_key=True
    )
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"), primary_key=True)
    role: Mapped[str] = mapped_column(String(20))


class SsoProvider(Base):
    """The single sign-on provider set from Settings, Access (ADR 0063); one row, ``oidc``.
    ``config`` holds the settings without the client secret, which is sealed under a key
    derived from the vault key. A provider in the configuration file is not stored."""

    __tablename__ = "sso_provider"
    id: Mapped[str] = mapped_column(String(16), primary_key=True)
    config: Mapped[dict[str, Any]] = mapped_column(JSON)
    secret_nonce: Mapped[bytes | None] = mapped_column(LargeBinary(12))
    secret_ciphertext: Mapped[bytes | None] = mapped_column(LargeBinary)
    revision: Mapped[int] = mapped_column(Integer, default=1)
    updated_at: Mapped[datetime]
    updated_by: Mapped[str] = mapped_column(String(100))


class RecoveryCode(Base):
    """A single-use recovery code for a person's second factor (ADR 0063): only its
    SHA-256, salted with the user's ID; the codes have enough entropy for that."""

    __tablename__ = "recovery_code"
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    user_id: Mapped[str] = mapped_column(ForeignKey("user.id", ondelete="CASCADE"), index=True)
    code_hash: Mapped[str] = mapped_column(String(64))
    used_at: Mapped[datetime | None]


class UserSession(Base):
    __tablename__ = "session"
    id_hash: Mapped[str] = mapped_column(String(64), primary_key=True)  # sha256 of the cookie value
    user_id: Mapped[str] = mapped_column(ForeignKey("user.id", ondelete="CASCADE"), index=True)
    csrf_secret: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(default=utcnow)
    expires_at: Mapped[datetime]
    # None: signed in. "code": the password was right, the second factor is still to come;
    # "enrol": the person must set up a second factor first (ADR 0063). Neither opens a page.
    stage: Mapped[str | None] = mapped_column(String(16))
    # how the session was opened: "password" or "sso" (ADR 0063, point 4)
    method: Mapped[str] = mapped_column(String(16), default="password", server_default="password")
    # the open security-key challenge of this session (ADR 0066): used once, two minutes
    key_challenge: Mapped[str | None] = mapped_column(String(128))
    key_challenge_at: Mapped[datetime | None]


class SecurityKey(Base):
    """A person's security key (WebAuthn, ADR 0066): its credential id and public key,
    never an attestation; the counter the key reports, to notice a cloned one."""

    __tablename__ = "security_key"
    __table_args__ = (UniqueConstraint("credential_id"),)
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    user_id: Mapped[str] = mapped_column(ForeignKey("user.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(64))
    credential_id: Mapped[str] = mapped_column(String(512))  # base64url
    public_key: Mapped[bytes] = mapped_column(LargeBinary)
    sign_count: Mapped[int] = mapped_column(BigInteger, default=0)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    last_used_at: Mapped[datetime | None]


class ApiToken(Base):
    __tablename__ = "api_token"
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(100))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("user.id", ondelete="CASCADE"))
    scopes: Mapped[list[Any]] = mapped_column(default=list)
    # the site ids it is limited to; None: every site of its owner (ADR 0062, point 6)
    site_ids: Mapped[list[Any] | None] = mapped_column(default=None)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    last_used_at: Mapped[datetime | None]
    revoked_at: Mapped[datetime | None]
    # a decoy (ADR 0065): never accepted; any use is an event about seetact itself
    decoy: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())


class IngestToken(Base):
    """Token a push source presents (ADR 0020): generated here, shown once, stored as SHA-256."""

    __tablename__ = "ingest_token"
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"), index=True)
    source_id: Mapped[str] = mapped_column(ForeignKey("source.id"), index=True)
    name: Mapped[str] = mapped_column(String(100))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    created_by: Mapped[str] = mapped_column(String(64))  # user id, or "cli"
    expires_at: Mapped[datetime | None]
    last_used_at: Mapped[datetime | None]
    revoked_at: Mapped[datetime | None]
    # Set by rotation: the token that replaces this one, which stays valid until
    # its ``expires_at`` (the grace period) so the tool can be updated without a gap.
    replaced_by: Mapped[str | None] = mapped_column(ID)


class Display(Base):
    """A wall screen paired with a code (ADR 0041). Its token never expires until revoked;
    only its SHA-256 is stored, and the last address only as a keyed hash."""

    __tablename__ = "display"
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"), index=True)
    name: Mapped[str] = mapped_column(String(64))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    created_by: Mapped[str] = mapped_column(String(64))  # user id, or "cli"
    last_used_at: Mapped[datetime | None]
    last_ip_key: Mapped[str | None] = mapped_column(String(64))
    revoked_at: Mapped[datetime | None]
    # what the screen shows behind its tiles: "map" (the world map) or "polar" (the site at
    # the centre, attacks by direction and distance); chosen per screen in Settings
    picture: Mapped[str] = mapped_column(String(16), default="map", server_default="map")


class DisplayPairing(Base):
    """A screen waiting to be paired (ADR 0041). Short-lived: deleted once claimed or
    expired. It holds the screen's address in clear only so the admin can recognise it;
    the site is set when an admin confirms."""

    __tablename__ = "display_pairing"
    __table_args__ = (Index("ix_display_pairing_ip", "ip_key", "created_at"),)
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    code_hash: Mapped[str] = mapped_column(String(64), unique=True)
    claim_hash: Mapped[str] = mapped_column(String(64), unique=True)
    ip: Mapped[str] = mapped_column(String(64))
    ip_key: Mapped[str] = mapped_column(String(64))
    user_agent: Mapped[str] = mapped_column(String(200))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    expires_at: Mapped[datetime]
    site_id: Mapped[str | None] = mapped_column(ForeignKey("site.id"))
    name: Mapped[str | None] = mapped_column(String(64))
    approved_by: Mapped[str | None] = mapped_column(String(64))
    approved_at: Mapped[datetime | None]


class SelfSignalCursor(Base):
    """How far the loop that turns audit entries into events about seetact itself has read
    each evidence chain (ADR 0065). The row with an empty chain id marks the first start."""

    __tablename__ = "self_signal_cursor"
    chain_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    seq: Mapped[int] = mapped_column(Integer)


class SignInPlace(Base):
    """A network a person signed in from (ADR 0065): a keyed hash of the IPv4 /24 or the
    IPv6 /56, never the address. Kept 90 days after its last use."""

    __tablename__ = "sign_in_place"
    __table_args__ = (UniqueConstraint("user_id", "place_key"),)
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    user_id: Mapped[str] = mapped_column(String(36), index=True)
    place_key: Mapped[str] = mapped_column(String(64))
    first_seen_at: Mapped[datetime]
    last_seen_at: Mapped[datetime] = mapped_column(index=True)


class LoginAttempt(Base):
    """Persisted login rate limiting; login and client IP are stored only as keyed hashes."""

    __tablename__ = "login_attempt"
    __table_args__ = (
        Index("ix_login_attempt_login", "login_key", "at"),
        Index("ix_login_attempt_ip", "ip_key", "at"),
    )
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    login_key: Mapped[str] = mapped_column(String(64))
    ip_key: Mapped[str] = mapped_column(String(64))
    at: Mapped[datetime] = mapped_column(default=utcnow)
    success: Mapped[bool] = mapped_column(Boolean)


class SystemLogEntry(Base):
    """seetact's own warnings and errors (ADR 0067): an operational log, not evidence.
    Identical records of one batch share a row with a count; IP addresses are redacted
    before they get here."""

    __tablename__ = "system_log"
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    site_id: Mapped[str | None] = mapped_column(String(36), index=True)
    first_at: Mapped[datetime]
    last_at: Mapped[datetime] = mapped_column(index=True)
    level: Mapped[str] = mapped_column(String(10))
    logger: Mapped[str] = mapped_column(String(100))
    event: Mapped[str] = mapped_column(String(200))
    count: Mapped[int] = mapped_column(default=1)
    fields: Mapped[dict[str, Any]] = mapped_column(default=dict)


class Actuator(Base):
    """An actuator created through the API or the UI (ADR 0006, 0072). Actuators in the
    YAML are not stored here. Off until a person enables it; its write credential is in
    ``actuator_credential``, apart from any read credential of the same product."""

    __tablename__ = "actuator"
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"), index=True)
    name: Mapped[str] = mapped_column(String(63), unique=True)
    plugin: Mapped[str] = mapped_column(String(100))
    enabled: Mapped[bool] = mapped_column(default=False)
    dry_run: Mapped[bool] = mapped_column(default=False)
    options: Mapped[dict[str, Any]] = mapped_column(default=dict)  # no secrets
    revision: Mapped[int] = mapped_column(Integer, default=1)
    created_by: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    updated_at: Mapped[datetime | None]


class ActuatorCredential(Base):
    """An actuator's write credential (ADR 0020, 0072), encrypted like a source's: the
    actuator's id and the option are the associated data. Write-only."""

    __tablename__ = "actuator_credential"
    __table_args__ = (UniqueConstraint("actuator_id", "option"),)
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    actuator_id: Mapped[str] = mapped_column(ForeignKey("actuator.id"), index=True)
    option: Mapped[str] = mapped_column(String(64))
    nonce: Mapped[bytes] = mapped_column(LargeBinary(12))
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary)
    changed_at: Mapped[datetime]
    changed_by: Mapped[str] = mapped_column(String(100))


class ActionExecution(Base):
    """An approved proposal carried out by an actuator (ADR 0007, 0072), one per
    proposal: ``queued`` → ``executing`` → ``succeeded`` | ``failed``, then
    ``reverting`` → ``reverted`` | ``undo_failed``; ``held`` by the kill switch or a cap,
    ``expired`` when held past the proposal's time. The target is the proposal's vault
    token; ``external_ref`` is what the system answered (a decision id), never a value."""

    __tablename__ = "action_execution"
    __table_args__ = (Index("ix_action_execution_state", "state", "undo_at"),)
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"), index=True)
    case_id: Mapped[str] = mapped_column(ForeignKey("incident_case.id"), index=True)
    proposal_id: Mapped[str] = mapped_column(ForeignKey("action_proposal.id"), unique=True)
    action: Mapped[str] = mapped_column(String(32))
    scope: Mapped[str] = mapped_column(String(8))  # ip | range | account | host
    actuator: Mapped[str] = mapped_column(String(63))
    target_ref: Mapped[str | None] = mapped_column(String(80))  # a vault token
    duration_s: Mapped[int] = mapped_column(Integer)
    dry_run: Mapped[bool] = mapped_column(default=False)
    state: Mapped[str] = mapped_column(String(12))
    reason: Mapped[str | None] = mapped_column(String(40))  # a snake_case code
    external_ref: Mapped[str | None] = mapped_column(String(200))
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    undo_attempts: Mapped[int] = mapped_column(Integer, default=0)
    requested_by: Mapped[str | None] = mapped_column(String(36))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    started_at: Mapped[datetime | None]
    finished_at: Mapped[datetime | None]
    undo_at: Mapped[datetime | None]
    reverted_at: Mapped[datetime | None]
    reverted_by: Mapped[str | None] = mapped_column(String(36))  # None: at the end of time


class AutonomyEnvelope(Base):
    """What a site lets seetact do on its own for one action (ADR 0048, 0072 point 6),
    set in advance by an admin of the site, who owns what runs inside it. Experimental;
    ``mode`` off by default."""

    __tablename__ = "autonomy_envelope"
    __table_args__ = (UniqueConstraint("site_id", "action"),)
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"), index=True)
    action: Mapped[str] = mapped_column(String(32))
    mode: Mapped[str] = mapped_column(String(8), default="off")  # off | delay | at_once
    observe: Mapped[bool] = mapped_column(default=False)
    delay_s: Mapped[int] = mapped_column(Integer, default=900)
    min_level: Mapped[int] = mapped_column(Integer, default=4)
    duration_s: Mapped[int] = mapped_column(Integer)
    max_per_hour: Mapped[int] = mapped_column(Integer, default=5)
    max_targets_per_day: Mapped[int] = mapped_column(Integer, default=20)
    revision: Mapped[int] = mapped_column(Integer, default=1)
    set_by: Mapped[str] = mapped_column(String(36))
    set_at: Mapped[datetime]


class CaseReport(Base):
    """The report of a case (ADR 0008, 0071): its facts are assembled by code each time
    it is shown, the sections are a person's words (and, later, a model's draft), and
    *Finalise* keeps the facts as they were then. One report per case; it goes with its
    case (retention). Its text may hold personal data, like a note: the audit records
    which sections changed, never their words."""

    __tablename__ = "case_report"
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    case_id: Mapped[str] = mapped_column(ForeignKey("incident_case.id"), unique=True)
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"), index=True)
    state: Mapped[str] = mapped_column(String(8), default="draft")  # draft | final
    revision: Mapped[int] = mapped_column(Integer, default=0)
    sections: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    snapshot: Mapped[dict[str, Any] | None] = mapped_column(JSON)  # the facts when final
    updated_by: Mapped[str | None] = mapped_column(String(36))
    updated_at: Mapped[datetime] = mapped_column(default=utcnow)
    finalised_by: Mapped[str | None] = mapped_column(String(36))
    finalised_at: Mapped[datetime | None]
    # the AI draft (role reporting): its call, and the sections a model wrote that no
    # person has edited since
    ai_id: Mapped[str | None] = mapped_column(String(36))
    ai_sections: Mapped[list[str] | None] = mapped_column(JSON)


class CaseVerification(Base):
    """Whether a problem is still there (ADR 0071, point 5): after an action ran, after a
    fix a person declared, or when a person scheduled a look. Due at ``due_at``; then
    the code reads the evidence and says ``still_present``, ``fixed`` (no activity while
    the sources were alive) or ``cannot_confirm``. ``checks`` holds counts and rule ids,
    never an address; the person's words of a fix are a case note (``note_id``)."""

    __tablename__ = "case_verification"
    __table_args__ = (Index("ix_case_verification_state_due", "state", "due_at"),)
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    case_id: Mapped[str] = mapped_column(ForeignKey("incident_case.id"), index=True)
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"), index=True)
    kind: Mapped[str] = mapped_column(String(10))  # action | fix | scheduled
    execution_id: Mapped[str | None] = mapped_column(String(36))
    target_ref: Mapped[str | None] = mapped_column(String(80))  # a vault token
    fix_kind: Mapped[str | None] = mapped_column(String(24))
    note_id: Mapped[str | None] = mapped_column(String(36))
    window_start: Mapped[datetime]
    due_at: Mapped[datetime]
    state: Mapped[str] = mapped_column(String(10), default="pending")  # pending | done
    verdict: Mapped[str | None] = mapped_column(String(16))
    verdict_by: Mapped[str | None] = mapped_column(String(8))  # evidence | model
    checks: Mapped[dict[str, Any]] = mapped_column(default=dict)
    response_task_id: Mapped[str | None] = mapped_column(String(36))
    ai_id: Mapped[str | None] = mapped_column(String(36))  # the role verify's summary
    created_by: Mapped[str | None] = mapped_column(String(36))  # None: seetact
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    done_at: Mapped[datetime | None]
