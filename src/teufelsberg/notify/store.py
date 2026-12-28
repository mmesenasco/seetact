# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Notification channels created from the API and the UI (ADR 0045).

Channels in the YAML stay there and are read-only here; a runtime channel is a row of
``notification_channel`` and its secrets are rows of ``channel_credential``:

- **Secrets** (the Teams or Slack URL, the webhook's HMAC key, the SMTP password) are
  sealed with AES-GCM under a key derived from the vault key for this purpose only,
  bound to their channel and field. They are never returned; the API reports whether
  each is set, when and by whom.
- **The same checks as the YAML:** a channel is validated as a ``NotificationSettings``
  whose secret files are ``@stored`` (as for runtime sources, ADR 0020), plus the
  checks on the secrets themselves. Teams and Slack URLs must point to the services'
  own hosts.
- **No restart:** ``channels`` is the dictionary the outbox, the notifier and the
  digest already read, updated in place. Rows queued for a channel that is deleted
  fail as ``channel_removed`` (ADR 0028), never silently.
"""

from __future__ import annotations

import secrets as pysecrets
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

import structlog
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from teufelsberg.config import (
    CHANGE_KINDS,
    ChangeKind,
    NotificationSettings,
    Settings,
    check_channel_url,
)
from teufelsberg.db.models import ChannelCredential, NotificationChannel
from teufelsberg.i18n import _
from teufelsberg.notify.channels import Channel
from teufelsberg.vault import Vault

log = structlog.get_logger("teufelsberg.notify")

STORED = Path("@stored")
INFO = b"teufelsberg channel credential v1"
MAX_SECRET = 2048
MIN_HMAC_KEY = 16
RuntimeKind = Literal["webhook", "teams", "slack", "email"]
KINDS: tuple[str, ...] = ("webhook", "teams", "slack", "email")
# Where a Teams or Slack URL may point: the services' own hosts (ADR 0045). A URL is a
# bearer secret; an admin token must not turn seetact into a client of any address.
TEAMS_HOSTS = (".webhook.office.com", ".logic.azure.com", ".api.powerplatform.com")
SLACK_HOSTS = ("hooks.slack.com",)


class ChannelError(ValueError):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


class SmtpSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")
    host: str
    port: int = 587
    security: Literal["starttls", "tls", "none"] = "starttls"
    username: str | None = None
    sender: str
    timeout_s: int = 20


class ChannelSpec(BaseModel):
    """A runtime channel's settings, without its secrets."""

    model_config = ConfigDict(extra="forbid")
    kind: RuntimeKind
    sites: list[str] = Field(default_factory=list)
    changes: list[ChangeKind] = Field(default_factory=lambda: list(CHANGE_KINDS))
    min_level: int = 1
    include_personal_data: bool = False
    digest: bool = False
    url: str | None = None  # webhook only: not a secret, the HMAC key is
    allow_http: bool = False
    to: list[str] = Field(default_factory=list)
    smtp: SmtpSpec | None = None
    timeout_s: int = 10


def secret_fields(spec: ChannelSpec) -> tuple[str, ...]:
    """The secrets a channel of this shape needs."""
    if spec.kind == "webhook":
        return ("secret",)
    if spec.kind in ("teams", "slack"):
        return ("url",)
    if spec.smtp is not None and spec.smtp.username is not None:
        return ("smtp_password",)
    return ()


def _messages(exc: ValidationError) -> str:
    parts = []
    for e in exc.errors():
        where = ".".join(str(p) for p in e["loc"])
        msg = e["msg"].removeprefix("Value error, ")
        parts.append(f"{where}: {msg}" if where else msg)
    return "; ".join(parts)


def as_settings(name: str, spec: ChannelSpec) -> NotificationSettings:
    """The YAML model of this channel, with its secret files ``@stored``: the same
    checks as a channel in the configuration file."""
    data: dict[str, Any] = spec.model_dump(exclude_none=True)
    data["name"] = name
    if spec.kind == "webhook":
        data["secret_file"] = STORED
    elif spec.kind in ("teams", "slack"):
        data["url_file"] = STORED
    elif spec.smtp is not None and spec.smtp.username is not None:
        data["smtp"]["password_file"] = STORED
    try:
        return NotificationSettings.model_validate(data)
    except ValidationError as exc:
        raise ChannelError(422, _messages(exc)) from None


def check_secret(kind: str, field: str, value: object) -> str:
    """A secret's own checks; the value is never echoed in an error."""
    if not isinstance(value, str) or not value.strip():
        raise ChannelError(422, f"{field}: a non-empty text")
    value = value.strip()
    if len(value.encode("utf-8")) > MAX_SECRET:
        raise ChannelError(422, f"{field}: at most {MAX_SECRET} bytes")
    if field == "url":
        try:
            check_channel_url(value, allow_http=False)
        except ValueError as exc:
            raise ChannelError(422, f"url: {exc}") from None
        host = (urlsplit(value).hostname or "").lower()
        allowed = TEAMS_HOSTS if kind == "teams" else SLACK_HOSTS
        if not any(host == a.lstrip(".") or host.endswith(a) for a in allowed):
            hosts = ", ".join(a.lstrip(".") for a in allowed)
            raise ChannelError(422, f"url: a {kind} URL must point to {hosts}")
    if field == "secret" and len(value) < MIN_HMAC_KEY:
        raise ChannelError(422, f"secret: the HMAC key needs at least {MIN_HMAC_KEY} characters")
    return value


def _aead(vault: Vault) -> AESGCM:
    return AESGCM(vault.derive(INFO))


def _aad(channel_id: str, field: str) -> bytes:
    return f"{channel_id}\x1f{field}".encode()


def seal(vault: Vault, channel_id: str, field: str, value: str) -> tuple[bytes, bytes]:
    nonce = pysecrets.token_bytes(12)
    return nonce, _aead(vault).encrypt(nonce, value.encode("utf-8"), _aad(channel_id, field))


def unseal(vault: Vault, row: ChannelCredential) -> str | None:
    try:
        plain = _aead(vault).decrypt(row.nonce, row.ciphertext, _aad(row.channel_id, row.field))
    except InvalidTag:  # another key, or a row moved by hand
        return None
    return plain.decode("utf-8")


async def reencrypt(session: AsyncSession, old: Vault, new: Vault) -> int:
    """With the vault key rotation (same transaction): every channel secret under the
    new key. One that the old key cannot open is left as it is."""
    n = 0
    for row in await session.scalars(select(ChannelCredential)):
        value = unseal(old, row)
        if value is None:
            continue
        row.nonce, row.ciphertext = seal(new, row.channel_id, row.field, value)
        n += 1
    return n


@dataclass
class Stored:
    id: str
    name: str
    spec: ChannelSpec
    revision: int
    created_at: datetime
    created_by: str
    updated_at: datetime
    updated_by: str
    secrets: dict[str, tuple[datetime, str]]  # field -> (changed_at, changed_by)
    usable: bool  # every secret it needs is set and can be opened


class ChannelStore:
    def __init__(
        self,
        sessionmaker: async_sessionmaker[AsyncSession],
        vault: Vault,
        settings: Settings,
        channels: dict[str, Channel],
    ) -> None:
        self.sessionmaker = sessionmaker
        self.vault = vault
        self.settings = settings
        self.channels = channels  # shared with the outbox, the notifier and the digest
        self.config_names = {n.name for n in settings.notifications}
        self.stored: dict[str, Stored] = {}
        self.shadowed: list[str] = []  # runtime channels a YAML channel of that name hides

    # --- loading --------------------------------------------------------------------

    async def load(self) -> None:
        async with self.sessionmaker() as s:
            rows = (await s.scalars(select(NotificationChannel))).all()
            creds = (await s.scalars(select(ChannelCredential))).all()
        by_channel: dict[str, list[ChannelCredential]] = {}
        for c in creds:
            by_channel.setdefault(c.channel_id, []).append(c)
        self.stored, self.shadowed = {}, []
        for row in rows:
            if row.name in self.config_names:
                self.shadowed.append(row.name)
                log.warning("notification_channel_shadowed", channel=row.name)
                continue
            self._install(row, by_channel.get(row.id, []))

    def _install(self, row: NotificationChannel, creds: list[ChannelCredential]) -> None:
        try:
            spec = ChannelSpec.model_validate({"kind": row.kind, **row.config})
            settings = as_settings(row.name, spec)
        except (ValidationError, ChannelError):
            log.error("notification_channel_invalid", channel=row.name)
            self.channels.pop(row.name, None)
            return
        values = {c.field: unseal(self.vault, c) for c in creds}
        needed = secret_fields(spec)
        usable = all(values.get(f) for f in needed)
        self.stored[row.name] = Stored(
            id=row.id,
            name=row.name,
            spec=spec,
            revision=row.revision,
            created_at=row.created_at,
            created_by=row.created_by,
            updated_at=row.updated_at,
            updated_by=row.updated_by,
            secrets={c.field: (c.changed_at, c.changed_by) for c in creds},
            usable=usable,
        )
        if not usable:
            # A secret that cannot be opened (the vault key was lost): the channel is
            # listed as not usable, and rows queued for it fail as channel_removed
            # (ADR 0028), visible in the status, until its secrets are entered again.
            self.channels.pop(row.name, None)
            log.error("notification_channel_secret_missing", channel=row.name)
            return
        hmac_key = values.get("secret")
        self.channels[row.name] = Channel(
            settings,
            url=values.get("url") if spec.kind in ("teams", "slack") else spec.url,
            secret=hmac_key.encode() if hmac_key else None,
            smtp_password=values.get("smtp_password"),
        )

    async def _reload(self, name: str) -> None:
        async with self.sessionmaker() as s:
            row = await s.scalar(
                select(NotificationChannel).where(NotificationChannel.name == name)
            )
            creds = (
                []
                if row is None
                else (
                    await s.scalars(
                        select(ChannelCredential).where(ChannelCredential.channel_id == row.id)
                    )
                ).all()
            )
        if row is None:
            self.stored.pop(name, None)
            self.channels.pop(name, None)
            return
        self._install(row, list(creds))

    # --- checks shared by create and update ------------------------------------------

    def _check_sites(self, spec: ChannelSpec) -> None:
        known = {s.name for s in self.settings.sites}
        unknown = sorted(set(spec.sites) - known)
        if unknown:
            raise ChannelError(422, f"sites: no such site: {', '.join(unknown)}")

    def _check(self, name: str, spec: ChannelSpec) -> None:
        as_settings(name, spec)
        self._check_sites(spec)

    @staticmethod
    def _secrets(spec: ChannelSpec, given: dict[str, Any]) -> dict[str, str]:
        allowed = secret_fields(spec)
        extra = sorted(set(given) - set(allowed))
        if extra:
            raise ChannelError(
                422, f"credentials: a {spec.kind} channel takes no {', '.join(extra)}"
            )
        return {f: check_secret(spec.kind, f, v) for f, v in given.items()}

    def _get(self, name: str) -> Stored:
        if name in self.config_names:
            raise ChannelError(409, f"{name}: set in the configuration file")
        found = self.stored.get(name)
        if found is None:
            raise ChannelError(404, f"{name}: no such notification channel")
        return found

    # --- changes ---------------------------------------------------------------------

    async def create(
        self, name: str, spec: ChannelSpec, credentials: dict[str, Any], actor: str
    ) -> dict[str, Any]:
        """Store a new channel and its secrets; returns the audit details."""
        if name in self.config_names or name in self.stored:
            raise ChannelError(409, f"{name}: a notification channel with this name exists")
        self._check(name, spec)
        values = self._secrets(spec, credentials)
        missing = [f for f in secret_fields(spec) if f not in values]
        if missing:
            raise ChannelError(422, f"credentials: {', '.join(missing)} is needed")
        now = datetime.now(UTC)
        async with self.sessionmaker.begin() as s:
            if await s.scalar(
                select(NotificationChannel.id).where(NotificationChannel.name == name)
            ):
                raise ChannelError(409, f"{name}: a notification channel with this name exists")
            row = NotificationChannel(
                name=name,
                kind=spec.kind,
                config=spec.model_dump(exclude={"kind"}),
                revision=1,
                created_at=now,
                created_by=actor[:100],
                updated_at=now,
                updated_by=actor[:100],
            )
            s.add(row)
            await s.flush()
            for field, value in values.items():
                nonce, ciphertext = seal(self.vault, row.id, field, value)
                s.add(
                    ChannelCredential(
                        channel_id=row.id,
                        field=field,
                        nonce=nonce,
                        ciphertext=ciphertext,
                        changed_at=now,
                        changed_by=actor[:100],
                    )
                )
        await self._reload(name)
        return {"name": name, "kind": spec.kind, "credentials": sorted(values)}

    async def update(
        self,
        name: str,
        changes: dict[str, Any],
        credentials: dict[str, Any],
        revision: int,
        actor: str,
    ) -> dict[str, Any] | None:
        """Change a channel's settings and, optionally, its secrets; returns the audit
        details (field names, never values), or None when nothing changed."""
        current = self._get(name)
        if "kind" in changes and changes["kind"] != current.spec.kind:
            raise ChannelError(422, "kind: cannot be changed; create a new channel")
        merged = {**current.spec.model_dump(), **changes}
        try:
            spec = ChannelSpec.model_validate(merged)
        except ValidationError as exc:
            raise ChannelError(422, _messages(exc)) from None
        self._check(name, spec)
        values = self._secrets(spec, credentials)
        needed = secret_fields(spec)
        missing = [f for f in needed if f not in values and f not in current.secrets]
        if missing:
            raise ChannelError(422, f"credentials: {', '.join(missing)} is needed")
        before, after = current.spec.model_dump(), spec.model_dump()
        fields = sorted(k for k in after if before.get(k) != after.get(k))
        dropped = sorted(set(current.secrets) - set(needed))
        if not fields and not values and not dropped:
            return None
        now = datetime.now(UTC)
        async with self.sessionmaker.begin() as s:
            row = await s.get(NotificationChannel, current.id)
            if row is None:
                raise ChannelError(404, f"{name}: no such notification channel")
            if row.revision != revision:
                raise ChannelError(
                    409, _("The channel was changed meanwhile; reload and try again.")
                )
            row.config = spec.model_dump(exclude={"kind"})
            row.revision += 1
            row.updated_at, row.updated_by = now, actor[:100]
            await self._write_secrets(s, row.id, values, actor, now)
            if dropped:
                await s.execute(
                    delete(ChannelCredential).where(
                        ChannelCredential.channel_id == row.id,
                        ChannelCredential.field.in_(dropped),
                    )
                )
        await self._reload(name)
        return {"name": name, "fields": fields, "credentials": sorted(values), "cleared": dropped}

    async def _write_secrets(
        self, s: AsyncSession, channel_id: str, values: dict[str, str], actor: str, now: datetime
    ) -> None:
        for field, value in values.items():
            nonce, ciphertext = seal(self.vault, channel_id, field, value)
            row = await s.scalar(
                select(ChannelCredential).where(
                    ChannelCredential.channel_id == channel_id, ChannelCredential.field == field
                )
            )
            if row is None:
                s.add(
                    ChannelCredential(
                        channel_id=channel_id,
                        field=field,
                        nonce=nonce,
                        ciphertext=ciphertext,
                        changed_at=now,
                        changed_by=actor[:100],
                    )
                )
            else:
                row.nonce, row.ciphertext = nonce, ciphertext
                row.changed_at, row.changed_by = now, actor[:100]

    async def delete(self, name: str, revision: int, actor: str) -> dict[str, Any]:
        current = self._get(name)
        async with self.sessionmaker.begin() as s:
            row = await s.get(NotificationChannel, current.id)
            if row is None:
                raise ChannelError(404, f"{name}: no such notification channel")
            if row.revision != revision:
                raise ChannelError(
                    409, _("The channel was changed meanwhile; reload and try again.")
                )
            await s.execute(delete(ChannelCredential).where(ChannelCredential.channel_id == row.id))
            await s.delete(row)
        self.stored.pop(name, None)
        self.channels.pop(name, None)
        return {"name": name, "kind": current.spec.kind}

    # --- views -----------------------------------------------------------------------

    def public(self) -> list[dict[str, Any]]:
        """Every channel, YAML and runtime, without a single secret."""
        out: list[dict[str, Any]] = []
        for n in self.settings.notifications:
            out.append(
                {
                    "name": n.name,
                    "origin": "config",
                    "kind": n.kind,
                    "sites": list(n.sites),
                    "changes": list(n.changes),
                    "min_level": n.min_level,
                    "include_personal_data": n.include_personal_data,
                    "digest": n.digest,
                    "to": list(n.to),
                    "usable": n.name in self.channels,
                }
            )
        for st in sorted(self.stored.values(), key=lambda x: x.name):
            spec = st.spec
            out.append(
                {
                    "name": st.name,
                    "origin": "runtime",
                    "kind": spec.kind,
                    "sites": list(spec.sites),
                    "changes": list(spec.changes),
                    "min_level": spec.min_level,
                    "include_personal_data": spec.include_personal_data,
                    "digest": spec.digest,
                    "to": list(spec.to),
                    "url": spec.url,  # webhook only; Teams and Slack URLs are secrets
                    "allow_http": spec.allow_http,
                    "smtp": spec.smtp.model_dump() if spec.smtp else None,
                    "timeout_s": spec.timeout_s,
                    "usable": st.usable,
                    "revision": st.revision,
                    "updated_at": st.updated_at.isoformat(),
                    "updated_by": st.updated_by,
                    "credentials": {
                        f: {
                            "set": f in st.secrets,
                            "changed_at": st.secrets[f][0].isoformat() if f in st.secrets else None,
                            "changed_by": st.secrets[f][1] if f in st.secrets else None,
                        }
                        for f in secret_fields(spec)
                    },
                }
            )
        return out

    def one(self, name: str) -> dict[str, Any]:
        for c in self.public():
            if c["name"] == name:
                return c
        raise ChannelError(404, f"{name}: no such notification channel")
