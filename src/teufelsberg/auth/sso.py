# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The single sign-on provider (ADR 0063): from the configuration file, read-only, or set
from Settings, Access. The client secret is sealed under a key derived from the vault key
and never read back; every change is audited with field names only.

Also here: the roles a person's provider groups give (ADR 0062), and the short-lived
sign-in state kept in a sealed cookie between the redirect and the provider's answer.
"""

from __future__ import annotations

import json
import secrets
import time
from datetime import UTC, datetime
from typing import Any, Literal

import httpx2 as httpx
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pydantic import SecretStr, ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from teufelsberg.auth.oidc import Client, b64url, unb64url
from teufelsberg.config import OidcSettings, Settings
from teufelsberg.db.models import SsoProvider
from teufelsberg.evidence.chain import GLOBAL_CHAIN
from teufelsberg.evidence.writer import EvidenceWriter
from teufelsberg.vault import Vault

ROW = "oidc"
SECRET_INFO = b"teufelsberg sso secret v1"
STATE_INFO = b"teufelsberg sso state v1"
STATE_SECONDS = 600
RANK = {"viewer": 1, "analyst": 2, "admin": 3}
KEEP = object()  # leave the stored client secret as it is

Origin = Literal["config", "runtime"]


class SsoError(ValueError):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


def _aead(vault: Vault, info: bytes) -> AESGCM:
    return AESGCM(vault.derive(info))


def seal_secret(vault: Vault, value: str) -> tuple[bytes, bytes]:
    nonce = secrets.token_bytes(12)
    return nonce, _aead(vault, SECRET_INFO).encrypt(nonce, value.encode(), ROW.encode())


def unseal_secret(vault: Vault, row: SsoProvider) -> str | None:
    if row.secret_nonce is None or row.secret_ciphertext is None:
        return None
    try:
        plain = _aead(vault, SECRET_INFO).decrypt(
            row.secret_nonce, row.secret_ciphertext, ROW.encode()
        )
    except InvalidTag:
        return None
    return plain.decode()


def seal_state(vault: Vault, state: dict[str, Any]) -> str:
    """The sign-in state as an opaque cookie value: sealed, so it can be neither read
    nor forged, and dated, so it lasts ten minutes."""
    nonce = secrets.token_bytes(12)
    body = json.dumps({**state, "at": int(time.time())}).encode()
    sealed = _aead(vault, STATE_INFO).encrypt(nonce, body, b"sso-state")
    return b64url(nonce + sealed)


def open_state(vault: Vault, value: str) -> dict[str, Any] | None:
    try:
        raw = unb64url(value)
        plain = _aead(vault, STATE_INFO).decrypt(raw[:12], raw[12:], b"sso-state")
        state = json.loads(plain)
    except (ValueError, InvalidTag):
        return None
    if not isinstance(state, dict) or time.time() - int(state.get("at", 0)) > STATE_SECONDS:
        return None
    return state


def roles_from_groups(
    settings: OidcSettings, groups: object, sites: list[str]
) -> tuple[str | None, dict[str, str]]:
    """The highest role the groups give on every site, and per named site."""
    names = {str(g) for g in groups} if isinstance(groups, list) else set()
    everywhere: str | None = None
    per_site: dict[str, str] = {}
    for rule in settings.group_roles:
        if rule.group not in names:
            continue
        if rule.site is None:
            if everywhere is None or RANK[rule.role] > RANK[everywhere]:
                everywhere = rule.role
        elif rule.site in sites:
            had = per_site.get(rule.site)
            if had is None or RANK[rule.role] > RANK[had]:
                per_site[rule.site] = rule.role
    return everywhere, per_site


class SsoStore:
    def __init__(
        self,
        sessionmaker: async_sessionmaker[AsyncSession],
        settings: Settings,
        writer: EvidenceWriter,
    ) -> None:
        self._sessionmaker = sessionmaker
        self._settings = settings
        self._writer = writer
        self._runtime: OidcSettings | None = None
        self._revision = 0
        self._has_secret = False
        self._client: Client | None = None
        self.transport: httpx.AsyncBaseTransport | None = None  # tests: a fake provider

    @property
    def origin(self) -> Origin | None:
        if self._settings.auth.oidc is not None:
            return "config"
        return "runtime" if self._runtime is not None else None

    def current(self) -> OidcSettings | None:
        return self._settings.auth.oidc or self._runtime

    async def load(self) -> None:
        async with self._sessionmaker() as s:
            row = await s.get(SsoProvider, ROW)
        self._install(row)

    def _install(self, row: SsoProvider | None) -> None:
        self._client = None
        if row is None:
            self._runtime, self._revision, self._has_secret = None, 0, False
            return
        secret = unseal_secret(self._writer.vault, row)
        data = dict(row.config)
        if secret is not None:
            data["client_secret"] = SecretStr(secret)
        try:
            self._runtime = OidcSettings.model_validate(data)
        except ValidationError:
            self._runtime = None
        self._revision, self._has_secret = row.revision, secret is not None

    def client(self) -> Client | None:
        cfg = self.current()
        if cfg is None:
            return None
        if self._client is None:
            secret = cfg.client_secret.get_secret_value() if cfg.client_secret else None
            self._client = Client(cfg.issuer, cfg.client_id, secret, self.transport)
        return self._client

    def view(self) -> dict[str, Any]:
        cfg = self.current()
        if cfg is None:
            return {"origin": None, "revision": self._revision}
        data = cfg.model_dump(mode="json", exclude={"client_secret"})
        return {
            **data,
            "origin": self.origin,
            "revision": self._revision,
            "has_client_secret": cfg.client_secret is not None,
        }

    async def save(
        self, data: dict[str, Any], secret: object, revision: int, actor: str
    ) -> dict[str, Any]:
        """Replace the provider set from Settings; ``secret`` is a new client secret, None
        to drop it, or ``KEEP``."""
        if self._settings.auth.oidc is not None:
            raise SsoError(409, "single sign-on is set in the configuration file; change it there")
        if revision != self._revision:
            raise SsoError(409, "the settings changed since you read them; reload and retry")
        clean = {k: v for k, v in data.items() if k != "client_secret"}
        try:
            spec = OidcSettings.model_validate(clean)
        except ValidationError as exc:
            raise SsoError(422, "; ".join(e["msg"] for e in exc.errors())) from None
        now = datetime.now(UTC)
        async with self._sessionmaker.begin() as s:
            row = await s.get(SsoProvider, ROW)
            before = dict(row.config) if row is not None else {}
            if row is None:
                row = SsoProvider(id=ROW, config={}, revision=0, updated_at=now, updated_by=actor)
                s.add(row)
            row.config = spec.model_dump(mode="json", exclude={"client_secret"})
            if secret is None:
                row.secret_nonce = row.secret_ciphertext = None
            elif secret is not KEEP:
                row.secret_nonce, row.secret_ciphertext = seal_secret(
                    self._writer.vault, str(secret)
                )
            row.revision += 1
            row.updated_at, row.updated_by = now, actor
            await s.flush()
            changed = sorted(
                k for k in set(before) | set(row.config) if before.get(k) != row.config.get(k)
            )
            if secret is not KEEP:
                changed.append("client_secret")
            self._install(row)
        await self._audit(actor, "sso.changed", {"fields": changed})
        return self.view()

    async def delete(self, revision: int, actor: str) -> None:
        if self._settings.auth.oidc is not None:
            raise SsoError(409, "single sign-on is set in the configuration file; change it there")
        if revision != self._revision:
            raise SsoError(409, "the settings changed since you read them; reload and retry")
        async with self._sessionmaker.begin() as s:
            row = await s.get(SsoProvider, ROW)
            if row is not None:
                await s.delete(row)
        self._install(None)
        await self._audit(actor, "sso.removed", {})

    async def _audit(self, actor: str, action: str, details: dict[str, Any]) -> None:
        await self._writer.append_audit(
            chain_id=GLOBAL_CHAIN,
            site_id=None,
            actor_type="user",
            actor_id=actor,
            action=action,
            subject="sso",
            details=details,
        )


async def reencrypt(session: AsyncSession, old: Vault, new: Vault) -> int:
    """Vault key rotation: the client secret sealed again under the new key."""
    n = 0
    for row in (await session.scalars(select(SsoProvider))).all():
        secret = unseal_secret(old, row)
        if secret is not None:
            row.secret_nonce, row.secret_ciphertext = seal_secret(new, secret)
            n += 1
    return n
