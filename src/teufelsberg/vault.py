# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Personal-data vault (ADR 0012).

Evidence rows never contain personal data in clear; they hold ``pd:<token>``
references. Tokens are random and reused for the same value while it is
retained, so patterns stay visible. Erasure nulls the value: every evidence
row referencing the token becomes anonymous without being modified.

Values are sealed at rest (ADR 0068): AES-GCM with a key derived from the vault key,
bound to their row (token and kind), so a database file, a dump or a backup holds no
address, name or account in clear. The HMAC lookup index finds a value without opening
it, and protects low-entropy values such as IPv4 addresses against brute force.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Literal

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from teufelsberg.db.models import PersonalData, VaultMeta

if TYPE_CHECKING:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

TOKEN_PREFIX = "pd:"  # noqa: S105 - reference prefix, not a secret
SEAL_INFO = b"teufelsberg/vault-values/1"
SEAL_BATCH = 500
# note: free text written by a person; account: an identity a source named (ADR 0034)
Kind = Literal["ip", "username", "hostname", "note", "account"]


@dataclass(frozen=True, slots=True)
class PII:
    """Marks a value as personal data; the evidence writer replaces it with a vault token."""

    kind: Kind
    value: str


def _normalize(kind: str, value: str) -> str:
    if kind == "ip":
        try:
            return ipaddress.ip_address(value.strip()).compressed
        except ValueError:
            return value.strip()
    if kind == "hostname":
        return value.strip().lower().rstrip(".")
    return value


class VaultLocked(RuntimeError):
    """The key is split (ADR 0069) and its second share has not arrived."""


class Vault:
    def __init__(
        self,
        key: bytes | None,
        generated: Path | None = None,
        *,
        recovered: bool = False,
        own_share: str | None = None,
    ) -> None:
        if key is not None and len(key) < 32:
            raise ValueError("vault key must be at least 32 bytes")
        self._secret = key
        # opened with the recovery share (ADR 0069): audited at start
        self.recovered = recovered
        # share A of a split key, while the vault waits for a second share (ADR 0069)
        self.own_share = own_share
        self._aead: AESGCM | None = None
        # where the key was written, when it was made at this start (no key configured)
        self.generated = generated

    @property
    def locked(self) -> bool:
        return self._secret is None

    @property
    def _key(self) -> bytes:
        if self._secret is None:
            raise VaultLocked("the vault key is split and its second share has not arrived")
        return self._secret

    def unlock(self, second_share: str) -> None:
        """Open a locked vault with a second share of its key (ADR 0069); once. Raises
        ``ShareError`` when the shares do not belong together."""
        from teufelsberg.shares import ShareError, combine, decode

        if self._secret is not None:
            raise RuntimeError("the vault is already open")
        if self.own_share is None:
            raise ShareError("this vault has no share of its own")
        own, check = decode(self.own_share)
        other, other_check = decode(second_share)
        if other_check != check:
            raise ShareError("the shares do not belong together: they come from different keys")
        self._secret = combine([own, other], check=check)
        self.own_share = None

    def key_check(self) -> str:
        """A value that identifies the key without revealing it (stored in ``vault_meta``)."""
        return self.keyed_hash("teufelsberg", "vault-key-check")

    def derive(self, info: bytes) -> bytes:
        """A 32-byte key for one purpose, derived with HKDF (ADR 0020); never stored."""
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF

        return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(self._key)

    def keyed_hash(self, *parts: str) -> str:
        """HMAC-SHA256 over the parts; also used for rate-limit keys that must not hold PII."""
        msg = "\x1f".join(parts).encode("utf-8")
        return hmac.new(self._key, msg, hashlib.sha256).hexdigest()

    def _cipher(self) -> AESGCM:
        if self._aead is None:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM

            self._aead = AESGCM(self.derive(SEAL_INFO))
        return self._aead

    @staticmethod
    def _aad(token: str, kind: str) -> bytes:
        return f"{token}\x1f{kind}".encode()

    def seal(self, token: str, kind: str, value: str) -> str:
        """A value as stored: nonce and ciphertext, bound to its token and kind."""
        nonce = secrets.token_bytes(12)
        sealed = self._cipher().encrypt(nonce, value.encode("utf-8"), self._aad(token, kind))
        return base64.b64encode(nonce + sealed).decode("ascii")

    def value_of(self, row: PersonalData) -> str | None:
        """The clear value of a vault row; None when erased or not openable with this key
        (sealed with a lost key, or moved from another row)."""
        if row.value is None:
            return None
        if not row.sealed:
            return row.value  # written before ADR 0068; sealed at the next start
        from cryptography.exceptions import InvalidTag

        try:
            blob = base64.b64decode(row.value, validate=True)
            clear = self._cipher().decrypt(blob[:12], blob[12:], self._aad(row.token, row.kind))
        except (InvalidTag, ValueError):
            return None
        return clear.decode("utf-8")

    async def tokenize(
        self, session: AsyncSession, site_id: str | None, kind: Kind, value: str
    ) -> str:
        norm = _normalize(kind, value)
        lookup = self.keyed_hash(site_id or "-", kind, norm)
        now = datetime.now(UTC)
        existing = (
            await session.execute(select(PersonalData).where(PersonalData.lookup_hash == lookup))
        ).scalar_one_or_none()
        if existing is not None and existing.value is not None:
            existing.last_seen_at = now
            return TOKEN_PREFIX + existing.token
        token = secrets.token_hex(16)
        session.add(
            PersonalData(
                token=token,
                site_id=site_id,
                kind=kind,
                value=self.seal(token, kind, norm),
                sealed=True,
                lookup_hash=lookup,
                first_seen_at=now,
                last_seen_at=now,
            )
        )
        await session.flush()
        return TOKEN_PREFIX + token

    @staticmethod
    def _strip(ref: str) -> str:
        return ref[len(TOKEN_PREFIX) :] if ref.startswith(TOKEN_PREFIX) else ref

    async def resolve(self, session: AsyncSession, ref: str) -> str | None:
        row = await session.get(PersonalData, self._strip(ref))
        return None if row is None else self.value_of(row)

    async def erase(self, session: AsyncSession, ref: str) -> None:
        row = await session.get(PersonalData, self._strip(ref))
        if row is not None and row.erased_at is None:
            row.value = None
            row.lookup_hash = None
            row.erased_at = datetime.now(UTC)


class VaultKeyMismatch(RuntimeError):
    pass


class VaultKeyMissing(VaultKeyMismatch):
    """No key configured, so one was made now, but the database already has a key."""


async def check_key(sessionmaker: async_sessionmaker[AsyncSession], vault: Vault) -> None:
    """Record the key's check value on first use; refuse a different key afterwards."""
    async with sessionmaker.begin() as s:
        meta = await s.get(VaultMeta, 1)
        if meta is None:
            s.add(VaultMeta(id=1, key_check=vault.key_check()))
            return
        if vault.generated is not None:
            # A key made just now can never match: the configured key did not arrive (a
            # renamed variable, a missing secret). Remove it, so it does not hide the right
            # one at the next start, and say what to check.
            vault.generated.unlink(missing_ok=True)
            raise VaultKeyMissing(
                "no vault key configured, but this database already has one: check "
                "SEETACT_SECRETS__VAULT_KEY_FILE (or secrets.vault_key_file) and that the "
                "secret reaches the container"
            )
        if not hmac.compare_digest(meta.key_check, vault.key_check()):
            raise VaultKeyMismatch(
                "the vault key does not match this database: restore the key that belongs "
                "to it (after `seetact vault rotate-key`, the new one)"
            )


async def rotate(session: AsyncSession, old: Vault, new: Vault) -> int:
    """Recompute the lookup index of live values with the new key and seal them again
    with it; tokens never change.

    The caller holds the instance lock (no server running) and commits; returns the
    number of values re-indexed. Erased values have nothing to recompute.
    """
    meta = await session.get(VaultMeta, 1)
    if meta is None or not hmac.compare_digest(meta.key_check, old.key_check()):
        raise VaultKeyMismatch("the current vault key does not match this database")
    rows = (
        await session.scalars(select(PersonalData).where(PersonalData.value.is_not(None)))
    ).all()
    n = 0
    for row in rows:
        clear = old.value_of(row)
        if clear is None:  # not openable with the key in use: nothing to carry over
            continue
        row.lookup_hash = new.keyed_hash(row.site_id or "-", row.kind, clear)
        row.value = new.seal(row.token, row.kind, clear)
        row.sealed = True
        n += 1
    meta.key_check = new.key_check()
    meta.rotated_at = datetime.now(UTC)
    return n


async def adopt(session: AsyncSession, vault: Vault) -> tuple[int, int]:
    """Re-index the vault with the key in use when the old key is lost.

    Values sealed with the lost key cannot be opened any more (ADR 0068): they are
    erased like an expired value, and their tokens and the evidence do not change.
    Returns the values re-indexed and the values erased.
    """
    rows = (
        await session.scalars(select(PersonalData).where(PersonalData.value.is_not(None)))
    ).all()
    now = datetime.now(UTC)
    reindexed = erased = 0
    for row in rows:
        clear = vault.value_of(row)
        if clear is None:
            row.value = None
            row.sealed = False
            row.lookup_hash = None
            row.erased_at = now
            erased += 1
            continue
        row.lookup_hash = vault.keyed_hash(row.site_id or "-", row.kind, clear)
        row.value = vault.seal(row.token, row.kind, clear)
        row.sealed = True
        reindexed += 1
    meta = await session.get(VaultMeta, 1)
    if meta is None:
        session.add(VaultMeta(id=1, key_check=vault.key_check(), rotated_at=now))
    else:
        meta.key_check = vault.key_check()
        meta.rotated_at = now
    return reindexed, erased


async def seal_clear_values(sessionmaker: async_sessionmaker[AsyncSession], vault: Vault) -> int:
    """Seal the values written in clear before ADR 0068, in batches; the number sealed.
    Run at start, after the key check."""
    total = 0
    while True:
        async with sessionmaker.begin() as s:
            rows = (
                await s.scalars(
                    select(PersonalData)
                    .where(PersonalData.value.is_not(None), PersonalData.sealed.is_(False))
                    .limit(SEAL_BATCH)
                )
            ).all()
            for row in rows:
                assert row.value is not None
                row.value = vault.seal(row.token, row.kind, row.value)
                row.sealed = True
        total += len(rows)
        if len(rows) < SEAL_BATCH:
            return total


def load_or_create_key(configured: str | None, data_dir: Path) -> tuple[bytes, bool]:
    """Return the vault key and whether it was generated now.

    A configured key (hex, from env or a secret file) wins. Otherwise a key is
    kept in ``<data_dir>/secrets/vault.key`` (mode 0600); operators should move
    it to their secret store and back it up separately from the database.
    """
    if configured:
        try:
            key = bytes.fromhex(configured.strip())
        except ValueError as exc:
            raise ValueError("vault key must be hex-encoded") from exc
        return key, False
    path = data_dir / "secrets" / "vault.key"
    if path.exists():
        return bytes.fromhex(path.read_text(encoding="utf-8").strip()), False
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    key = secrets.token_bytes(32)
    path.write_text(key.hex() + "\n", encoding="utf-8")
    path.chmod(0o600)
    return key, True
