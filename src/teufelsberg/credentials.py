# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Outbound credentials, encrypted at rest (ADR 0020, step 3).

A credential is a key a source presents to the tool it reads: an abuse.ch Auth-Key,
a Microsoft 365 client secret or certificate, a CrowdSec bouncer key. Plugins declare
them as file options (``FileRef``). In the YAML the option names a file; through the
API and the UI the option is set to ``@stored`` and the value goes here.

- AES-GCM, with a key derived from the vault key by HKDF for this purpose only; the
  source id and the option name are the associated data, so a ciphertext cannot be
  moved to another source or option.
- Write-only: the API reports whether a credential is set and when it changed, never
  the value. Only the source's own plugin reads it, through ``ctx.secret``.
- Rotating the vault key re-encrypts every credential; losing it means entering them
  again (ADR 0020).
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from datetime import datetime

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from teufelsberg.db.models import SourceCredential
from teufelsberg.vault import Vault

STORED = "@stored"  # a file option whose value is in this store
INFO = b"teufelsberg outbound credential v1"
MAX_BYTES = 16 * 1024  # a PEM certificate with its key fits


class CredentialError(ValueError):
    pass


def _aead(vault: Vault) -> AESGCM:
    return AESGCM(vault.derive(INFO))


def _aad(source_id: str, option: str) -> bytes:
    return f"{source_id}\x1f{option}".encode()


def check_value(value: object) -> str:
    if not isinstance(value, str) or not value.strip():
        raise CredentialError("a credential is a non-empty text")
    if len(value.encode("utf-8")) > MAX_BYTES:
        raise CredentialError("a credential is at most 16 KiB")
    return value.strip()


def seal(vault: Vault, source_id: str, option: str, value: str) -> tuple[bytes, bytes]:
    nonce = secrets.token_bytes(12)
    return nonce, _aead(vault).encrypt(nonce, value.encode("utf-8"), _aad(source_id, option))


def unseal(vault: Vault, row: SourceCredential) -> str:
    try:
        plain = _aead(vault).decrypt(row.nonce, row.ciphertext, _aad(row.source_id, row.option))
    except InvalidTag as exc:  # another key, or a row moved by hand
        raise CredentialError(f"the credential {row.option} cannot be decrypted") from exc
    return plain.decode("utf-8")


@dataclass(frozen=True)
class CredentialState:
    changed_at: datetime
    changed_by: str


async def load_all(session: AsyncSession, vault: Vault) -> dict[str, dict[str, str]]:
    """Every credential, decrypted, by source id: what plugins read when they start.
    One that cannot be decrypted is left out, so its source reports it as not set."""
    out: dict[str, dict[str, str]] = {}
    for row in await session.scalars(select(SourceCredential)):
        try:
            out.setdefault(row.source_id, {})[row.option] = unseal(vault, row)
        except CredentialError:
            continue
    return out


async def load_for(session: AsyncSession, vault: Vault, source_id: str) -> dict[str, str]:
    out: dict[str, str] = {}
    rows = await session.scalars(
        select(SourceCredential).where(SourceCredential.source_id == source_id)
    )
    for row in rows:
        try:
            out[row.option] = unseal(vault, row)
        except CredentialError:
            continue
    return out


async def states(session: AsyncSession, source_id: str) -> dict[str, CredentialState]:
    rows = await session.scalars(
        select(SourceCredential).where(SourceCredential.source_id == source_id)
    )
    return {r.option: CredentialState(r.changed_at, r.changed_by) for r in rows}


async def store(
    session: AsyncSession,
    vault: Vault,
    source_id: str,
    option: str,
    value: str,
    actor: str,
    now: datetime,
) -> None:
    nonce, ciphertext = seal(vault, source_id, option, value)
    row = (
        await session.scalars(
            select(SourceCredential).where(
                SourceCredential.source_id == source_id, SourceCredential.option == option
            )
        )
    ).one_or_none()
    if row is None:
        session.add(
            SourceCredential(
                source_id=source_id,
                option=option,
                nonce=nonce,
                ciphertext=ciphertext,
                changed_at=now,
                changed_by=actor[:100],
            )
        )
    else:
        row.nonce, row.ciphertext, row.changed_at, row.changed_by = (
            nonce,
            ciphertext,
            now,
            actor[:100],
        )


async def remove(session: AsyncSession, source_id: str, option: str | None = None) -> int:
    query = delete(SourceCredential).where(SourceCredential.source_id == source_id)
    if option is not None:
        query = query.where(SourceCredential.option == option)
    result = await session.execute(query)
    return int(getattr(result, "rowcount", 0) or 0)


async def reencrypt(session: AsyncSession, old: Vault, new: Vault) -> int:
    """With the vault key rotation (same transaction): every credential under the new key."""
    n = 0
    for row in await session.scalars(select(SourceCredential)):
        value = unseal(old, row)
        row.nonce, row.ciphertext = seal(new, row.source_id, row.option, value)
        n += 1
    return n
