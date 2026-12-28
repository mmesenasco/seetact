# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""A person's second factor (ADR 0063): an authenticator app (TOTP) and ten single-use
recovery codes.

- The TOTP secret is sealed with AES-GCM under a key derived from the vault key for this
  purpose only, with the user's ID as associated data; it is shown once, at enrolment.
- A secret waiting for its first code is stored with no ``totp_enabled_at``; the first
  right code turns it on and gives the recovery codes, also shown once.
- The last time step used is kept, so a code is never accepted twice.
- Recovery codes are stored as SHA-256 salted with the user's ID (they carry 50 random
  bits), so a vault key rotation leaves them valid.
- Every change is an audit entry; the secret and the codes never enter the evidence.
"""

from __future__ import annotations

import base64
import hashlib
import secrets
from datetime import UTC, datetime

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from teufelsberg.auth import totp
from teufelsberg.config import Settings
from teufelsberg.db.models import RecoveryCode, User, UserSiteRole
from teufelsberg.evidence.chain import GLOBAL_CHAIN
from teufelsberg.evidence.writer import EvidenceWriter
from teufelsberg.vault import Vault

INFO = b"teufelsberg second factor v1"
RECOVERY_CODES = 10


class SecondFactorError(ValueError):
    pass


def _aead(vault: Vault) -> AESGCM:
    return AESGCM(vault.derive(INFO))


def seal(vault: Vault, user_id: str, secret: str) -> tuple[bytes, bytes]:
    nonce = secrets.token_bytes(12)
    return nonce, _aead(vault).encrypt(nonce, secret.encode("ascii"), user_id.encode())


def unseal(vault: Vault, user: User) -> str | None:
    if user.totp_nonce is None or user.totp_ciphertext is None:
        return None
    try:
        plain = _aead(vault).decrypt(user.totp_nonce, user.totp_ciphertext, user.id.encode())
    except InvalidTag:
        return None
    return plain.decode("ascii")


def _normal_code(code: str) -> str:
    return "".join(ch for ch in code.lower() if ch.isalnum())


def code_hash(user_id: str, code: str) -> str:
    return hashlib.sha256(f"{user_id}\x1f{_normal_code(code)}".encode()).hexdigest()


def new_recovery_codes() -> list[str]:
    """Ten codes of ten base32 characters, shown as two groups of five."""
    out = []
    for _ in range(RECOVERY_CODES):
        raw = base64.b32encode(secrets.token_bytes(7)).decode("ascii").lower()[:10]
        out.append(f"{raw[:5]}-{raw[5:]}")
    return out


def enabled(user: User) -> bool:
    return user.totp_enabled_at is not None


async def _is_admin(s: AsyncSession, user: User) -> bool:
    if user.role == "admin":
        return True
    found = await s.scalar(
        select(UserSiteRole.user_id).where(
            UserSiteRole.user_id == user.id, UserSiteRole.role == "admin"
        )
    )
    return found is not None


async def required(s: AsyncSession, settings: Settings, user: User) -> bool:
    """Whether the instance makes this person sign in with a second factor."""
    if user.break_glass:  # an emergency account always has one (ADR 0063, point 4)
        return True
    policy = settings.auth.second_factor_required
    if policy == "everyone":
        return True
    if policy == "admins":
        return await _is_admin(s, user)
    return False


async def _audit(
    writer: EvidenceWriter, actor: str, user_id: str, action: str, **details: object
) -> None:
    await writer.append_audit(
        chain_id=GLOBAL_CHAIN,
        site_id=None,
        actor_type="system" if actor == "cli" else "user",
        actor_id=actor,
        action=action,
        subject=f"user:{user_id}",
        details=dict(details),
    )


async def start_enrolment(writer: EvidenceWriter, user_id: str) -> str:
    """A new secret waiting for its first code; refused while one is on."""
    async with writer.sessionmaker.begin() as s:
        user = await s.get(User, user_id)
        if user is None:
            raise SecondFactorError("no such user")
        if enabled(user):
            raise SecondFactorError("a second factor is already set up")
        secret = totp.new_secret()
        user.totp_nonce, user.totp_ciphertext = seal(writer.vault, user.id, secret)
        user.totp_last_step = None
    return secret


async def pending_secret(writer: EvidenceWriter, user_id: str) -> str | None:
    """The secret of an enrolment not confirmed yet, to show it again."""
    async with writer.sessionmaker() as s:
        user = await s.get(User, user_id)
    if user is None or enabled(user):
        return None
    return unseal(writer.vault, user)


async def confirm_enrolment(writer: EvidenceWriter, user_id: str, code: str) -> list[str]:
    """The first right code turns the second factor on; returns the recovery codes."""
    async with writer.sessionmaker.begin() as s:
        user = await s.get(User, user_id)
        if user is None or enabled(user):
            raise SecondFactorError("there is no setup waiting for a code")
        secret = unseal(writer.vault, user)
        step = totp.matching_step(secret, code) if secret else None
        if step is None:
            raise SecondFactorError("the code is not right")
        user.totp_last_step = step
        user.totp_enabled_at = datetime.now(UTC)
        codes = await _replace_codes(s, user.id)
    await _audit(writer, user_id, user_id, "user.second_factor_enabled")
    return codes


async def _replace_codes(s: AsyncSession, user_id: str) -> list[str]:
    await s.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user_id))
    codes = new_recovery_codes()
    for code in codes:
        s.add(RecoveryCode(user_id=user_id, code_hash=code_hash(user_id, code)))
    return codes


async def check(writer: EvidenceWriter, user_id: str, code: str) -> str | None:
    """A code at sign-in: ``totp`` or ``recovery`` when right (a recovery code is used up,
    a TOTP step cannot come again), None when wrong."""
    async with writer.sessionmaker.begin() as s:
        user = await s.get(User, user_id)
        if user is None or not enabled(user):
            return None
        secret = unseal(writer.vault, user)
        if secret is not None:
            step = totp.matching_step(secret, code, after=user.totp_last_step)
            if step is not None:
                user.totp_last_step = step
                return "totp"
        if len(_normal_code(code)) == 10:
            used = await s.execute(
                update(RecoveryCode)
                .where(
                    RecoveryCode.user_id == user.id,
                    RecoveryCode.code_hash == code_hash(user.id, code),
                    RecoveryCode.used_at.is_(None),
                )
                .values(used_at=datetime.now(UTC))
            )
            if getattr(used, "rowcount", 0):
                return "recovery"
    return None


async def codes_left(s: AsyncSession, user_id: str) -> int:
    rows = await s.scalars(
        select(RecoveryCode.id).where(
            RecoveryCode.user_id == user_id, RecoveryCode.used_at.is_(None)
        )
    )
    return len(rows.all())


async def new_codes(writer: EvidenceWriter, user_id: str, code: str) -> list[str]:
    """Ten new recovery codes, after a right code from the app; the old ones stop working."""
    if await check(writer, user_id, code) != "totp":
        raise SecondFactorError("the code is not right")
    async with writer.sessionmaker.begin() as s:
        codes = await _replace_codes(s, user_id)
    await _audit(writer, user_id, user_id, "user.recovery_codes_renewed")
    return codes


async def remove(writer: EvidenceWriter, user_id: str, actor: str) -> None:
    """Turn the second factor off: the person's own choice, or an admin's reset."""
    async with writer.sessionmaker.begin() as s:
        user = await s.get(User, user_id)
        if user is None:
            raise SecondFactorError("no such user")
        from teufelsberg.auth.security_keys import remove_all  # it imports this module

        was_on = enabled(user)
        was_on = bool(await remove_all(s, user_id)) or was_on
        user.totp_nonce = user.totp_ciphertext = None
        user.totp_enabled_at = None
        user.totp_last_step = None
        await s.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user_id))
    if was_on:
        action = "user.second_factor_removed" if actor == user_id else "user.second_factor_reset"
        await _audit(writer, actor, user_id, action)


async def reencrypt(session: AsyncSession, old: Vault, new: Vault) -> int:
    """Vault key rotation: every TOTP secret sealed again under the new key."""
    n = 0
    for user in (
        await session.scalars(select(User).where(User.totp_ciphertext.is_not(None)))
    ).all():
        secret = unseal(old, user)
        if secret is None:
            continue
        user.totp_nonce, user.totp_ciphertext = seal(new, user.id, secret)
        n += 1
    return n
