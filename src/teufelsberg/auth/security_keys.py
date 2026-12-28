# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Security keys as a second factor (ADR 0066): WebAuthn with `webauthn` (BSD-3-Clause).

- The relying party is the host of ``server.public_url`` and the origin is that URL's:
  without it there are no security keys, and the pages say so.
- No attestation is asked for: seetact keeps the credential id, the public key and the
  counter, nothing about the device. User verification is preferred, not required.
- Each ceremony's challenge is kept on the server, in the session that asked for it,
  used once and valid two minutes.
- ``auth.security_key_required`` (``nobody``, ``admins``, ``everyone``): for those people
  an app code is not enough at sign-in; a recovery code still opens the account when the
  key is lost, and they add a key at their next sign-in if they have none.
"""

from __future__ import annotations

import json
import secrets
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit

from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession
from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.exceptions import InvalidAuthenticationResponse, InvalidRegistrationResponse
from webauthn.helpers.structs import (
    AttestationConveyancePreference,
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from teufelsberg.auth.second_factor import _is_admin
from teufelsberg.config import Settings
from teufelsberg.db.models import RecoveryCode, SecurityKey, User, UserSession
from teufelsberg.evidence.chain import GLOBAL_CHAIN
from teufelsberg.evidence.writer import EvidenceWriter

CHALLENGE_TTL = timedelta(minutes=2)
MAX_KEYS = 10
MAX_RESPONSE = 16 * 1024


class SecurityKeyError(ValueError):
    pass


def relying_party(settings: Settings) -> tuple[str, str] | None:
    """(RP id, origin) from ``server.public_url``; None when it is not set."""
    url = settings.server.public_url
    if not url:
        return None
    parts = urlsplit(url)
    if not parts.hostname:
        return None
    return parts.hostname, f"{parts.scheme}://{parts.netloc}"


async def keys_of(s: AsyncSession, user_id: str) -> list[SecurityKey]:
    rows = await s.scalars(
        select(SecurityKey).where(SecurityKey.user_id == user_id).order_by(SecurityKey.created_at)
    )
    return list(rows.all())


async def has_keys(s: AsyncSession, user_id: str) -> bool:
    n = await s.scalar(
        select(func.count()).select_from(SecurityKey).where(SecurityKey.user_id == user_id)
    )
    return bool(n)


async def required(s: AsyncSession, settings: Settings, user: User) -> bool:
    """Whether this person must sign in with a security key."""
    policy = settings.auth.security_key_required
    if policy == "everyone":
        return True
    if policy == "admins":
        return await _is_admin(s, user)
    return False


async def _remember(s: AsyncSession, session_hash: str, challenge: bytes) -> None:
    row = await s.get(UserSession, session_hash)
    if row is None:
        raise SecurityKeyError("no session")
    row.key_challenge = bytes_to_base64url(challenge)
    row.key_challenge_at = datetime.now(UTC)


async def _take(s: AsyncSession, session_hash: str) -> bytes:
    """The session's challenge, once: a second response with it is refused."""
    row = await s.get(UserSession, session_hash)
    if row is None or row.key_challenge is None or row.key_challenge_at is None:
        raise SecurityKeyError("no challenge")
    challenge, at = row.key_challenge, row.key_challenge_at
    row.key_challenge = row.key_challenge_at = None
    if at.tzinfo is None:
        at = at.replace(tzinfo=UTC)
    if datetime.now(UTC) - at > CHALLENGE_TTL:
        raise SecurityKeyError("the challenge expired")
    return base64url_to_bytes(challenge)


# --- adding a key ------------------------------------------------------------------------


async def registration_options(
    writer: EvidenceWriter, settings: Settings, user_id: str, session_hash: str
) -> str:
    rp = relying_party(settings)
    if rp is None:
        raise SecurityKeyError("security keys need server.public_url")
    async with writer.sessionmaker.begin() as s:
        user = await s.get(User, user_id)
        if user is None:
            raise SecurityKeyError("no such user")
        existing = await keys_of(s, user_id)
        if len(existing) >= MAX_KEYS:
            raise SecurityKeyError(f"at most {MAX_KEYS} security keys")
        challenge = secrets.token_bytes(32)
        options = generate_registration_options(
            rp_id=rp[0],
            rp_name="seetact",
            user_id=user.id.encode(),
            user_name=user.login,
            challenge=challenge,
            attestation=AttestationConveyancePreference.NONE,
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.DISCOURAGED,
                user_verification=UserVerificationRequirement.PREFERRED,
            ),
            exclude_credentials=[
                PublicKeyCredentialDescriptor(id=base64url_to_bytes(k.credential_id))
                for k in existing
            ],
            timeout=120_000,
        )
        await _remember(s, session_hash, challenge)
    return options_to_json(options)


async def register(
    writer: EvidenceWriter,
    settings: Settings,
    user_id: str,
    session_hash: str,
    response: str,
    name: str,
) -> list[str] | None:
    """Keep the new key. Returns recovery codes when the person had none yet (a lost key
    must not lock them out), else None."""
    rp = relying_party(settings)
    if rp is None:
        raise SecurityKeyError("security keys need server.public_url")
    name = " ".join(name.split())[:64] or "Security key"
    if len(response) > MAX_RESPONSE:
        raise SecurityKeyError("the response is too large")
    codes: list[str] | None = None
    async with writer.sessionmaker.begin() as s:
        challenge = await _take(s, session_hash)
        try:
            verified = verify_registration_response(
                credential=response,
                expected_challenge=challenge,
                expected_rp_id=rp[0],
                expected_origin=rp[1],
                require_user_verification=False,
            )
        except (InvalidRegistrationResponse, ValueError, KeyError, TypeError) as exc:
            raise SecurityKeyError("the key's answer is not valid") from exc
        credential_id = bytes_to_base64url(verified.credential_id)
        if await s.scalar(select(SecurityKey.id).where(SecurityKey.credential_id == credential_id)):
            raise SecurityKeyError("this key is already registered")
        s.add(
            SecurityKey(
                user_id=user_id,
                name=name,
                credential_id=credential_id,
                public_key=verified.credential_public_key,
                sign_count=verified.sign_count,
            )
        )
        has_codes = await s.scalar(
            select(func.count()).select_from(RecoveryCode).where(RecoveryCode.user_id == user_id)
        )
        if not has_codes:
            from teufelsberg.auth.second_factor import _replace_codes

            codes = await _replace_codes(s, user_id)
    await _audit(writer, user_id, user_id, "user.security_key_added", name)
    return codes


# --- signing in with a key ---------------------------------------------------------------


async def authentication_options(
    writer: EvidenceWriter, settings: Settings, user_id: str, session_hash: str
) -> str:
    rp = relying_party(settings)
    if rp is None:
        raise SecurityKeyError("security keys need server.public_url")
    async with writer.sessionmaker.begin() as s:
        keys = await keys_of(s, user_id)
        if not keys:
            raise SecurityKeyError("no security key")
        challenge = secrets.token_bytes(32)
        options = generate_authentication_options(
            rp_id=rp[0],
            challenge=challenge,
            allow_credentials=[
                PublicKeyCredentialDescriptor(id=base64url_to_bytes(k.credential_id)) for k in keys
            ],
            user_verification=UserVerificationRequirement.PREFERRED,
            timeout=120_000,
        )
        await _remember(s, session_hash, challenge)
    return options_to_json(options)


async def authenticate(
    writer: EvidenceWriter, settings: Settings, user_id: str, session_hash: str, response: str
) -> bool:
    """Whether the answer comes from one of the person's keys, for this challenge."""
    rp = relying_party(settings)
    if rp is None or len(response) > MAX_RESPONSE:
        return False
    try:
        sent = json.loads(response)
        raw_id = str(sent.get("rawId") or sent.get("id"))
    except (ValueError, AttributeError):
        return False
    async with writer.sessionmaker.begin() as s:
        try:
            challenge = await _take(s, session_hash)
        except SecurityKeyError:
            return False
        key = await s.scalar(
            select(SecurityKey).where(
                SecurityKey.user_id == user_id, SecurityKey.credential_id == raw_id
            )
        )
        if key is None:
            return False
        try:
            verified = verify_authentication_response(
                credential=response,
                expected_challenge=challenge,
                expected_rp_id=rp[0],
                expected_origin=rp[1],
                credential_public_key=key.public_key,
                credential_current_sign_count=key.sign_count,
                require_user_verification=False,
            )
        except (InvalidAuthenticationResponse, ValueError, KeyError, TypeError):
            return False
        key.sign_count = verified.new_sign_count
        key.last_used_at = datetime.now(UTC)
    return True


# --- removing ----------------------------------------------------------------------------


async def remove(writer: EvidenceWriter, user_id: str, key_id: str, actor: str) -> None:
    async with writer.sessionmaker.begin() as s:
        key = await s.get(SecurityKey, key_id)
        if key is None or key.user_id != user_id:
            raise SecurityKeyError("no such key")
        name = key.name
        await s.delete(key)
    action = "user.security_key_removed" if actor == user_id else "user.security_key_reset"
    await _audit(writer, actor, user_id, action, name)


async def remove_all(s: AsyncSession, user_id: str) -> int:
    """An admin's reset of the second factor removes the keys too."""
    result = await s.execute(delete(SecurityKey).where(SecurityKey.user_id == user_id))
    return int(result.rowcount or 0)  # type: ignore[attr-defined]


async def _audit(writer: EvidenceWriter, actor: str, user_id: str, action: str, name: str) -> None:
    await writer.append_audit(
        chain_id=GLOBAL_CHAIN,
        site_id=None,
        actor_type="user",
        actor_id=actor,
        action=action,
        subject=f"user:{user_id}",
        details={"name": name},
    )
