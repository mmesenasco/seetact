# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Displays paired with a code (ADR 0041).

A wall screen asks for pairing and shows a short code; an admin types the code and
confirms; the screen, which kept a claim secret in its own browser, then receives a
display token that never expires until revoked. The token and the claim secret are
stored only as SHA-256; the screen's address only as a keyed hash, and in clear only on
the pending pairing so the admin can recognise the screen (deleted once claimed or
expired).
"""

from __future__ import annotations

import hashlib
import secrets
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from teufelsberg.db.models import Display, DisplayPairing, Site
from teufelsberg.evidence.chain import GLOBAL_CHAIN
from teufelsberg.evidence.writer import ActorType, EvidenceWriter
from teufelsberg.runtime import Runtime
from teufelsberg.vault import PII

# Look-alikes left out (0/O, 1/I/L): read off a screen across a room.
ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
CODE_LENGTH = 8
PAIRING_TTL = timedelta(minutes=10)
MAX_PER_ADDRESS = 5  # pairings an address may ask for within PAIRING_TTL
MAX_PENDING = 20  # pairings waiting at once, whatever the address
DISPLAY_COOKIE = "tb_display"
CLAIM_COOKIE = "tb_display_claim"
COOKIE_PATH = "/display"
DISPLAY_COOKIE_MAX_AGE = 10 * 365 * 24 * 3600  # never expires in practice; revocation ends it
TOKEN_PREFIX = "tbd_"  # noqa: S105 - public prefix, not a secret
NAME_MAX = 64
REFUSAL_AUDIT_EVERY_S = PAIRING_TTL.total_seconds()

MAX_REFUSAL_KEYS = 1000  # addresses remembered for aggregation


class PairingRefused(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason  # "address" or "pending"


class DisplayError(Exception):
    def __init__(self, status: int, code: str) -> None:
        super().__init__(code)
        self.status = status
        self.code = code  # not_found, name_taken, bad_name, unknown_site


@dataclass(frozen=True)
class Claim:
    token: str  # raw display token, to set as the cookie
    display: Display


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def new_code() -> str:
    raw = "".join(secrets.choice(ALPHABET) for _ in range(CODE_LENGTH))
    return f"{raw[:4]}-{raw[4:]}"


def normalize_code(value: str) -> str:
    return "".join(ch for ch in value.upper() if ch.isalnum())


def _code_hash(code: str) -> str:
    return _sha("display-code:" + normalize_code(code))


def _clean_name(name: str) -> str:
    name = name.strip()
    if not name or len(name) > NAME_MAX or not all(ch.isalnum() or ch in "-_." for ch in name):
        raise DisplayError(422, "bad_name")
    return name


async def purge(runtime: Runtime) -> None:
    """Delete pairings past their expiry, with the addresses they held."""
    async with runtime.sessionmaker.begin() as s:
        await s.execute(
            delete(DisplayPairing).where(DisplayPairing.expires_at <= datetime.now(UTC))
        )


async def _refused(runtime: Runtime, key: str, reason: str, ip: str) -> None:
    """One audit entry per address (and one for the global cap) per window: floods are
    counted in the next entry, not written to the evidence chain one by one."""
    seen = runtime.display_refusals
    now = time.monotonic()
    if len(seen) >= MAX_REFUSAL_KEYS and key not in seen:
        seen.clear()
    last, count = seen.get(key, (0.0, 0))
    if last and now - last < REFUSAL_AUDIT_EVERY_S:
        seen[key] = (last, count + 1)
        return
    seen[key] = (now, 0)
    details: dict[str, Any] = {"reason": reason, "refused_since_last": count}
    if reason == "address":
        details["client_ip"] = PII("ip", ip)
    await runtime.writer.append_audit(
        chain_id=GLOBAL_CHAIN,
        site_id=None,
        actor_type="system",
        actor_id="system",
        action="display.pairing_refused",
        subject="display:pairing",
        details=details,
    )


async def start_pairing(runtime: Runtime, ip: str, user_agent: str) -> tuple[str, str]:
    """Return (code, claim secret) for a screen asking to be paired."""
    await purge(runtime)
    now = datetime.now(UTC)
    ip_key = runtime.vault.keyed_hash("display-ip", ip)
    async with runtime.sessionmaker.begin() as s:
        by_address = await s.scalar(
            select(func.count())
            .select_from(DisplayPairing)
            .where(DisplayPairing.ip_key == ip_key, DisplayPairing.created_at > now - PAIRING_TTL)
        )
        pending = await s.scalar(select(func.count()).select_from(DisplayPairing))
        refused = None
        if int(by_address or 0) >= MAX_PER_ADDRESS:
            refused = "address"
        elif int(pending or 0) >= MAX_PENDING:
            refused = "pending"
        if refused is None:
            code, claim = new_code(), secrets.token_urlsafe(32)
            s.add(
                DisplayPairing(
                    code_hash=_code_hash(code),
                    claim_hash=_sha(claim),
                    ip=ip[:64],
                    ip_key=ip_key,
                    user_agent=user_agent[:200],
                    created_at=now,
                    expires_at=now + PAIRING_TTL,
                )
            )
    if refused is not None:
        await _refused(runtime, ip_key if refused == "address" else "*", refused, ip)
        raise PairingRefused(refused)
    return code, claim


async def _pending(s: AsyncSession, code: str) -> DisplayPairing | None:
    row = (
        await s.execute(select(DisplayPairing).where(DisplayPairing.code_hash == _code_hash(code)))
    ).scalar_one_or_none()
    if row is None or row.expires_at <= datetime.now(UTC) or row.approved_at is not None:
        return None
    return row


async def pending(runtime: Runtime, code: str) -> DisplayPairing | None:
    """The screen waiting with this code, for the admin to recognise it."""
    async with runtime.sessionmaker() as s:
        return await _pending(s, code)


async def _name_taken(s: AsyncSession, name: str) -> bool:
    found = await s.scalar(
        select(func.count())
        .select_from(Display)
        .where(Display.name == name, Display.revoked_at.is_(None))
    )
    return int(found or 0) > 0


async def approve(runtime: Runtime, code: str, name: str, site: str, by: str) -> None:
    name = _clean_name(name)
    site_id = runtime.site_ids.get(site)
    if site_id is None:
        raise DisplayError(404, "unknown_site")
    async with runtime.sessionmaker.begin() as s:
        row = await _pending(s, code)
        if row is None:
            raise DisplayError(404, "not_found")
        if await _name_taken(s, name):
            raise DisplayError(409, "name_taken")
        row.site_id, row.name = site_id, name
        row.approved_by, row.approved_at = by, datetime.now(UTC)


async def claim(runtime: Runtime, claim_secret: str) -> Claim | None:
    """Exchange a confirmed pairing for a display token; None while it still waits."""
    if not claim_secret:
        return None
    async with runtime.sessionmaker.begin() as s:
        row = (
            await s.execute(
                select(DisplayPairing).where(DisplayPairing.claim_hash == _sha(claim_secret))
            )
        ).scalar_one_or_none()
        if row is None or row.approved_at is None or row.site_id is None or row.name is None:
            return None
        if row.expires_at <= datetime.now(UTC) or await _name_taken(s, row.name):
            await s.delete(row)
            return None
        raw = TOKEN_PREFIX + secrets.token_urlsafe(32)
        shown = Display(
            site_id=row.site_id,
            name=row.name,
            token_hash=_sha(raw),
            created_by=row.approved_by or "unknown",
            last_used_at=datetime.now(UTC),
            last_ip_key=row.ip_key,
        )
        s.add(shown)
        ip, user_agent, by = row.ip, row.user_agent, row.approved_by or "unknown"
        await s.delete(row)
    await runtime.writer.append_audit(
        chain_id=GLOBAL_CHAIN,
        site_id=shown.site_id,
        actor_type="user",
        actor_id=by,
        action="display.paired",
        subject=f"display:{shown.id}",
        details={"name": shown.name, "client_ip": PII("ip", ip), "user_agent": user_agent},
    )
    return Claim(raw, shown)


async def waiting(runtime: Runtime, claim_secret: str) -> bool:
    """Whether a pairing still waits for this screen (not expired, not yet claimed)."""
    if not claim_secret:
        return False
    async with runtime.sessionmaker() as s:
        row = (
            await s.execute(
                select(DisplayPairing).where(DisplayPairing.claim_hash == _sha(claim_secret))
            )
        ).scalar_one_or_none()
    return row is not None and row.expires_at > datetime.now(UTC)


async def authenticate(runtime: Runtime, raw: str, ip: str) -> Display | None:
    """The active display for a cookie value; records use and audits a new address."""
    if not raw.startswith(TOKEN_PREFIX):
        return None
    ip_key = runtime.vault.keyed_hash("display-ip", ip)
    async with runtime.sessionmaker.begin() as s:
        row = (
            await s.execute(select(Display).where(Display.token_hash == _sha(raw)))
        ).scalar_one_or_none()
        if row is None or row.revoked_at is not None:
            return None
        moved = row.last_ip_key != ip_key
        row.last_used_at = datetime.now(UTC)
        row.last_ip_key = ip_key
    if moved:
        await runtime.writer.append_audit(
            chain_id=GLOBAL_CHAIN,
            site_id=row.site_id,
            actor_type="system",
            actor_id=f"display:{row.id}",
            action="display.address_changed",
            subject=f"display:{row.id}",
            details={"name": row.name, "client_ip": PII("ip", ip)},
        )
    return row


async def listing(s: AsyncSession, site_ids: set[str] | None = None) -> list[dict[str, Any]]:
    """The displays, of the sites ``site_ids`` when given (ADR 0062)."""
    sites = {site.id: site.name for site in (await s.execute(select(Site))).scalars()}
    q = select(Display).order_by(Display.created_at)
    if site_ids is not None:
        q = q.where(Display.site_id.in_(site_ids))
    rows = (await s.execute(q)).scalars()

    def iso(at: datetime | None) -> str | None:
        return at.isoformat() if at else None

    return [
        {
            "name": d.name,
            "site": sites.get(d.site_id),
            "created_at": iso(d.created_at),
            "last_used_at": iso(d.last_used_at),
            "revoked_at": iso(d.revoked_at),
            "picture": d.picture,
        }
        for d in rows
    ]


async def confirmed(s: AsyncSession, site_ids: set[str] | None = None) -> list[dict[str, Any]]:
    """Pairings an admin confirmed whose screen has not picked up its display yet, of the
    sites ``site_ids`` when given (ADR 0062)."""
    sites = {site.id: site.name for site in (await s.execute(select(Site))).scalars()}
    q = select(DisplayPairing).where(
        DisplayPairing.approved_at.is_not(None),
        DisplayPairing.expires_at > datetime.now(UTC),
    )
    if site_ids is not None:
        q = q.where(DisplayPairing.site_id.in_(site_ids))
    rows = (await s.execute(q)).scalars()
    return [{"name": r.name, "site": sites.get(r.site_id or "")} for r in rows]


PICTURES = ("map", "polar")


async def picture_of(s: AsyncSession, name: str) -> str:
    """What an active screen shows; the map when it is not found."""
    value = (
        await s.execute(
            select(Display.picture).where(Display.name == name, Display.revoked_at.is_(None))
        )
    ).scalar_one_or_none()
    return value if value in PICTURES else "map"


async def set_picture(
    writer: EvidenceWriter, name: str, picture: str, actor_type: ActorType, actor_id: str
) -> bool:
    """Choose what an active screen shows; audited. False when it already showed it."""
    if picture not in PICTURES:
        raise DisplayError(422, "bad_picture")
    async with writer.sessionmaker.begin() as s:
        row = (
            await s.execute(
                select(Display).where(Display.name == name, Display.revoked_at.is_(None))
            )
        ).scalar_one_or_none()
        if row is None:
            raise DisplayError(404, "not_found")
        old = row.picture
        if old == picture:
            return False
        row.picture = picture
    await writer.append_audit(
        chain_id=GLOBAL_CHAIN,
        site_id=row.site_id,
        actor_type=actor_type,
        actor_id=actor_id,
        action="display.picture_changed",
        subject=f"display:{row.id}",
        details={"name": name, "old": old, "new": picture},
    )
    return True


async def revoke(
    writer: EvidenceWriter, name: str, actor_type: ActorType, actor_id: str, ip: str | None
) -> None:
    async with writer.sessionmaker.begin() as s:
        row = (
            await s.execute(
                select(Display).where(Display.name == name, Display.revoked_at.is_(None))
            )
        ).scalar_one_or_none()
        if row is None:
            raise DisplayError(404, "not_found")
        row.revoked_at = datetime.now(UTC)
    details: dict[str, Any] = {"name": name}
    if ip is not None:
        details["client_ip"] = PII("ip", ip)
    await writer.append_audit(
        chain_id=GLOBAL_CHAIN,
        site_id=row.site_id,
        actor_type=actor_type,
        actor_id=actor_id,
        action="display.revoked",
        subject=f"display:{row.id}",
        details=details,
    )
