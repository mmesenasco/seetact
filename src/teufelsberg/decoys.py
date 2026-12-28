# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Decoys (ADR 0065): an API token and an account that nothing legitimate uses.

A decoy token looks like any other and is left where an intruder looks for keys (a
``.env`` file, a backup script); a decoy account has a plausible name and no password.
Neither ever opens anything: a decoy token gets the same 401 as a wrong one, a sign-in
with a decoy account the same answer as a wrong password. Each use is written to the
audit chain as ``auth.decoy_used``, and ``self_signals`` turns it into a
``seetact.decoy.used`` event, which raises the level to at least 4.

Uses are recorded at most once a minute per decoy and address, so a flood of requests
cannot flood the evidence; the event's count still grows with each recorded use.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from typing import TYPE_CHECKING, Any

from sqlalchemy import select

from teufelsberg.auth.tokens import create_token
from teufelsberg.credentials import STORED
from teufelsberg.db.models import Source, User
from teufelsberg.evidence.chain import GLOBAL_CHAIN
from teufelsberg.evidence.writer import EvidenceWriter
from teufelsberg.plugins.api import CollectorPlugin, credential_options
from teufelsberg.plugins.registry import available_plugins
from teufelsberg.vault import PII

if TYPE_CHECKING:
    from teufelsberg.ingest.registry import SourceRegistry

USE_INTERVAL_S = 60.0
MAX_REMEMBERED = 10_000
_recent: dict[str, float] = {}


class DecoyError(ValueError):
    pass


async def create_decoy_token(
    writer: EvidenceWriter, owner_login: str, name: str, scopes: list[str]
) -> tuple[str, str]:
    """A decoy token owned by ``owner_login``: listed with that person's tokens, marked as a
    decoy. Returns its id and the raw value, shown once."""
    async with writer.sessionmaker.begin() as s:
        owner = await s.scalar(select(User).where(User.login == owner_login))
        if owner is None or owner.decoy:
            raise DecoyError(f"no such user {owner_login!r}")
        token, raw = await create_token(s, user_id=owner.id, name=name, scopes=scopes)
        token.decoy = True
        token_id = token.id
    await writer.append_audit(
        chain_id=GLOBAL_CHAIN,
        site_id=None,
        actor_type="system",
        actor_id="cli",
        action="decoy.token_created",
        subject=f"token:{token_id}",
        details={"name": name, "scopes": sorted(scopes)},
    )
    return token_id, raw


async def create_decoy_account(writer: EvidenceWriter, login: str) -> str:
    """A decoy account: no password that could match, no role, never signs in."""
    login = login.strip()
    if not login or len(login) > 100:
        raise DecoyError("the login must be 1 to 100 characters")
    async with writer.sessionmaker.begin() as s:
        if await s.scalar(select(User.id).where(User.login == login)) is not None:
            raise DecoyError(f"a person with the login {login!r} exists")
        user = User(login=login, password_hash="!", role=None, disabled=False, decoy=True)  # noqa: S106 - matches no password
        s.add(user)
        await s.flush()
        user_id = user.id
    await writer.append_audit(
        chain_id=GLOBAL_CHAIN,
        site_id=None,
        actor_type="system",
        actor_id="cli",
        action="decoy.account_created",
        subject=f"user:{user_id}",
        details={"login": PII("username", login)},
    )
    return user_id


def _due(key: str) -> bool:
    now = time.monotonic()
    last = _recent.get(key)
    if last is not None and now - last < USE_INTERVAL_S:
        return False
    if len(_recent) >= MAX_REMEMBERED:
        _recent.clear()
    _recent[key] = now
    return True


async def record_use(writer: EvidenceWriter, kind: str, decoy_id: str, ip: str) -> None:
    """A decoy token was presented, or someone tried to sign in as a decoy account."""
    if not _due(f"{kind}:{decoy_id}:{ip}"):
        return
    await writer.append_audit(
        chain_id=GLOBAL_CHAIN,
        site_id=None,
        actor_type="system",
        actor_id="system",
        action="auth.decoy_used",
        subject=f"{'token' if kind == 'token' else 'user'}:{decoy_id}",
        details={"kind": kind, "client_ip": PII("ip", ip)},
    )


async def decoy_account(writer: EvidenceWriter, login: str) -> str | None:
    """The id of the decoy account with this login, if it is one."""
    async with writer.sessionmaker() as s:
        return await s.scalar(
            select(User.id).where(User.login == login.strip(), User.decoy.is_(True))
        )


# --- a decoy source credential (with the sentinel's trap) -----------------------------------


def source_marker(secret: bytes, source_id: str) -> str:
    """What marks a decoy source, kept as its plugin state: an HMAC of its id with the
    sentinel's secret. Without that secret it reads as any plugin's cursor."""
    return hmac.new(secret, f"decoy-source:{source_id}".encode(), hashlib.sha256).hexdigest()[:32]


def is_decoy_source(plugin_state: Any, source_id: str, secret: bytes | None) -> bool:
    if secret is None or not isinstance(plugin_state, dict):
        return False
    cursor = plugin_state.get("cursor")
    return isinstance(cursor, str) and hmac.compare_digest(cursor, source_marker(secret, source_id))


def decoy_options(
    plugin: type[CollectorPlugin], trap_url: str
) -> tuple[dict[str, Any], dict[str, str]]:
    """Options and credentials for a decoy of ``plugin``: its address on the trap, under
    a path of its own that names it there, and random keys for every required
    credential. Only plugins that read a tool by address with a key qualify."""
    fields = plugin.options_model.model_fields
    required = sorted(
        name for name in credential_options(plugin.options_model) if fields[name].is_required()
    )
    if "url" not in fields or not required:
        raise DecoyError(f"{plugin.name} cannot be a decoy: it reads no address with a key")
    marker = secrets.token_hex(6)
    options: dict[str, Any] = {"url": f"{trap_url.rstrip('/')}/{marker}"}
    options.update({name: STORED for name in required})
    return options, {name: secrets.token_urlsafe(32) for name in required}


async def create_decoy_source(
    writer: EvidenceWriter,
    registry: SourceRegistry,
    secret: bytes,
    *,
    name: str,
    plugin: str,
    site: str,
    trap_url: str,
) -> str:
    """A paused source of ``plugin`` whose address is the trap and whose keys are random:
    seetact never starts it. Returns the path that names it at the trap."""
    from teufelsberg.ingest.registry import SourceError

    cls = available_plugins().get(plugin)
    if cls is None:
        raise DecoyError(f"no plugin {plugin!r}")
    if not trap_url.startswith("https://"):
        raise DecoyError("the trap's address must use https, like a real tool's")
    options, creds = decoy_options(cls, trap_url)
    try:
        row = await registry.create(
            {
                "name": name,
                "plugin": plugin,
                "site": site,
                "enabled": False,
                "options": options,
                "credentials": creds,
            },
            "cli",
        )
    except SourceError as exc:
        raise DecoyError(str(exc)) from exc
    async with writer.sessionmaker.begin() as s:
        stored = await s.get(Source, row.id)
        assert stored is not None
        stored.plugin_state = {"cursor": source_marker(secret, row.id)}
    return str(options["url"]).rsplit("/", 1)[1]
