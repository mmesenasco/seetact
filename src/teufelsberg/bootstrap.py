# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Startup steps shared by the server and the CLI."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime

from sqlalchemy import delete, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from teufelsberg.auth.passwords import hash_password
from teufelsberg.config import ConfigError, Settings
from teufelsberg.db.models import (
    ApiToken,
    PersonalData,
    SignInPlace,
    Site,
    User,
    UserSession,
    UserSiteRole,
)
from teufelsberg.evidence.chain import GLOBAL_CHAIN, ensure_chain
from teufelsberg.evidence.writer import EvidenceWriter
from teufelsberg.logging import get_logger
from teufelsberg.shares import ShareError, combine, decode
from teufelsberg.vault import PII, Vault, load_or_create_key

log = get_logger(__name__)


def make_vault(settings: Settings) -> Vault:
    """The vault with the configured key, or rebuilt from two of its shares (ADR 0069);
    locked when only share A is there."""
    split = settings.secrets.vault_share
    if split is not None:
        return _vault_from_shares(
            split.get_secret_value(),
            settings.secrets.vault_recovery_share.get_secret_value()
            if settings.secrets.vault_recovery_share
            else None,
        )
    configured = (
        settings.secrets.vault_key.get_secret_value() if settings.secrets.vault_key else None
    )
    key, generated = load_or_create_key(configured, settings.data_dir)
    path = settings.data_dir / "secrets" / "vault.key"
    if generated:
        log.warning(
            "vault_key_generated",
            path=str(path),
            advice="move it to your secret store and back it up separately from the database",
        )
    return Vault(key, generated=path if generated else None)


def _vault_from_shares(own: str, recovery: str | None) -> Vault:
    try:
        share, check = decode(own)
        if recovery is None:
            return Vault(None, own_share=own)
        other, other_check = decode(recovery)
        if other_check != check:
            raise ShareError("the shares do not belong together: they come from different keys")
        return Vault(combine([share, other], check=check), recovered=True)
    except ShareError as exc:
        raise ConfigError(f"vault shares: {exc}") from exc


async def sync_sites(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> dict[str, str]:
    """Create configured sites and their evidence chains; update their networks."""
    async with sessionmaker.begin() as s:
        await ensure_chain(s, GLOBAL_CHAIN)
        ids: dict[str, str] = {}
        for cfg in settings.sites:
            site = (await s.execute(select(Site).where(Site.name == cfg.name))).scalar_one_or_none()
            nets = [str(n) for n in cfg.internal_networks]
            prot = [str(n) for n in cfg.protected_ranges]
            if site is None:
                site = Site(name=cfg.name, internal_networks=nets, protected_ranges=prot)
                s.add(site)
                await s.flush()
            else:
                site.internal_networks = nets
                site.protected_ranges = prot
            await ensure_chain(s, site.id)
            ids[cfg.name] = site.id
    return ids


ROLES = ("viewer", "analyst", "admin")


class UserError(ValueError):
    pass


async def create_admin(writer: EvidenceWriter, login: str, password: str, actor: str) -> str:
    """The first administrator, or one from the command line: all sites, with identity."""
    return await create_user(writer, login, password, "admin", True, actor)


async def _site_id(s: AsyncSession, name: str) -> str:
    site_id = await s.scalar(select(Site.id).where(Site.name == name))
    if site_id is None:
        raise UserError(f"no such site {name!r}")
    return str(site_id)


async def _site_roles(s: AsyncSession, user_id: str) -> dict[str, str]:
    """A person's roles on named sites, by site name."""
    rows = await s.execute(
        select(Site.name, UserSiteRole.role)
        .join(Site, Site.id == UserSiteRole.site_id)
        .where(UserSiteRole.user_id == user_id)
    )
    return dict(sorted((str(n), str(r)) for n, r in rows.all()))


async def create_user(
    writer: EvidenceWriter,
    login: str,
    password: str | None,
    role: str | None,
    identity: bool,
    actor: str,
    *,
    site: str | None = None,
    sites: Mapping[str, str] | None = None,
    external_id: str | None = None,
) -> str:
    """A person with ``role`` on all sites, or with ``site`` on that site only, and with
    roles on the named ``sites`` (name -> role); identity when granted (ADR 0062). At
    least one role is needed: a person with none could see nothing."""
    per_site = dict(sites or {})
    if site is not None:
        if role is None:
            raise UserError("give the role on the site")
        per_site[site] = role
        role = None
    role = None if role == NO_ROLE else role
    per_site = {k: v for k, v in per_site.items() if v != NO_ROLE}
    for value in [role, *per_site.values()]:
        if value is not None and value not in ROLES:
            raise UserError(f"role must be one of: {', '.join(ROLES)}")
    if role is None and not per_site:
        raise UserError("give a role on all sites or on at least one site")
    login = login.strip()
    if not login or len(login) > 100:
        raise UserError("a login has 1 to 100 characters")
    # a person created at a single sign-on has no local password (ADR 0063)
    password_hash = NO_PASSWORD
    if password is not None:
        try:
            password_hash = hash_password(password)
        except ValueError as exc:
            raise UserError(str(exc)) from None
    async with writer.sessionmaker.begin() as s:
        exists = await s.scalar(select(func.count()).select_from(User).where(User.login == login))
        if exists:
            raise UserError(f"user {login!r} already exists")
        site_ids = {name: await _site_id(s, name) for name in per_site}
        user = User(
            login=login,
            password_hash=password_hash,
            role=role,
            identity=identity,
            external_id=external_id,
            roles_from_provider=external_id is not None,
        )
        s.add(user)
        await s.flush()
        for name, site_role in per_site.items():
            s.add(UserSiteRole(user_id=user.id, site_id=site_ids[name], role=site_role))
        user_id = user.id
    details: dict[str, object] = {"login": PII("username", login), "identity": identity}
    if external_id is not None:
        details["via"] = "sso"
    if role is not None:
        details["role"] = role
    if per_site:
        details["sites"] = dict(sorted(per_site.items()))
    await writer.append_audit(
        chain_id=GLOBAL_CHAIN,
        site_id=None,
        actor_type="system" if actor in ("bootstrap", "cli") else "user",
        actor_id=actor,
        action="user.created",
        subject=f"user:{user_id}",
        details=details,
    )
    return user_id


async def _other_active_admins(s: AsyncSession, user_id: str) -> int:
    return int(
        await s.scalar(
            select(func.count())
            .select_from(User)
            .where(User.role == "admin", User.disabled.is_(False), User.id != user_id)
        )
        or 0
    )


NO_ROLE = "none"
NO_PASSWORD = "!"  # noqa: S105 - matches no password: single sign-on only


async def _user_state(s: AsyncSession, user: User) -> dict[str, object]:
    return {
        "role": user.role,
        "sites": await _site_roles(s, user.id),
        "identity": user.identity,
        "disabled": user.disabled,
        "break_glass": user.break_glass,
    }


async def change_user(
    writer: EvidenceWriter,
    user_id: str,
    actor: str,
    *,
    role: str | None = None,
    sites: Mapping[str, str] | None = None,
    identity: bool | None = None,
    disabled: bool | None = None,
    break_glass: bool | None = None,
) -> None:
    """Change a person in one step (ADR 0062): ``role`` on all sites, ``sites`` (site name
    -> role) on named sites, ``none`` taking a role away; the identity grant; whether they
    may sign in. Disabling ends their sessions; their tokens stop working with them. The
    last active admin of all sites stays one: nobody could manage the instance any more.
    One audit entry, ``user.changed``, holds what changed."""
    allowed = (*ROLES, NO_ROLE)
    for value in [role, *(sites or {}).values()]:
        if value is not None and value not in allowed:
            raise UserError(f"role must be one of: {', '.join(allowed)}")
    async with writer.sessionmaker.begin() as s:
        user = await s.get(User, user_id)
        if user is None or user.erased_at is not None:
            raise UserError("no such user")
        if user.decoy:  # a decoy never gets a role (ADR 0065); erase it instead
            raise UserError("a decoy account cannot be changed; erase it to remove it")
        before = await _user_state(s, user)
        for name, site_role in (sites or {}).items():
            site_id = await _site_id(s, name)
            row = await s.get(UserSiteRole, (user.id, site_id))
            if site_role == NO_ROLE:
                if row is not None:
                    await s.delete(row)
            elif row is None:
                s.add(UserSiteRole(user_id=user.id, site_id=site_id, role=site_role))
            else:
                row.role = site_role
        if role is not None:
            user.role = None if role == NO_ROLE else role
        if identity is not None:
            user.identity = identity
        if disabled is not None:
            user.disabled = disabled
        if break_glass is not None:
            user.break_glass = break_glass
        if user.role != "admin":
            user.break_glass = False  # an emergency account is an admin of all sites
        if user.break_glass and user.password_hash == NO_PASSWORD:
            raise UserError("an emergency account needs a password in seetact")
        was_admin = before["role"] == "admin" and not before["disabled"]
        if (
            was_admin
            and (user.role != "admin" or user.disabled)
            and not await _other_active_admins(s, user.id)
        ):
            raise UserError("this is the last active admin; make another one first")
        if user.disabled and not before["disabled"]:
            await s.execute(delete(UserSession).where(UserSession.user_id == user.id))
        await s.flush()
        after = await _user_state(s, user)
    if after != before:
        await writer.append_audit(
            chain_id=GLOBAL_CHAIN,
            site_id=None,
            actor_type="system" if actor == "cli" else "user",
            actor_id=actor,
            action="user.changed",
            subject=f"user:{user_id}",
            details={"from": before, "to": after},
        )


async def set_user(
    writer: EvidenceWriter,
    login: str,
    actor: str,
    *,
    role: str | None = None,
    identity: bool | None = None,
    site: str | None = None,
    break_glass: bool | None = None,
) -> str:
    """The command line's change: ``role`` on all sites, or with ``site`` on that site."""
    if site is not None and role is None:
        raise UserError("give the role on the site, or none to take it away")
    user_id = await user_id_of(writer, login)
    await change_user(
        writer,
        user_id,
        actor,
        role=None if site is not None else role,
        sites={site: role} if site is not None and role is not None else None,
        identity=identity,
        break_glass=break_glass,
    )
    return user_id


async def user_id_of(writer: EvidenceWriter, login: str) -> str:
    async with writer.sessionmaker() as s:
        user = (await s.execute(select(User).where(User.login == login))).scalar_one_or_none()
    if user is None or user.erased_at is not None:
        raise UserError(f"no such user {login!r}")
    return user.id


async def set_password(
    writer: EvidenceWriter,
    user_id: str,
    password: str,
    actor: str,
    *,
    keep_session: str | None = None,
) -> None:
    """A new password (ADR 0062): the person's sessions end, all but ``keep_session``
    (the session hash of a person changing their own). Audited without the value:
    ``user.password_set`` when an admin sets it, ``user.password_changed`` when the
    person does."""
    try:
        password_hash = hash_password(password)
    except ValueError as exc:
        raise UserError(str(exc)) from None
    async with writer.sessionmaker.begin() as s:
        user = await s.get(User, user_id)
        if user is None or user.erased_at is not None:
            raise UserError("no such user")
        user.password_hash = password_hash
        await _end_sessions(s, user.id, keep_session)
    await writer.append_audit(
        chain_id=GLOBAL_CHAIN,
        site_id=None,
        actor_type="system" if actor == "cli" else "user",
        actor_id=actor,
        action="user.password_changed" if actor == user_id else "user.password_set",
        subject=f"user:{user_id}",
        details={},
    )


async def _end_sessions(s: AsyncSession, user_id: str, keep: str | None) -> int:
    q = delete(UserSession).where(UserSession.user_id == user_id)
    if keep is not None:
        q = q.where(UserSession.id_hash != keep)
    result = await s.execute(q)
    return int(getattr(result, "rowcount", 0) or 0)


async def end_other_sessions(writer: EvidenceWriter, user_id: str, keep: str) -> int:
    """Sign the person out everywhere but this session; audited when any ended."""
    async with writer.sessionmaker.begin() as s:
        ended = await _end_sessions(s, user_id, keep)
    if ended:
        await writer.append_audit(
            chain_id=GLOBAL_CHAIN,
            site_id=None,
            actor_type="user",
            actor_id=user_id,
            action="user.sessions_ended",
            subject=f"user:{user_id}",
            details={"sessions": ended},
        )
    return ended


async def bootstrap_admin(writer: EvidenceWriter, settings: Settings) -> None:
    async with writer.sessionmaker() as s:
        users = await s.scalar(select(func.count()).select_from(User))
    if users:
        return
    login = settings.bootstrap.admin_login
    password = settings.bootstrap.admin_password
    if login and password:
        await create_admin(writer, login, password.get_secret_value(), actor="bootstrap")
        log.info("admin_bootstrapped")
    else:
        log.warning(
            "no_admin_user",
            advice="run `seetact create-admin` or set SEETACT_ADMIN_LOGIN and "
            "SEETACT_ADMIN_PASSWORD_FILE",
        )


async def erase_user(writer: EvidenceWriter, login: str, actor: str) -> str:
    """A person left: erase what identifies them, keep the evidence valid (ADR 0012).

    The user row stays, so the IDs in evidence and dismissals keep pointing at it,
    but its login is replaced, its password, tokens and sessions are gone, and
    the vault values for that login (failed sign-ins, rate limits) are erased.
    Pages then show "a person" where the login was. The last active admin cannot
    be erased: nobody could sign in any more.
    """
    now = datetime.now(UTC)
    async with writer.sessionmaker.begin() as s:
        user = (await s.execute(select(User).where(User.login == login))).scalar_one_or_none()
        if user is None or user.erased_at is not None:
            raise UserError(f"no such user {login!r}")
        if (
            user.role == "admin"
            and not user.disabled
            and not await _other_active_admins(s, user.id)
        ):
            raise UserError("this is the last active admin; create another one first")
        lookup = writer.vault.keyed_hash("-", "username", login)
        for row in (
            await s.scalars(select(PersonalData).where(PersonalData.lookup_hash == lookup))
        ).all():
            await writer.vault.erase(s, row.token)
        await s.execute(
            update(ApiToken)
            .where(ApiToken.user_id == user.id, ApiToken.revoked_at.is_(None))
            .values(revoked_at=now)
        )
        await s.execute(delete(UserSession).where(UserSession.user_id == user.id))
        await s.execute(delete(SignInPlace).where(SignInPlace.user_id == user.id))
        user.login = f"erased-{user.id}"
        user.password_hash = "!"  # matches no password  # noqa: S105
        user.external_id = None  # no single sign-on into an erased person
        user.disabled = True
        user.erased_at = now
        user_id = user.id
    await writer.append_audit(
        chain_id=GLOBAL_CHAIN,
        site_id=None,
        actor_type="system",
        actor_id=actor,
        action="user.erased",
        subject=f"user:{user_id}",
    )
    return user_id
