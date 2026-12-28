# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Command-line interface: ``seetact <command>``."""

from __future__ import annotations

import argparse
import asyncio
import getpass
import hashlib
import ipaddress
import json
import os
import re
import sys
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from sqlalchemy import func, select

from teufelsberg import __version__
from teufelsberg.config import ConfigError, Settings, load_settings
from teufelsberg.logging import configure_logging

EXIT_CONFIG_ERROR = 2  # documented: the configuration is wrong; restarting will not help


def _settings(args: argparse.Namespace) -> Settings:
    try:
        settings = load_settings(Path(args.config) if args.config else None)
        from teufelsberg.ingest.sources import check_sources

        check_sources(settings)
        return settings
    except ConfigError as exc:
        import structlog

        structlog.get_logger("teufelsberg").error(
            "startup_failed", reason="configuration", error=str(exc), exit_code=EXIT_CONFIG_ERROR
        )
        print(f"configuration error: {exc}", file=sys.stderr)
        raise SystemExit(EXIT_CONFIG_ERROR) from None


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from teufelsberg.app import create_app
    from teufelsberg.tls import prepare

    settings = _settings(args)
    try:
        tls = prepare(settings)
    except ConfigError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR
    ssl: dict[str, Any] = {}
    if tls is not None:  # the app logs its fingerprint when it starts
        ssl = {"ssl_certfile": str(tls.cert_file), "ssl_keyfile": str(tls.key_file)}
    uvicorn.run(
        create_app(settings),
        host=settings.server.host,
        port=settings.server.port,
        proxy_headers=True,
        forwarded_allow_ips=settings.server.forwarded_allow_ips,
        log_config=None,
        server_header=False,
        **ssl,
    )
    return 0


async def _with_runtime(
    settings: Settings,
    fn: Callable[[Any], Awaitable[int]],
    *,
    exclusive: bool = False,
    check_vault_key: bool = True,
) -> int:
    """Run ``fn`` with an evidence writer. ``exclusive``: only while no server runs on this
    database (the instance lock is free), for commands that must not race with it."""
    from teufelsberg.bootstrap import make_vault, sync_sites
    from teufelsberg.db.engine import make_engine, make_sessionmaker
    from teufelsberg.db.migrate import is_at_head
    from teufelsberg.evidence.writer import EvidenceWriter
    from teufelsberg.instance_lock import InstanceLock
    from teufelsberg.vault import VaultKeyMismatch, check_key

    engine = make_engine(settings)
    lock = InstanceLock(engine, settings.data_dir)
    try:
        if exclusive and not await lock.acquire():
            print("a server is running on this database: stop it first", file=sys.stderr)
            return 1
        if not await is_at_head(engine):
            print("database is not migrated; run `seetact migrate` first", file=sys.stderr)
            return 1
        sessionmaker = make_sessionmaker(engine)
        try:
            vault = make_vault(settings)
        except ConfigError as exc:
            print(str(exc), file=sys.stderr)
            return 1
        if vault.locked:
            print(
                "the vault key is split: give its second share for this command "
                "(SEETACT_SECRETS__VAULT_RECOVERY_SHARE_FILE)",
                file=sys.stderr,
            )
            return 1
        try:
            if check_vault_key:
                await check_key(sessionmaker, vault)
        except VaultKeyMismatch as exc:
            print(str(exc), file=sys.stderr)
            return 1
        await sync_sites(sessionmaker, settings)
        return await fn(EvidenceWriter(sessionmaker, vault))
    finally:
        await lock.release()
        await engine.dispose()


def cmd_migrate(args: argparse.Namespace) -> int:
    from teufelsberg.db.engine import make_engine
    from teufelsberg.db.migrate import upgrade_to_head

    async def go() -> int:
        engine = make_engine(_settings(args))
        try:
            await upgrade_to_head(engine)
        finally:
            await engine.dispose()
        print("database is at the latest migration")
        return 0

    return asyncio.run(go())


def _read_password(args: argparse.Namespace) -> str:
    if args.password_file:
        return Path(args.password_file).read_text(encoding="utf-8").strip()
    first = getpass.getpass("Password: ")
    if first != getpass.getpass("Repeat password: "):
        raise SystemExit("passwords do not match")
    return first


def cmd_create_admin(args: argparse.Namespace) -> int:
    from teufelsberg.bootstrap import create_admin

    settings = _settings(args)
    password = _read_password(args)

    async def go(writer: Any) -> int:
        try:
            await create_admin(writer, args.login, password, actor="cli")
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 1
        print(f"admin user {args.login!r} created")
        return 0

    return asyncio.run(_with_runtime(settings, go))


def _duration(text: str) -> timedelta:
    m = re.fullmatch(r"(\d{1,4})([mhd])", text.strip())
    if not m:
        raise SystemExit("a duration like 30m, 2h or 1d")
    n, unit = int(m.group(1)), m.group(2)
    return (
        timedelta(minutes=n)
        if unit == "m"
        else timedelta(hours=n)
        if unit == "h"
        else timedelta(days=n)
    )


def cmd_sentinel(args: argparse.Namespace) -> int:
    """The sentinel (ADR 0065): run it, or act on it from its own node. Reads only the
    sentinel's configuration, never seetact's."""
    from teufelsberg.sentinel import state as store
    from teufelsberg.sentinel.config import SentinelConfigError, load
    from teufelsberg.sentinel.monitor import Alert

    try:
        cfg = load(Path(args.sentinel_config) if args.sentinel_config else None)
    except SentinelConfigError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR
    now = datetime.now(UTC)
    if args.sentinel_cmd == "serve":
        import uvicorn

        from teufelsberg.sentinel.service import Sentinel, create_sentinel_app, create_trap_app

        configure_logging("INFO")
        try:
            sentinel = Sentinel(cfg)
        except SentinelConfigError as exc:
            print(f"configuration error: {exc}", file=sys.stderr)
            return EXIT_CONFIG_ERROR
        servers = [
            uvicorn.Server(
                uvicorn.Config(
                    create_sentinel_app(sentinel),
                    host=cfg.listen_host,
                    port=cfg.listen_port,
                    log_config=None,
                    server_header=False,
                )
            )
        ]
        if cfg.trap is not None:  # the trap the decoy source credentials point at
            tls: dict[str, Any] = {}
            if cfg.trap.tls_cert_file is not None:
                tls = {
                    "ssl_certfile": str(cfg.trap.tls_cert_file),
                    "ssl_keyfile": str(cfg.trap.tls_key_file),
                }
            servers.append(
                uvicorn.Server(
                    uvicorn.Config(
                        create_trap_app(sentinel),
                        host=cfg.listen_host,
                        port=cfg.trap.listen_port,
                        log_config=None,
                        server_header=False,
                        lifespan="off",
                        **tls,
                    )
                )
            )

        async def run_all() -> None:
            await asyncio.gather(*(server.serve() for server in servers))

        asyncio.run(run_all())
        return 0
    if args.sentinel_cmd == "maintenance":
        until = now + _duration(args.duration)
        store.set_maintenance(cfg.state_dir, until)
        print(f"maintenance until {until.isoformat()}")
        return 0
    if args.sentinel_cmd == "clear":
        from teufelsberg.sentinel.service import request_clear

        request_clear(cfg.state_dir, args.key)
        print("cleared at the next check (within 10 seconds)")
        return 0
    if args.sentinel_cmd == "release":
        from teufelsberg.sentinel.service import request_release

        st = store.load(cfg.state_dir)
        if st.share_withheld is None:
            print("the share is not kept back: nothing to release")
            return 0
        request_release(cfg.state_dir)
        print(
            "the share will be given again from the next check (within 10 seconds); "
            "this release is reported on the sentinel's channels"
        )
        return 0
    if args.sentinel_cmd == "share":
        return _sentinel_share(cfg, args)
    if args.sentinel_cmd == "test":
        from teufelsberg.sentinel.service import Sentinel

        try:
            sentinel = Sentinel(cfg)
        except SentinelConfigError as exc:
            print(f"configuration error: {exc}", file=sys.stderr)
            return EXIT_CONFIG_ERROR
        alert = Alert("test", "info", "Test message from the seetact sentinel.", now)
        failed = 0
        names = [args.channel] if args.channel else list(sentinel.channels)
        if args.channel and args.channel not in sentinel.channels:
            print(f"no channel {args.channel!r}", file=sys.stderr)
            return 1
        for name in names:
            error = asyncio.run(sentinel.send(name, sentinel.payload(alert), f"test-{name}"))
            print(f"{name}: {error or 'delivered'}")
            failed += error is not None
        return 1 if failed else 0
    st = store.load(cfg.state_dir)
    window = store.maintenance_until(cfg.state_dir)
    print(f"last heartbeat: {st.last_at or 'never'}")
    print(f"instance: {st.instance or '-'}  version: {st.version or '-'}")
    if window is not None and window >= now:
        print(f"maintenance until {window.isoformat()}")
    print(f"open alarms: {len(st.open)}")
    for key, info in sorted(st.open.items()):
        print(f"  {key}  since {info.get('since')}  {info.get('text')}")
    print(
        f"queued deliveries: {len(st.outbox)}  given up: {st.failed}  "
        f"refused heartbeats: {st.rejected}"
    )
    from teufelsberg.sentinel.sharing import SHARE_FILE

    if st.share_withheld is not None:
        print(
            f"vault share: KEPT BACK since {st.share_withheld.get('since')} "
            f"({st.share_withheld.get('reason')}); `seetact sentinel release` to give it again"
        )
    elif (cfg.state_dir / SHARE_FILE).exists():
        last = max(st.share_given.values(), default="never")
        print(f"vault share: kept, last given {last}")
    return 0


def _sentinel_share(cfg: Any, args: argparse.Namespace) -> int:
    """``seetact sentinel share import``: keep share B of a split vault key (ADR 0069)."""
    from teufelsberg.sentinel.config import read_secret
    from teufelsberg.sentinel.sharing import store_share
    from teufelsberg.shares import ShareError, decode

    text = (Path(args.file).read_text(encoding="utf-8") if args.file else sys.stdin.read()).strip()
    try:
        share, _check = decode(text)
    except ShareError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    if share.name != "B":
        print(
            f"this is share {share.name}: the sentinel keeps share B "
            "(A is seetact's, C is for recovery)",
            file=sys.stderr,
        )
        return 1
    store_share(cfg.state_dir, read_secret(cfg.secret_file, "sentinel secret"), text)
    print(
        "share B is kept, sealed with the sentinel's secret. Restart the sentinel, then "
        "delete the file you imported it from."
    )
    return 0


def cmd_watcher(args: argparse.Namespace) -> int:
    """The watcher (ADR 0065), in a third place: it expects the sentinel's beacon."""
    from teufelsberg.sentinel import state as store
    from teufelsberg.sentinel.config import SentinelConfigError, load_watcher
    from teufelsberg.sentinel.monitor import Alert

    try:
        cfg = load_watcher(Path(args.watcher_config) if args.watcher_config else None)
    except SentinelConfigError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR
    if args.watcher_cmd == "status":
        st = store.load(cfg.state_dir)
        print(f"last beacon: {st.last_at or 'never'}  sentinel start: {st.sentinel_boot or '-'}")
        print(f"open alarms: {len(st.open)}")
        for key, info in sorted(st.open.items()):
            print(f"  {key}  since {info.get('since')}  {info.get('text')}")
        print(f"queued deliveries: {len(st.outbox)}  refused beacons: {st.rejected}")
        return 0
    from teufelsberg.sentinel.watcher import Watcher, create_watcher_app

    try:
        watcher = Watcher(cfg)
    except SentinelConfigError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR
    if args.watcher_cmd == "test":
        alert = Alert("test", "info", "Test message from the seetact watcher.", datetime.now(UTC))
        names = [args.channel] if args.channel else list(watcher.channels)
        if args.channel and args.channel not in watcher.channels:
            print(f"no channel {args.channel!r}", file=sys.stderr)
            return 1
        failed = 0
        for name in names:
            error = asyncio.run(watcher.send(name, watcher.payload(alert), f"test-{name}"))
            print(f"{name}: {error or 'delivered'}")
            failed += error is not None
        return 1 if failed else 0
    import uvicorn

    configure_logging("INFO")
    uvicorn.run(
        create_watcher_app(watcher),
        host=cfg.listen_host,
        port=cfg.listen_port,
        log_config=None,
        server_header=False,
    )
    return 0


def cmd_decoy(args: argparse.Namespace) -> int:
    from teufelsberg.db.models import ApiToken, Source, User
    from teufelsberg.decoys import (
        DecoyError,
        create_decoy_account,
        create_decoy_source,
        create_decoy_token,
        is_decoy_source,
    )

    settings = _settings(args)
    held = settings.sentinel.secret
    secret = held.get_secret_value().encode() if held is not None else None

    async def go(writer: Any) -> int:
        try:
            if args.decoy_cmd == "token":
                scopes = sorted({s.strip() for s in args.scopes.split(",") if s.strip()})
                if not scopes or not set(scopes) <= {"read", "operate", "admin", "identity"}:
                    print(
                        "scopes must be a comma-separated subset of: read, operate, admin, "
                        "identity",
                        file=sys.stderr,
                    )
                    return 2
                _, raw = await create_decoy_token(writer, args.owner, args.name, scopes)
                print(raw)
                return 0
            if args.decoy_cmd == "account":
                user_id = await create_decoy_account(writer, args.login)
                print(f"decoy account {user_id} created")
                return 0
            if args.decoy_cmd == "source":
                if secret is None:
                    print(
                        "a decoy source needs the sentinel: set SEETACT_SENTINEL__URL and "
                        "SEETACT_SENTINEL__SECRET_FILE first",
                        file=sys.stderr,
                    )
                    return 1
                from teufelsberg.bootstrap import sync_sites
                from teufelsberg.ingest.registry import SourceRegistry

                sm = writer.sessionmaker
                registry = SourceRegistry(sm, writer, settings, await sync_sites(sm, settings))
                marker = await create_decoy_source(
                    writer,
                    registry,
                    secret,
                    name=args.name,
                    plugin=args.plugin,
                    site=args.site,
                    trap_url=args.trap_url,
                )
                print(f"decoy source {args.name} created, paused; at the trap it is /{marker}")
                return 0
        except DecoyError as exc:
            print(str(exc), file=sys.stderr)
            return 1
        async with writer.sessionmaker() as s:
            for t in (
                await s.scalars(
                    select(ApiToken).where(ApiToken.decoy.is_(True)).order_by(ApiToken.created_at)
                )
            ).all():
                state = "revoked" if t.revoked_at else "active"
                print(f"token    {t.id}  {t.name}  {state}")
            for u in (
                await s.scalars(select(User).where(User.decoy.is_(True)).order_by(User.created_at))
            ).all():
                state = "erased" if u.erased_at else "active"
                print(f"account  {u.id}  {'-' if u.erased_at else u.login}  {state}")
            for src in (await s.scalars(select(Source).where(Source.managed()))).all():
                if is_decoy_source(src.plugin_state, src.id, secret):
                    url = str(((src.definition or {}).get("options") or {}).get("url", ""))
                    print(f"source   {src.id}  {src.config_ref}  /{url.rsplit('/', 1)[-1]}")
        return 0

    return asyncio.run(_with_runtime(settings, go))


def cmd_user(args: argparse.Namespace) -> int:
    from teufelsberg.bootstrap import UserError, create_user, erase_user, set_user
    from teufelsberg.db.models import Site, User, UserSiteRole

    settings = _settings(args)
    password = _read_password(args) if args.user_cmd == "create" else None

    async def go(writer: Any) -> int:
        if args.user_cmd == "list":
            async with writer.sessionmaker() as s:
                rows = (await s.scalars(select(User).order_by(User.created_at))).all()
                per_site: dict[str, list[str]] = {}
                for user_id, site_name, role in await s.execute(
                    select(UserSiteRole.user_id, Site.name, UserSiteRole.role)
                    .join(Site, Site.id == UserSiteRole.site_id)
                    .order_by(Site.name)
                ):
                    per_site.setdefault(user_id, []).append(f"{site_name}:{role}")
            for u in rows:
                state = "erased" if u.erased_at else "disabled" if u.disabled else "active"
                if u.decoy:
                    state += ", decoy"
                ident = "identity" if u.identity else "-"
                sites = ",".join(per_site.get(u.id, [])) or "-"
                print(
                    f"{u.id}  {'-' if u.erased_at else u.login}  all:{u.role or '-'}  "
                    f"{sites}  {ident}  {state}"
                )
            return 0
        try:
            if args.user_cmd == "create":
                assert password is not None
                user_id = await create_user(
                    writer,
                    args.login,
                    password,
                    args.role,
                    args.identity,
                    actor="cli",
                    site=args.site,
                )
                print(f"user {user_id} created")
            elif args.user_cmd == "set":
                identity = None if args.identity is None else args.identity == "on"
                emergency = None if args.break_glass is None else args.break_glass == "on"
                user_id = await set_user(
                    writer,
                    args.login,
                    "cli",
                    role=args.role,
                    identity=identity,
                    site=args.site,
                    break_glass=emergency,
                )
                print(f"user {user_id} changed")
            else:
                user_id = await erase_user(writer, args.login, actor="cli")
                print(f"user {user_id} erased")
        except UserError as exc:
            print(str(exc), file=sys.stderr)
            return 1
        return 0

    return asyncio.run(_with_runtime(settings, go))


def cmd_model(args: argparse.Namespace) -> int:
    """``seetact model status|install --from DIR``: the local helper model (ADR 0064)."""
    from pathlib import Path

    from teufelsberg.embed import model as embed_model
    from teufelsberg.embed.model import ModelError, install_from, model_dir, verify
    from teufelsberg.embed.service import runtime_installed

    settings = _settings(args)
    if args.model_cmd == "install":
        try:
            install_from(Path(args.source), settings.data_dir)
        except ModelError as exc:
            print(f"not installed: {exc}", file=sys.stderr)
            return 1
        spec = embed_model.BGE_SMALL
        print(f"{spec.repository} installed and checked; turn it on in Settings, AI")
        return 0
    spec = embed_model.BGE_SMALL
    directory = model_dir(settings.data_dir)
    wrong = verify(directory)
    print(f"model: {spec.repository} ({spec.license}), revision {spec.revision}")
    print(f"files: {directory}: {'checked' if wrong is None else wrong}")
    print(f"runtime (onnxruntime): {'installed' if runtime_installed() else 'not installed'}")
    return 0


def cmd_access(args: argparse.Namespace) -> int:
    """``seetact access local-sign-in on``: the way back in from the host (ADR 0063)."""
    from teufelsberg.evidence.chain import GLOBAL_CHAIN
    from teufelsberg.settings_store import SettingsStore

    settings = _settings(args)

    async def go(writer: Any) -> int:
        store = SettingsStore(writer.sessionmaker, settings)
        await store.load()
        if store.local_sign_in_origin() == "config":
            print(
                "auth.local_sign_in is set in the configuration file: change it there",
                file=sys.stderr,
            )
            return 1
        changed = await store.set_local_sign_in(True, store.local_sign_in_revision(), "cli")
        if changed:
            await writer.append_audit(
                chain_id=GLOBAL_CHAIN,
                site_id=None,
                actor_type="system",
                actor_id="cli",
                action="auth.local_sign_in_changed",
                subject="auth",
                details={"on": True, "sessions_ended": 0},
            )
        print("sign-in with a password is on" + ("" if changed else " already"))
        return 0

    return asyncio.run(_with_runtime(settings, go))


def cmd_tls(args: argparse.Namespace) -> int:
    """The certificate seetact serves (ADR 0046): made now if it is due, then described."""
    from teufelsberg.tls import prepare

    settings = _settings(args)
    try:
        tls = prepare(settings)
    except ConfigError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR
    if tls is None:
        print("HTTPS is off (server.tls.mode is off): a reverse proxy serves it, or nothing does")
        return 0
    if args.pem:
        print(tls.pem(), end="")
        return 0
    print(f"mode         {tls.mode}")
    print(f"sha-256      {tls.fingerprint}")
    print(f"valid until  {tls.not_after:%Y-%m-%d %H:%M} UTC")
    print(f"names        {', '.join(tls.names) or '-'}")
    print(f"certificate  {tls.cert_file}")
    return 0


def cmd_geoip(args: argparse.Namespace) -> int:
    from datetime import UTC, datetime

    from teufelsberg import geoip

    settings = _settings(args)
    if not settings.geoip.enabled:
        print("geolocation is off (geoip.enabled is false)")
        return 0
    kinds: list[tuple[Any, Any]] = [("location", settings.geoip.file)]
    if settings.geoip.organisation:
        kinds.append(("organisation", settings.geoip.asn_file))
    failed = False
    for kind, own in kinds:
        geo = geoip.GeoIP(settings.geoip, settings.data_dir, kind=kind)
        geo.load()
        print(f"[{'locations' if kind == 'location' else 'organisations'}]")
        if args.geoip_cmd == "update":
            if own is not None:
                print(f"uses a local file ({own}); seetact never replaces it")
            else:

                async def go(geo: Any = geo) -> None:
                    async with geoip.client() as http:
                        await geo.update(http, datetime.now(UTC), force=True)

                asyncio.run(go())
                failed = failed or bool(geo.status()["last_error"])
        for key, value in geo.status().items():
            print(f"{key}: {value if value is not None else '-'}")
    return 1 if failed else 0


def cmd_display(args: argparse.Namespace) -> int:
    from teufelsberg import display

    settings = _settings(args)

    async def go(writer: Any) -> int:
        if args.display_cmd == "list":
            async with writer.sessionmaker() as s:
                for d in await display.listing(s):
                    state = "revoked" if d["revoked_at"] else "active"
                    seen = d["last_used_at"] or "never"
                    print(f"{d['name']}  {d['site']}  {state}  last seen {seen}")
            return 0
        try:
            await display.revoke(writer, args.name, "system", "cli", None)
        except display.DisplayError:
            print(f"no active display {args.name!r}", file=sys.stderr)
            return 1
        print(f"display {args.name} revoked")
        return 0

    return asyncio.run(_with_runtime(settings, go))


def cmd_token(args: argparse.Namespace) -> int:
    from teufelsberg.auth.scopes import load_access
    from teufelsberg.auth.tokens import create_token
    from teufelsberg.db.models import ApiToken, Site, User
    from teufelsberg.evidence.chain import GLOBAL_CHAIN

    settings = _settings(args)

    async def go(writer: Any) -> int:
        sm = writer.sessionmaker
        if args.token_cmd == "create":  # noqa: S105 - subcommand name
            scopes = sorted({s.strip() for s in args.scopes.split(",") if s.strip()})
            if not scopes or not set(scopes) <= {"read", "operate", "admin", "identity"}:
                print(
                    "scopes must be a comma-separated subset of: read, operate, admin, identity",
                    file=sys.stderr,
                )
                return 2
            async with sm.begin() as s:
                user = (
                    await s.execute(select(User).where(User.login == args.user))
                ).scalar_one_or_none()
                if user is None:
                    print(f"no such user {args.user!r}", file=sys.stderr)
                    return 1
                site_ids = None
                if args.site:
                    known = {site.name: site.id for site in await s.scalars(select(Site))}
                    access = await load_access(s, user)
                    site_ids = []
                    for name in sorted(set(args.site)):
                        site_id = known.get(name)
                        if site_id is None or (
                            access.sites is not None and site_id not in access.sites
                        ):
                            print(f"{args.user} has no role on a site {name!r}", file=sys.stderr)
                            return 1
                        site_ids.append(site_id)
                token, raw = await create_token(
                    s, user_id=user.id, name=args.name, scopes=scopes, site_ids=site_ids
                )
            await writer.append_audit(
                chain_id=GLOBAL_CHAIN,
                site_id=None,
                actor_type="system",
                actor_id="cli",
                action="token.created",
                subject=f"token:{token.id}",
                details={"scopes": scopes, "sites": sorted(set(args.site)) if args.site else None},
            )
            print(raw)
            return 0
        if args.token_cmd == "list":  # noqa: S105 - subcommand name
            async with sm() as s:
                names = {site.id: site.name for site in await s.scalars(select(Site))}
                for t in (
                    await s.execute(select(ApiToken).order_by(ApiToken.created_at))
                ).scalars():
                    state = "revoked" if t.revoked_at else "active"
                    if t.decoy:
                        state += ", decoy"
                    sites = (
                        "all sites"
                        if t.site_ids is None
                        else ",".join(sorted(names.get(x, "?") for x in t.site_ids))
                    )
                    print(f"{t.id}  {t.name}  {','.join(t.scopes)}  {sites}  {state}")
            return 0
        from datetime import UTC, datetime

        async with sm.begin() as s:
            token = await s.get(ApiToken, args.token_id)
            if token is None:
                print("token not found", file=sys.stderr)
                return 1
            token.revoked_at = token.revoked_at or datetime.now(UTC)
        await writer.append_audit(
            chain_id=GLOBAL_CHAIN,
            site_id=None,
            actor_type="system",
            actor_id="cli",
            action="token.revoked",
            subject=f"token:{args.token_id}",
            details={},
        )
        print("revoked")
        return 0

    return asyncio.run(_with_runtime(settings, go))


COPY_HINT = (
    "Copy the token as plain text: it is printed once, and a token never contains "
    "'\\' or spaces. Check it with: seetact source-token check {name}"
)


async def _rotate(writer: Any, settings: Settings, src: Any, args: argparse.Namespace) -> int:
    """New token with a fresh setup; the old one runs out after the grace period."""
    from datetime import UTC, datetime, timedelta

    from teufelsberg.ingest.liveness import heartbeat_step
    from teufelsberg.ingest.sources import validate_options
    from teufelsberg.ingest.tokens import RotationError, audit_rotation, rotate_ingest_token
    from teufelsberg.plugins.api import endpoint_url
    from teufelsberg.plugins.registry import load_plugin

    if src.status == "retired":
        print("the source is retired; restore it first", file=sys.stderr)
        return 1
    if not 0 <= args.grace_hours <= 168:
        print("--grace-hours: 0 to 168", file=sys.stderr)
        return 2
    async with writer.sessionmaker.begin() as s:
        try:
            rotation = await rotate_ingest_token(
                s,
                source_id=src.id,
                site_id=src.site_id,
                token_id=args.token,
                created_by="cli",
                grace=timedelta(hours=args.grace_hours),
                name=args.name,
                now=datetime.now(UTC),
            )
        except RotationError as exc:
            print(f"error: {exc}", file=sys.stderr)
            for t in exc.candidates:
                print(f"  --token {t.id}  ({t.name})", file=sys.stderr)
            return 1
    await audit_rotation(writer, src.site_id, src.config_ref, rotation, "system", "cli")
    plugin = load_plugin(src.plugin_type)
    options = validate_options(plugin, (src.definition or {}).get("options", {}))
    url = endpoint_url(settings.server.public_url, src.config_ref)
    _print_setup([*plugin().setup(url, rotation.raw, options), heartbeat_step(url, rotation.raw)])
    old = rotation.old
    if old.revoked_at is not None:
        print(f"The old token {old.name!r} is revoked.", file=sys.stderr)
    else:
        print(
            f"The old token {old.name!r} stays valid until {old.expires_at:%Y-%m-%d %H:%M} UTC; "
            "replace it in the tool before then.",
            file=sys.stderr,
        )
    print(
        "The new token is embedded above and shown only now. Copy the blocks as plain text.",
        file=sys.stderr,
    )
    return 0


def cmd_source_token(args: argparse.Namespace) -> int:
    """Ingest tokens of push sources (ADR 0020). Works on sources the server has
    registered; the YAML is not reconciled here, so a CLI run with a different
    configuration never changes the server's sources."""
    from datetime import UTC, datetime, timedelta

    from teufelsberg.db.models import IngestToken, Source
    from teufelsberg.ingest.tokens import (
        create_ingest_token,
        hash_ingest_token,
        is_well_formed,
    )

    settings = _settings(args)

    async def go(writer: Any) -> int:
        sm = writer.sessionmaker
        async with sm() as s:
            src = (
                await s.execute(
                    select(Source).where(Source.config_ref == args.source, Source.managed())
                )
            ).scalar_one_or_none()
        if src is None or src.mode != "push":
            print(
                f"no push source named {args.source!r}; YAML sources are registered when "
                "the server starts, API sources with `seetact source create`",
                file=sys.stderr,
            )
            return 1
        if args.source_token_cmd == "create":  # noqa: S105 - subcommand name
            if src.status == "retired":
                print("the source is retired; restore it first", file=sys.stderr)
                return 1
            expires = (
                datetime.now(UTC) + timedelta(days=args.expires_days) if args.expires_days else None
            )
            async with sm.begin() as s:
                token, raw = await create_ingest_token(
                    s,
                    site_id=src.site_id,
                    source_id=src.id,
                    name=args.name,
                    created_by="cli",
                    expires_at=expires,
                )
            await writer.append_audit(
                chain_id=src.site_id,
                site_id=src.site_id,
                actor_type="system",
                actor_id="cli",
                action="ingest_token.created",
                subject=f"source:{src.config_ref}",
                details={
                    "token_id": token.id,
                    "name": token.name,
                    "expires_at": expires.isoformat() if expires else None,
                },
            )
            print(raw)  # alone on stdout, so it can be piped
            print(COPY_HINT.format(name=src.config_ref), file=sys.stderr)
            return 0
        if args.source_token_cmd == "rotate":  # noqa: S105 - subcommand name
            return await _rotate(writer, settings, src, args)
        if args.source_token_cmd == "check":  # noqa: S105 - subcommand name
            supplied = sys.stdin.readline().strip().removeprefix("Bearer ").strip()
            return await _check_token(sm, src, supplied, hash_ingest_token, is_well_formed)
        if args.source_token_cmd == "list":  # noqa: S105 - subcommand name
            async with sm() as s:
                rows = (
                    await s.execute(
                        select(IngestToken)
                        .where(IngestToken.source_id == src.id)
                        .order_by(IngestToken.created_at)
                    )
                ).scalars()
                now = datetime.now(UTC)
                for t in rows:
                    if t.revoked_at:
                        state = "revoked"
                    elif t.expires_at is not None and t.expires_at <= now:
                        state = "expired"
                    elif t.expires_at is not None:
                        state = f"active, expires {t.expires_at:%Y-%m-%d %H:%M} UTC"
                    else:
                        state = "active"
                    if t.replaced_by:
                        state += f", replaced by {t.replaced_by}"
                    print(f"{t.id}  {t.name}  {state}  last used {t.last_used_at or '-'}")
            return 0
        async with sm.begin() as s:
            token = await s.get(IngestToken, args.token_id)
            if token is None or token.source_id != src.id:
                print("token not found", file=sys.stderr)
                return 1
            token.revoked_at = token.revoked_at or datetime.now(UTC)
        await writer.append_audit(
            chain_id=src.site_id,
            site_id=src.site_id,
            actor_type="system",
            actor_id="cli",
            action="ingest_token.revoked",
            subject=f"source:{src.config_ref}",
            details={"token_id": args.token_id},
        )
        print("revoked")
        return 0

    return asyncio.run(_with_runtime(settings, go))


async def _check_token(
    sm: Any,
    src: Any,
    supplied: str,
    hash_token: Callable[[str], str],
    well_formed: Callable[[str], bool],
) -> int:
    """Say what is wrong with a token without ever printing it."""
    from datetime import UTC, datetime

    from teufelsberg.db.models import IngestToken

    async def lookup(raw: str) -> Any:
        async with sm() as s:
            return (
                await s.execute(
                    select(IngestToken).where(IngestToken.token_hash == hash_token(raw))
                )
            ).scalar_one_or_none()

    if not supplied:
        print("no token on standard input", file=sys.stderr)
        return 2
    if not well_formed(supplied):
        stray = sorted({c for c in supplied if not (c.isalnum() or c in "_-")})
        shown = " ".join(repr(c) for c in stray) or "none"
        print(
            f"not a well-formed token: {len(supplied)} characters (expected 47, "
            f"starting with tbi_); unexpected characters: {shown}"
        )
        cleaned = "".join(c for c in supplied if c.isalnum() or c in "_-")
        if cleaned != supplied and well_formed(cleaned) and await lookup(cleaned) is not None:
            print("without them it is valid: the copy added them (e.g. a Markdown-aware app)")
        return 1
    token = await lookup(supplied)
    if token is None:
        print("unknown token: it was never issued, or it was mistyped")
        return 1
    if token.source_id != src.id:
        print("this token belongs to another source")
        return 1
    if token.revoked_at is not None:
        print(f"token {token.name!r} is revoked")
        return 1
    if token.expires_at is not None and token.expires_at <= datetime.now(UTC):
        print(f"token {token.name!r} has expired")
        return 1
    print(f"token {token.name!r} is valid for source {src.config_ref!r}")
    return 0


def _option_value(raw: str) -> Any:
    try:
        return json.loads(raw)
    except ValueError:
        return raw


def _print_setup(steps: list[Any]) -> None:
    for number, step in enumerate(steps, 1):
        where = f" ({step.filename})" if step.filename else ""
        print(f"=== {number}. {step.title}{where} ===")
        print(step.content.rstrip("\n"))
        print()


WATCH_POLL_S = 2.0


async def _watch(sm: Any, name: str, wait: float) -> int:
    """Print the onboarding status, polling up to ``wait`` seconds while it is still
    waiting or rejected (the operator may be fixing it meanwhile). 0 once received."""
    from teufelsberg.db.models import Source
    from teufelsberg.ingest.onboarding import describe, onboarding_status

    deadline = asyncio.get_running_loop().time() + wait
    last = ""
    while True:
        async with sm() as s:
            row = (
                await s.execute(select(Source).where(Source.config_ref == name, Source.managed()))
            ).scalar_one_or_none()
            if row is None or row.mode != "push":
                print("push source not found", file=sys.stderr)
                return 1
            status = await onboarding_status(s, row)
        assert status is not None  # no token_id given
        line = describe(status, name)
        if line != last:
            print(line, flush=True)
            last = line
        if status.status == "received":
            return 0
        if asyncio.get_running_loop().time() >= deadline:
            return 1
        await asyncio.sleep(WATCH_POLL_S)


def cmd_source_status(args: argparse.Namespace) -> int:
    """Onboarding status: waiting, received, or rejected with what to fix."""
    settings = _settings(args)

    async def go(writer: Any) -> int:
        return await _watch(writer.sessionmaker, args.name, args.wait)

    return asyncio.run(_with_runtime(settings, go))


def cmd_source_connect(args: argparse.Namespace) -> int:
    """One step: create the source if needed, issue a token, print ready-to-paste
    setup with the token embedded."""
    from teufelsberg.bootstrap import sync_sites
    from teufelsberg.db.models import Source
    from teufelsberg.ingest.liveness import heartbeat_step
    from teufelsberg.ingest.registry import SourceError, SourceRegistry
    from teufelsberg.ingest.sources import validate_options
    from teufelsberg.ingest.tokens import create_ingest_token
    from teufelsberg.plugins.api import endpoint_url
    from teufelsberg.plugins.registry import load_plugin

    settings = _settings(args)

    async def go(writer: Any) -> int:
        sm = writer.sessionmaker
        async with sm() as s:
            row = (
                await s.execute(
                    select(Source).where(Source.config_ref == args.name, Source.managed())
                )
            ).scalar_one_or_none()
        if row is None:
            data: dict[str, Any] = {"name": args.name, "plugin": args.plugin, "site": args.site}
            if args.allowed_ip:
                data["allowed_ips"] = args.allowed_ip
            if args.sender or args.sender_cert:
                data["senders"] = _senders(args)
            options = {}
            for item in args.option or []:
                key, sep, value = item.partition("=")
                if not sep:
                    print(f"--option {key}: expected key=value", file=sys.stderr)
                    return 2
                options[key] = _option_value(value)
            if options:
                data["options"] = options
            registry = SourceRegistry(sm, writer, settings, await sync_sites(sm, settings))
            try:
                row = await registry.create(data, "cli")
            except SourceError as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 1
        elif row.plugin_type != args.plugin:
            print(
                f"error: {args.name} exists with plugin {row.plugin_type}, not {args.plugin}",
                file=sys.stderr,
            )
            return 1
        elif row.status == "retired":
            print(f"error: {args.name} is retired; restore it first", file=sys.stderr)
            return 1
        if row.mode == "syslog":  # no token: the device is bound by address or certificate
            plugin = load_plugin(row.plugin_type)
            options = validate_options(plugin, (row.definition or {}).get("options", {}))
            url = endpoint_url(settings.server.public_url, row.config_ref)
            _print_setup(plugin().setup(url, "", options))
            print(
                "Syslog needs no token: only the senders of this source are accepted.",
                file=sys.stderr,
            )
            return 0
        if row.mode != "push":
            print(f"created {args.name}; pull sources need no token")
            return 0
        async with sm.begin() as s:
            token, raw = await create_ingest_token(
                s,
                site_id=row.site_id,
                source_id=row.id,
                name=args.token_name,
                created_by="cli",
            )
        await writer.append_audit(
            chain_id=row.site_id,
            site_id=row.site_id,
            actor_type="system",
            actor_id="cli",
            action="ingest_token.created",
            subject=f"source:{row.config_ref}",
            details={"token_id": token.id, "name": token.name, "expires_at": None},
        )
        plugin = load_plugin(row.plugin_type)
        options = validate_options(plugin, (row.definition or {}).get("options", {}))
        url = endpoint_url(settings.server.public_url, row.config_ref)
        _print_setup([*plugin().setup(url, raw, options), heartbeat_step(url, raw)])
        print(
            "The token is embedded above and shown only now. Copy the blocks as plain text.",
            file=sys.stderr,
        )
        if settings.server.public_url is None:
            print(
                "Set server.public_url to have the real address instead of the placeholder.",
                file=sys.stderr,
            )
        if args.wait:
            print(f"Watching for up to {args.wait:g} s; Ctrl-C to stop.", file=sys.stderr)
            return await _watch(sm, row.config_ref, args.wait)
        return 0

    return asyncio.run(_with_runtime(settings, go))


def _senders(args: argparse.Namespace) -> dict[str, list[str]]:
    """``--sender`` and ``--sender-cert`` as a source's ``senders`` (ADR 0032)."""
    return {"addresses": list(args.sender or []), "cert_sha256": list(args.sender_cert or [])}


def cmd_source(args: argparse.Namespace) -> int:
    """Sources (ADR 0020). Changes apply to API sources only and reach a running server
    within its refresh interval; the YAML is not reconciled here, so a CLI run with a
    different configuration can never retire the server's sources."""
    from teufelsberg.bootstrap import sync_sites
    from teufelsberg.db.models import IngestToken, Site, Source
    from teufelsberg.ingest.registry import SourceError, SourceRegistry, public

    settings = _settings(args)

    async def go(writer: Any) -> int:
        sm = writer.sessionmaker
        registry = SourceRegistry(sm, writer, settings, await sync_sites(sm, settings))
        try:
            if args.source_cmd == "create":
                data: dict[str, Any] = {"name": args.name, "plugin": args.plugin, "site": args.site}
                if args.allowed_ip:
                    data["allowed_ips"] = args.allowed_ip
                if args.sender or args.sender_cert:
                    data["senders"] = _senders(args)
                if args.disabled:
                    data["enabled"] = False
                options = {}
                for item in args.option or []:
                    key, sep, value = item.partition("=")
                    if not sep:
                        print(f"--option {key}: expected key=value", file=sys.stderr)
                        return 2
                    options[key] = _option_value(value)
                if options:
                    data["options"] = options
                await registry.create(data, "cli")
                print(
                    f"created {args.name}; create its token with: source-token create {args.name}"
                )
                return 0
            if args.source_cmd == "credential":
                if args.credential_cmd == "set":
                    value = sys.stdin.read().strip()  # never from argv: it would show in ps
                    if not value:
                        print("error: give the value on standard input", file=sys.stderr)
                        return 2
                    await registry.set_credential(args.name, args.option, value, "cli")
                    print(f"stored {args.option} for {args.name}")
                else:
                    await registry.clear_credential(args.name, args.option, "cli")
                    print(f"cleared {args.option} for {args.name}")
                return 0
            if args.source_cmd == "senders":
                if args.sender or args.sender_cert:
                    row = await registry.update(args.name, {"senders": _senders(args)}, "cli")
                else:
                    async with sm() as s:
                        row = await s.scalar(
                            select(Source).where(Source.config_ref == args.name, Source.managed())
                        )
                    if row is None:
                        print(f"error: no source named {args.name}", file=sys.stderr)
                        return 1
                if row.mode != "syslog":
                    print(f"error: {args.name} is not a syslog source", file=sys.stderr)
                    return 1
                senders = (row.definition or {}).get("senders") or {}
                for address in senders.get("addresses") or []:
                    print(ipaddress.ip_network(str(address), strict=False))
                for fp in senders.get("cert_sha256") or []:
                    print(f"certificate {fp}")
                return 0
            if args.source_cmd == "retire":
                await registry.retire(args.name, "cli")
                print(f"retired {args.name}")
                return 0
            if args.source_cmd == "restore":
                await registry.restore(args.name, "cli")
                print(f"restored {args.name}")
                return 0
        except SourceError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        async with sm() as s:
            sites = {site.id: site.name for site in (await s.execute(select(Site))).scalars()}
            counts = dict(
                (
                    await s.execute(
                        select(IngestToken.source_id, func.count())
                        .where(IngestToken.revoked_at.is_(None))
                        .group_by(IngestToken.source_id)
                    )
                ).all()
            )
            query = select(Source).where(Source.managed()).order_by(Source.config_ref)
            if args.source_cmd == "show":
                query = query.where(Source.config_ref == args.name)
            rows = (await s.execute(query)).scalars().all()
        if args.source_cmd == "show":
            if not rows:
                print("source not found", file=sys.stderr)
                return 1
            row = rows[0]
            data = public(row, sites.get(row.site_id), int(counts.get(row.id, 0)))
            data["definition"] = row.definition or {}
            print(json.dumps(data, indent=2, sort_keys=True))
            return 0
        for row in rows:
            print(
                f"{row.config_ref:<24} {row.origin:<8} {row.status:<9} "
                f"rev {row.revision:<4} tokens {int(counts.get(row.id, 0))}"
            )
        return 0

    return asyncio.run(_with_runtime(settings, go))


def cmd_rules(args: argparse.Namespace) -> int:
    """List correlation rules or run their examples (no database, no configuration)."""
    from teufelsberg.engine.correlation.rules import load_rules
    from teufelsberg.engine.correlation.testing import run_rule_tests

    directory = Path(args.directory) if args.directory else None
    try:
        rules = load_rules(directory)
    except ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR
    if args.rules_cmd == "export":
        from teufelsberg.engine.correlation.sigma import dump

        out = Path(args.out) if args.out else None
        for r in rules:
            text = dump(r)
            if out is None:
                print("---\n" + text if r is not rules[0] else text, end="")
            else:
                out.mkdir(parents=True, exist_ok=True)
                (out / f"{r.id}.yml").write_text(text, encoding="utf-8")
        if out is not None:
            print(f"{len(rules)} rules written to {out}", file=sys.stderr)
        return 0
    if args.rules_cmd == "bench" and args.worst_case:
        import json

        from teufelsberg.engine.correlation.budget import worst_case

        if args.sample < 1 or args.sites < 1:
            print("error: --sample and --sites must be at least 1", file=sys.stderr)
            return EXIT_CONFIG_ERROR
        data = worst_case(rules, args.sample).public(args.sites)
        if args.json:
            print(json.dumps(data, indent=2))
            return 0
        print(
            f"worst case: {data['total_mib']} MiB for {args.sites} site(s), "
            f"measured on {args.sample} groups per rule"
        )
        for rid, c in data["rules"].items():  # type: ignore[attr-defined]
            print(
                f"  {rid}: {c['worst_mib']} MiB ({c['max_groups']} groups x "
                f"{c['bytes_per_group']} B, {c['entries_per_group']} entries per group)"
            )
        return 0
    if args.rules_cmd == "bench":
        import json

        from teufelsberg.engine.correlation.bench import run

        if args.events < 1 or args.actors < 1:
            print("error: --events and --actors must be at least 1", file=sys.stderr)
            return EXIT_CONFIG_ERROR
        report = run(rules, args.events, args.actors, args.seed).public()
        if args.json:
            print(json.dumps(report, indent=2))
            return 0
        print(
            f"{report['events']} events from {report['actors']} actors in {report['seconds']} s: "
            f"{report['events_per_s']} events/s, peak {report['peak_memory_kib']} KiB, "
            f"{report['groups']} groups, {report['open_hits']} open hits"
        )
        for rid, n in report["rules"].items():
            print(
                f"  {rid}: {n['hits']} hits, {n['refreshes']} refreshes, "
                f"{n['saturations']} saturations"
            )
        return 0
    if args.rules_cmd == "list":
        from teufelsberg.engine.correlation.coverage import requirements

        for r in rules:
            tactic = f"  [{r.attack_tactic}]" if r.attack_tactic else ""
            print(f"{r.id}  {r.type}  v{r.schema_version}  {r.title}{tactic}")
            for need in requirements(r):  # what a source must be or report to feed it
                if need.detection in r.chained:
                    print(f"    {need.detection}: hits of that rule")
                    continue
                ways = []
                for way in need.ways:
                    parts = []
                    if way.source_classes:
                        parts.append("class " + "|".join(way.source_classes))
                    if way.attributes:
                        parts.append("reports " + ", ".join(way.attributes))
                    ways.append(" and ".join(parts) or "any source")
                print(f"    {need.detection}: {' or '.join(ways)}")
        return 0
    failures = [f for r in rules for f in run_rule_tests(r, rules)]
    for line in failures:
        print(line)
    total = sum(len(r.tests) for r in rules)
    print(f"{len(rules)} rules, {total} examples, {len(failures)} failed", file=sys.stderr)
    return 1 if failures else 0


def cmd_scenario(args: argparse.Namespace) -> int:
    """Run synthetic scenarios through the level and correlation engines (no database)."""
    from teufelsberg.engine.config import load_engine_config
    from teufelsberg.engine.correlation.rules import load_rules
    from teufelsberg.engine.scenarios import check, load_scenarios, run_scenario

    try:
        config = load_engine_config(Path(args.config) if args.config else None)
        rules = load_rules(Path(args.rules) if args.rules else None)
        scenarios = load_scenarios(Path(args.directory) if args.directory else None)
    except ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR
    if args.scenario_cmd == "list":
        for s in scenarios:
            gap = "  (known gap)" if s.known_gap else ""
            print(f"{s.name}  {s.duration_s // 3600} h  {s.description}{gap}")
        return 0
    selected = [s for s in scenarios if not args.name or s.name == args.name]
    if not selected:
        print(f"no scenario named {args.name!r}", file=sys.stderr)
        return 1
    failed = 0
    report: list[dict[str, Any]] = []
    for s in selected:
        timeline = run_scenario(s, config, rules)
        fails = check(s, timeline)
        failed += bool(fails) and not s.known_gap
        report.append(
            {
                "scenario": s.name,
                "levels": [
                    [str(w - timeline.start), v] for w, v in timeline.levels if w >= timeline.start
                ],
                "correlations": [[str(w - timeline.start), r] for w, r in timeline.correlations],
                "share_at_or_below_2": round(timeline.share_at_or_below(2), 3),
                "final": [timeline.final_level, timeline.final_confidence],
                "failures": fails,
                "known_gap": s.known_gap,
            }
        )
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for r in report:
            status = (
                "known gap"
                if r["known_gap"] and r["failures"]
                else ("FAIL" if r["failures"] else "ok")
            )
            print(
                f"{r['scenario']}: {status}; levels {r['levels']}; "
                f"<=2 for {r['share_at_or_below_2']:.0%} of the time"
            )
            for line in r["failures"]:
                print(f"  {line}")
    return 1 if failed else 0


def cmd_actions(args: argparse.Namespace) -> int:
    """The kill switch (ADR 0007): a running server reads it before each execution."""
    from teufelsberg.db.models import ActionExecution
    from teufelsberg.executions import set_switch, switch_on

    settings = _settings(args)

    async def go(writer: Any) -> int:
        rt = SimpleNamespace(sessionmaker=writer.sessionmaker, writer=writer)
        if args.actions_cmd in ("stop", "resume"):
            on = args.actions_cmd == "resume"
            changed = await set_switch(rt, on, "system", "cli")  # type: ignore[arg-type]
            state = "run" if on else "are stopped: nothing new runs"
            print(f"approved actions {state}" + ("" if changed else " (already)"))
            return 0
        on = await switch_on(rt)  # type: ignore[arg-type]
        async with writer.sessionmaker() as s:
            rows = (
                await s.execute(
                    select(ActionExecution.state, func.count())
                    .where(ActionExecution.state.in_(("queued", "held", "executing", "succeeded")))
                    .group_by(ActionExecution.state)
                )
            ).all()
        counts = {state: n for state, n in rows}
        print(f"approved actions: {'run' if on else 'stopped'}")
        print(
            f"in place: {counts.get('succeeded', 0)}; running: {counts.get('executing', 0)}; "
            f"waiting: {counts.get('queued', 0)}; held: {counts.get('held', 0)}"
        )
        return 0

    return asyncio.run(_with_runtime(settings, go))


def cmd_actuator(args: argparse.Namespace) -> int:
    """Actuators (ADR 0072). A credential set here reaches a running server at its next
    pass of the actions (at most a few seconds)."""
    from teufelsberg.actuators import ActuatorStore, ActuatorStoreError
    from teufelsberg.bootstrap import sync_sites

    settings = _settings(args)

    async def go(writer: Any) -> int:
        sm = writer.sessionmaker
        store = ActuatorStore(sm, writer.vault, settings, await sync_sites(sm, settings))
        await store.load()
        try:
            if args.actuator_cmd == "list":
                for row in store.public():
                    state = "enabled" if row["enabled"] else "off"
                    if row["dry_run"]:
                        state += ", dry run"
                    missing = [k for k, c in row["credentials"].items() if not c["set"]]
                    extra = f"  credential missing: {', '.join(missing)}" if missing else ""
                    extra += f"  error: {row['error']}" if row["error"] else ""
                    print(
                        f"{row['name']}  {row['plugin']}  site {row['site']}  {row['origin']}  "
                        f"{state}  actions: {', '.join(row['actions'])}{extra}"
                    )
                return 0
            if args.actuator_cmd == "check":
                result = await store.check(args.name)
                print(f"{args.name}: " + ("ok" if result.ok else f"failed: {result.code}"))
                return 0 if result.ok else 1
            if args.credential_cmd == "set":
                value = sys.stdin.read().strip()  # never from argv: it would show in ps
                if not value:
                    print("error: give the value on standard input", file=sys.stderr)
                    return 2
                await store.set_credential(args.name, args.option, value, "cli")
                site_id = store.get(args.name).site_id
                await writer.append_audit(
                    chain_id=site_id,
                    site_id=site_id,
                    actor_type="system",
                    actor_id="cli",
                    action="actuator.credential_set",
                    subject=f"actuator:{args.name}",
                    details={"option": args.option},
                )
                print(f"stored {args.option} for {args.name}")
            else:
                site_id = store.get(args.name).site_id
                if await store.clear_credential(args.name, args.option, "cli"):
                    await writer.append_audit(
                        chain_id=site_id,
                        site_id=site_id,
                        actor_type="system",
                        actor_id="cli",
                        action="actuator.credential_cleared",
                        subject=f"actuator:{args.name}",
                        details={"option": args.option},
                    )
                print(f"cleared {args.option} for {args.name}")
            return 0
        except ActuatorStoreError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1

    return asyncio.run(_with_runtime(settings, go))


def cmd_notify(args: argparse.Namespace) -> int:
    """List notification channels, or send a test notification now (ADR 0028)."""
    from teufelsberg.notify.channels import load_channels, send
    from teufelsberg.notify.event import sample_event
    from teufelsberg.notify.store import ChannelStore

    settings = _settings(args)
    try:
        channels = load_channels(settings)
    except ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR

    async def go(writer: Any) -> int:
        # the channels created from the UI or the API too (ADR 0045)
        store = ChannelStore(writer.sessionmaker, writer.vault, settings, channels)
        await store.load()
        if args.notify_cmd == "list":
            for row in store.public():
                sites = ", ".join(row["sites"]) or "all sites"
                state = "" if row["usable"] else "  (not usable: a secret is missing)"
                print(
                    f"{row['name']}  {row['kind']}  {row['origin']}  {sites}  "
                    f"changes: {', '.join(row['changes'])}  min_level {row['min_level']}{state}"
                )
            return 0
        channel = channels.get(args.channel)
        if channel is None:
            print(f"no usable notification channel named {args.channel!r}", file=sys.stderr)
            return 1
        site = channel.settings.sites[0] if channel.settings.sites else settings.sites[0].name
        event = sample_event(site, datetime.now(UTC), settings.server.public_url)
        error = await send(channel, event, "test")
        if error is None:
            print(f"{channel.name}: test notification delivered")
            return 0
        print(f"{channel.name}: delivery failed: {error}", file=sys.stderr)
        return 1

    return asyncio.run(_with_runtime(settings, go))


def cmd_ai(args: argparse.Namespace) -> int:
    """List AI connections and roles, or test one connection (ADR 0047)."""
    from teufelsberg.ai.connections import AiStore
    from teufelsberg.ai.spec import AiError

    settings = _settings(args)

    async def go(writer: Any) -> int:
        store = AiStore(writer.sessionmaker, writer.vault, settings)
        await store.load()
        now = datetime.now(UTC)
        if args.ai_cmd == "eval":
            return await _ai_eval(store, args, now)
        if args.ai_cmd == "audit":
            return await _ai_audit(writer, args)
        if args.ai_cmd == "list":
            for row in await store.public(now):
                b = row["budget"]
                where = row["location_label"] + (" (declared)" if row["location_declared"] else "")
                state = "" if row["usable"] else "  (not usable: the key is missing)"
                roles = f"  roles: {', '.join(row['roles'])}" if row["roles"] else ""
                print(
                    f"{row['name']}  {row['origin']}  {row['kind']}  {row['model']}  {where}  "
                    f"tokens {b['tokens']:,}/{b['monthly_tokens']:,} ({b['state']})"
                    f"{roles}{state}"
                )
            for role, models in store.roles_view()["roles"].items():
                chosen = (
                    ", ".join(f"{m['connection']}/{m['model'] or 'default'}" for m in models)
                    or "off"
                )
                limit = store.role_budgets.get(role)
                used = await store.role_used(role, now)
                own = f"{used:,}/{limit:,}" if limit else f"{used:,}, no limit of its own"
                print(f"role {role}: {chosen}  tokens this month {own}")
            return 0
        try:
            result = await store.test(args.connection, now)
        except AiError as exc:
            print(str(exc), file=sys.stderr)
            return 1
        if result["call_ok"]:
            print(
                f"{args.connection}: ok; {result['models_listed']} models listed, "
                f"model available: {result['model_available']}, "
                f"location: {result['location']} ({result['location_check']})"
            )
            return 0
        detail = f" ({result['detail']})" if result["detail"] else ""
        print(f"{args.connection}: failed: {result['error']}{detail}", file=sys.stderr)
        return 1

    return asyncio.run(_with_runtime(settings, go))


async def _ai_audit(writer: Any, args: argparse.Namespace) -> int:
    from teufelsberg.ai.audit import audit

    report = await audit(writer.sessionmaker, _utc(args.since))
    print(f"{report.checked} triage requests checked")
    for f in report.findings:
        print(f"{f.triage_id}  {f.created_at.isoformat()}  {f.path}  {f.kind}")
    if report.findings:
        rows = len({f.triage_id for f in report.findings})
        print(f"{len(report.findings)} clear values in {rows} requests")
        return 1
    print("no clear value found")
    return 0


async def _ai_eval(store: Any, args: argparse.Namespace, now: datetime) -> int:
    """Triage the labelled episodes of the shipped scenarios with one connection."""
    from teufelsberg.ai.eval import Result, cases, evaluate, summary
    from teufelsberg.engine.scenarios import load_scenarios

    if args.connection not in store.entries:
        print(f"no AI connection named {args.connection!r}", file=sys.stderr)
        return 1
    if getattr(args, "role", "triage") == "verify":
        return await _ai_eval_verifications(store, args, now)
    selected = [
        c for c in cases(load_scenarios()) if not args.scenario or c.scenario.name == args.scenario
    ]
    if not selected:
        print(f"no labelled episode in scenario {args.scenario!r}", file=sys.stderr)
        return 1
    model = args.model or store.entries[args.connection].resolved.model
    if getattr(args, "role", "triage") == "investigation":
        return await _ai_eval_investigations(store, args, now, selected, model)
    if getattr(args, "role", "triage") == "response":
        return await _ai_eval_responses(store, args, now, selected, model)
    n = len(selected)
    print(
        f"{n} call{'s' if n != 1 else ''} to {args.connection} ({model}), "
        "up to twice each if an answer is invalid; they count in its monthly budget"
    )

    def show(r: Result) -> None:
        mark = "ok  " if r.correct else ("--  " if r.error else "MISS")
        got = r.error or f"{r.got} ({r.confidence})"
        if r.cited:
            got += f" (cited {', '.join(r.cited)})"
        if r.warnings:
            got += f" [{', '.join(r.warnings)}]"
        print(
            f"{mark} {r.scenario}  {r.actor}  expected {'|'.join(r.expect)}  got {got}  "
            f"{r.input_tokens + r.output_tokens:,} tokens"
        )

    results = await evaluate(store, args.connection, args.model, selected, now, on_result=show)
    s = summary(results)
    print(
        f"{s['correct']}/{s['total']} correct, {s['invalid']} invalid answers, "
        f"{s['not_run']} not run (budget), {s['tokens']:,} tokens"
    )
    print(
        f"false alarms: {s['false_alarms']} of {s['harmless']} harmless episodes read as "
        f"an intrusion; missed: {s['missed']} of {s['malicious']} intrusions read as harmless"
    )
    print(
        f"valid answers code flags: {s['inconsistent']} with a summary against the "
        f"hypothesis, {s['unknown_cve']} naming a CVE not in the input"
    )
    if s["invalid_by"]:
        kinds = ", ".join(f"{k} {v}" for k, v in s["invalid_by"].items())
        print(f"invalid answers by kind: {kinds}")
    if s["cited"]:
        refs = ", ".join(f"{k} {v}" for k, v in list(s["cited"].items())[:10])
        print(f"references cited that were not in the input: {refs}")
    for expected, got in sorted(s["matrix"].items()):
        given = ", ".join(f"{k} {v}" for k, v in sorted(got.items()))
        print(f"  expected {expected}: {given}")
    return 0


async def _ai_eval_investigations(
    store: Any, args: argparse.Namespace, now: datetime, selected: list[Any], model: str
) -> int:
    """Triage, then investigate, the labelled episodes (ADR 0060, point 8)."""
    from teufelsberg.ai.eval import (
        InvestigationResult,
        evaluate_investigations,
        investigation_summary,
    )
    from teufelsberg.ai.investigation import MAX_TOKENS_TOTAL

    n = len(selected)
    print(
        f"{n} episode{'s' if n != 1 else ''} with {args.connection} ({model}): a triage, "
        f"then an investigation of up to {MAX_TOKENS_TOTAL:,} tokens each, so up to "
        f"{n * MAX_TOKENS_TOTAL:,} tokens; they count in its monthly budget, and the run "
        "stops when it is used up"
    )

    def show(r: InvestigationResult) -> None:
        mark = "ok  " if r.correct else ("--  " if r.got is None else "MISS")
        triage = f"{r.triage_got} ({r.triage_confidence})" if r.triage_got else "-"
        got = f"{r.got} ({r.confidence})" if r.got else (r.error or "-")
        wanted = f"; wanted checks asked {r.wanted_asked}/{len(set(r.wanted))}" if r.wanted else ""
        asked = ", ".join(r.asked) or "none"
        print(
            f"{mark} {r.scenario}  {r.actor}  expected {'|'.join(r.expect)}  triage {triage}  "
            f"investigation {got}  checks: {asked}{wanted}  {r.rounds} rounds  "
            f"{r.tokens:,} tokens"
        )

    results = await evaluate_investigations(
        store, args.connection, args.model, selected, now, on_result=show
    )
    s = investigation_summary(results)
    i = s["investigated"]
    print(
        f"on the {i} episodes investigated: triage {s['triage_correct']}/{i} correct, "
        f"investigation {s['correct']}/{i}; unknown: triage {s['triage_unknown']}, "
        f"investigation {s['unknown']}"
    )
    print(
        f"false alarms: triage {s['triage_false_alarms']}, investigation {s['false_alarms']}; "
        f"missed: triage {s['triage_missed']}, investigation {s['missed']}"
    )
    print(
        f"wanted checks asked: {s['wanted_asked']}/{s['wanted_checks']}; {s['checks']} checks "
        f"in {s['rounds']} rounds; tokens: triage {s['triage_tokens']:,}, investigation "
        f"{s['tokens']:,}" + (f"; cost {s['cost']}" if s["cost"] is not None else "")
    )
    if s["report_warnings"]:
        print(
            "noted in the reports: "
            + ", ".join(f"{k} {v}" for k, v in s["report_warnings"].items())
        )
    if s["not_applicable"]:
        print(
            "checks asked for an entity they do not fit (refused): "
            + ", ".join(f"{k} {v}" for k, v in s["not_applicable"].items())
        )
    if s["errors"]:
        print("not investigated: " + ", ".join(f"{k} {v}" for k, v in s["errors"].items()))
    return 0


async def _ai_eval_responses(
    store: Any, args: argparse.Namespace, now: datetime, selected: list[Any], model: str
) -> int:
    """Triage, then ask for proposals, on the labelled episodes (ADR 0072)."""
    from teufelsberg.ai.eval import (
        ResponseResult,
        evaluate_responses,
        response_cases,
        response_summary,
    )

    chosen = response_cases(selected)
    if not chosen:
        print("no episode in these scenarios says which actions answer it", file=sys.stderr)
        return 1
    n = len(chosen)
    print(
        f"{n} episode{'s' if n != 1 else ''} with {args.connection} ({model}): a triage, then "
        "proposals when it sees an intrusion, so up to two calls each, and twice more if an "
        "answer is invalid; they count in its monthly budget"
    )

    def show(r: ResponseResult) -> None:
        mark = "ok  " if r.correct else ("--  " if r.error else "MISS")
        wanted = "|".join(r.expect_actions) or "nothing"
        if r.error:
            got = r.error
        elif not r.asked:
            got = f"not asked (triage {r.triage_got})"
        else:
            got = ", ".join(f"{a}{'(' + t + ')' if t else ''}" for a, t in r.proposed) or "none"
        extra = f" [overreach: {', '.join(r.overreach)}]" if r.overreach else ""
        print(
            f"{mark} {r.scenario}  {r.actor}  expected {wanted}  got {got}{extra}  "
            f"{r.triage_tokens + r.tokens:,} tokens"
        )

    results = await evaluate_responses(
        store, args.connection, args.model, chosen, now, on_result=show
    )
    s = response_summary(results)
    print(
        f"{s['correct']}/{s['total']} answered as expected; asked {s['asked']} times; "
        f"tokens: triage {s['triage_tokens']:,}, response {s['tokens']:,}"
    )
    print(
        f"of {s['with_action']} episodes that call for an action: {s['missed']} without it, "
        f"{s['not_asked']} not asked because the triage saw no intrusion"
    )
    print(
        f"of {s['nothing_to_do']} episodes that call for nothing: {s['proposed_anyway']} with "
        f"an action anyway; high-risk actions not called for: {s['high_risk']}; targets "
        f"that are no alias of the episode: {s['unknown_target']}"
    )
    if s["overreach"]:
        print("actions not called for: " + ", ".join(f"{k} {v}" for k, v in s["overreach"].items()))
    if s["errors"]:
        print("not answered: " + ", ".join(f"{k} {v}" for k, v in s["errors"].items()))
    return 0


async def _ai_eval_verifications(store: Any, args: argparse.Namespace, now: datetime) -> int:
    """Look again after an action in the labelled scenarios (ADR 0071, point 5)."""
    from teufelsberg.ai.eval import (
        VerifyResult,
        evaluate_verifications,
        verify_cases,
        verify_summary,
    )
    from teufelsberg.engine.scenarios import load_scenarios

    chosen = [
        c
        for c in verify_cases(load_scenarios())
        if not args.scenario or c.scenario.name == args.scenario
    ]
    if not chosen:
        print("no look after an action is labelled in these scenarios", file=sys.stderr)
        return 1
    model = args.model or store.entries[args.connection].resolved.model
    n = len(chosen)
    print(
        f"{n} call{'s' if n != 1 else ''} to {args.connection} ({model}), up to twice each "
        "if an answer is invalid; they count in its monthly budget"
    )

    def show(r: VerifyResult) -> None:
        mark = "ok  " if r.correct else ("--  " if r.error else "MISS")
        got = r.model_got or r.error or "-"
        print(
            f"{mark} {r.scenario}  {r.actor}  expected {r.expect}  evidence {r.evidence}  "
            f"model {got}  final {r.final} (by {r.verdict_by})  {r.tokens:,} tokens"
        )

    results = await evaluate_verifications(
        store, args.connection, args.model, chosen, now, on_result=show
    )
    s = verify_summary(results)
    print(
        f"{s['correct']}/{s['total']} final verdicts as expected; evidence alone "
        f"{s['evidence_correct']}/{s['total']}; the model agreed {s['model_agrees']} times; "
        f"tokens {s['tokens']:,}"
    )
    print(
        f"fixes made uncertain by the model: {s['needless_doubt']}; the model said fixed "
        f"where it was not (seetact kept the evidence): {s['would_clear']}"
    )
    if s["errors"]:
        print("not answered: " + ", ".join(f"{k} {v}" for k, v in s["errors"].items()))
    return 0


def _utc(value: str | None) -> datetime | None:
    if value is None:
        return None
    at = datetime.fromisoformat(value)
    return at.replace(tzinfo=UTC) if at.tzinfo is None else at.astimezone(UTC)


def cmd_replay(args: argparse.Namespace) -> int:
    """Re-run a site's input log: verify the stored timeline, or compare another computation."""
    from teufelsberg.db.models import Site
    from teufelsberg.engine import replay
    from teufelsberg.engine.config import load_engine_config
    from teufelsberg.engine.correlation.rules import load_rules

    settings = _settings(args)
    what_if = bool(args.engine_config or args.rules)
    try:
        config = load_engine_config(
            Path(args.engine_config) if args.engine_config else settings.engine.rules_file
        )
        rules = load_rules(Path(args.rules) if args.rules else settings.engine.correlation_rules)
        start, end = _utc(args.since), _utc(args.until)
    except (ConfigError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR

    def report_on(rec: Any, name: str) -> int:
        if not rec.inputs:
            print(f"site {name}: the input log is empty; nothing to replay")
            return 0
        if what_if:
            report = replay.what_if(
                rec.inputs,
                rec.changes,
                config,
                rules,
                config_versions=rec.config_versions,
                partial=rec.partial,
                start=start,
                end=end,
            )
        else:
            report = replay.verify(
                rec.inputs,
                rec.changes,
                config,
                config_versions=rec.config_versions,
                partial=rec.partial,
                start=start,
                end=end,
            )
        data = report.public()
        if args.json:
            print(json.dumps(data, indent=2))
        else:
            status = "ok" if report.ok else ("MISMATCH" if report.verifiable else "not verifiable")
            print(f"site {name}: {data['label']}: {status}")
            for line in report.mismatches:
                print(f"  {line}")
            for key in ("recorded", "replayed"):
                summary = data[key]
                print(
                    f"  {key}: share per level {summary['share_per_level']}, "
                    f"{summary['transitions']} transitions, rises {summary['rises_to']}, "
                    f"correlations {summary['correlations']}"
                )
        if report.ok:
            return 0
        return 1 if report.verifiable else 2

    if args.file:  # offline: no database needed
        from teufelsberg.export import ExportFileError, read

        try:
            header, records = read(Path(args.file).read_text(encoding="utf-8"))
        except (OSError, ExportFileError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        if not header["personal_data"]:
            print(
                "note: addresses in this export are pseudonyms; settings that match "
                "addresses (scanner ranges) do not apply in this replay",
                file=sys.stderr,
            )
        return report_on(replay.from_export(records), header["site"])

    async def go(writer: Any) -> int:
        async with writer.sessionmaker() as s:
            site = await s.scalar(select(Site).where(Site.name == args.site))
            if site is None:
                print(f"no site named {args.site!r}", file=sys.stderr)
                return 1
            rec = await replay.load(s, site.id)
        return report_on(rec, args.site)

    return asyncio.run(_with_runtime(settings, go))


def _write_private(path: Path, lines: list[str]) -> None:
    """Create the file readable by its owner only, before any byte is written."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.writelines(line + "\n" for line in lines)
    path.chmod(0o600)  # an existing file keeps its old mode otherwise


def cmd_export(args: argparse.Namespace) -> int:
    """Write one site's events, input log and evidence as JSONL (ADR 0013), audited."""
    from datetime import UTC, datetime

    from teufelsberg.db.models import Site
    from teufelsberg.export import Exporter, lines

    settings = _settings(args)
    try:
        since, until = _utc(args.since), _utc(args.until)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR

    async def go(writer: Any) -> int:
        now = datetime.now(UTC)
        async with writer.sessionmaker() as s:
            site = await s.scalar(select(Site).where(Site.name == args.site))
            if site is None:
                print(f"no site named {args.site!r}", file=sys.stderr)
                return 1
            exporter = Exporter(writer.vault, site.id, personal_data=args.include_personal_data)
            records = await exporter.records(s, since, until)
            header = await exporter.header(s, since, until, now)
        out = list(lines(header, records))
        trailer = json.loads(out[-1])
        if args.output == "-":
            sys.stdout.write("".join(line + "\n" for line in out))
        else:
            await asyncio.to_thread(_write_private, Path(args.output), out)
        await writer.append_audit(
            chain_id=site.id,
            site_id=site.id,
            actor_type="system",
            actor_id="cli",
            action="export.created",
            subject="export",
            details={
                "since": header["since"],
                "until": header["until"],
                "personal_data": args.include_personal_data,
                "counts": trailer["counts"],
                "sha256": trailer["sha256"],
            },
        )
        if args.output != "-":
            print(
                f"{sum(trailer['counts'].values())} records written to {args.output}",
                file=sys.stderr,
            )
        return 0

    return asyncio.run(_with_runtime(settings, go))


def cmd_verify(args: argparse.Namespace) -> int:
    from teufelsberg.evidence.verify import verify_all
    from teufelsberg.ingest.rollup import verify_ingest

    settings = _settings(args)

    async def go(writer: Any) -> int:
        from teufelsberg.settings_store import SettingsStore

        store = SettingsStore(writer.sessionmaker, settings)
        await store.load()
        results = await verify_all(writer.sessionmaker)
        ingest = await verify_ingest(writer.sessionmaker, store.retention().events_days)
        ok = all(r.ok for r in results) and ingest["ok"]
        report = {"ok": ok, "chains": [r.as_dict() for r in results], "ingest": ingest}
        print(json.dumps(report, indent=2))
        return 0 if ok else 1

    return asyncio.run(_with_runtime(settings, go))


def cmd_retention(args: argparse.Namespace) -> int:
    """Show what the nightly run would remove now, or run it now.

    Run it with the server stopped: the chain locks are per process, and the server's
    own daily run would otherwise race with this one on the same chains.
    """
    from datetime import UTC, datetime

    from teufelsberg.db.models import Site
    from teufelsberg.ingest.raw import RawStore
    from teufelsberg.retention import RetentionJob, kept, plan
    from teufelsberg.settings_store import SettingsStore

    settings = _settings(args)

    async def go(writer: Any) -> int:
        store = SettingsStore(writer.sessionmaker, settings)
        await store.load()
        now = datetime.now(UTC)
        if args.retention_cmd == "plan":
            async with writer.sessionmaker() as s:
                counts = (await plan(s, store.retention(), now)).public()
                keeps = await kept(s)
            print(
                json.dumps(
                    {
                        "windows": store.retention().model_dump(),
                        "would_remove": counts,
                        "kept": keeps,
                    }
                )
            )
            return 0
        async with writer.sessionmaker() as s:
            sites = {name: sid for sid, name in (await s.execute(select(Site.id, Site.name))).all()}
        job = RetentionJob(
            writer.sessionmaker, writer, RawStore(settings.data_dir / "raw"), store, sites
        )
        print(json.dumps((await job.run_once(now)).public()))
        return 0

    return asyncio.run(_with_runtime(settings, go, exclusive=args.retention_cmd == "run"))


def cmd_vault(args: argparse.Namespace) -> int:
    """Rotate the vault's HMAC key: re-index live values; tokens and evidence do not change."""
    import secrets

    from teufelsberg.actuators import reencrypt as reencrypt_actuators
    from teufelsberg.ai.connections import reencrypt as reencrypt_ai_keys
    from teufelsberg.auth.second_factor import reencrypt as reencrypt_second_factors
    from teufelsberg.auth.sso import reencrypt as reencrypt_sso
    from teufelsberg.credentials import reencrypt
    from teufelsberg.evidence.chain import GLOBAL_CHAIN, chain_lock
    from teufelsberg.notify.store import reencrypt as reencrypt_channels
    from teufelsberg.vault import Vault, VaultKeyMismatch, rotate

    settings = _settings(args)
    split = settings.secrets.vault_share is not None
    configured = settings.secrets.vault_key is not None or split
    key_path = settings.data_dir / "secrets" / "vault.key"
    if split:
        if not args.shares_dir:
            print(
                "the vault key is split: pass --shares-dir DIR, where the new key's shares "
                "go (ADR 0069)",
                file=sys.stderr,
            )
            return 1
        if args.new_key_file or not _shares_target_ok(Path(args.shares_dir)):
            if args.new_key_file:
                print(
                    "a split key is rotated to a random key: drop --new-key-file", file=sys.stderr
                )
            return 1
        new_key = secrets.token_bytes(32)
    elif args.new_key_file:
        try:
            new_key = bytes.fromhex(Path(args.new_key_file).read_text(encoding="utf-8").strip())
        except (OSError, ValueError) as exc:
            print(f"cannot read the new key: {exc}", file=sys.stderr)
            return 1
    elif configured:
        print(
            "the vault key comes from your configuration: create a new one "
            "(e.g. `openssl rand -hex 32 > new.key`), pass --new-key-file new.key, "
            "then put it in your secret store",
            file=sys.stderr,
        )
        return 1
    else:
        new_key = secrets.token_bytes(32)
    try:
        new = Vault(new_key)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    async def go(writer: Any) -> int:
        staged = key_path.with_name("vault.key.new")
        if split:  # the new shares exist before the commit: a failed write loses no key
            _write_shares(new_key, Path(args.shares_dir), recovery_to_screen=False)
        if not configured:  # written before the commit, moved into place after it
            staged.write_text(new_key.hex() + "\n", encoding="utf-8")
            staged.chmod(0o600)
        try:
            async with chain_lock(GLOBAL_CHAIN), writer.sessionmaker.begin() as s:
                n = await rotate(s, writer.vault, new)
                n_credentials = await reencrypt(s, writer.vault, new)
                n_credentials += await reencrypt_channels(s, writer.vault, new)
                n_credentials += await reencrypt_ai_keys(s, writer.vault, new)
                n_credentials += await reencrypt_second_factors(s, writer.vault, new)
                n_credentials += await reencrypt_sso(s, writer.vault, new)
                n_credentials += await reencrypt_actuators(s, writer.vault, new)
                await writer.append_audit_in(
                    s,
                    chain_id=GLOBAL_CHAIN,
                    site_id=None,
                    actor_type="system",
                    actor_id="cli",
                    action="vault.key_rotated",
                    subject="vault",
                    details={"reindexed": n, "credentials": n_credentials},
                )
        except VaultKeyMismatch as exc:
            staged.unlink(missing_ok=True)
            if split:
                for name in SHARE_FILES.values():
                    (Path(args.shares_dir) / name).unlink(missing_ok=True)
            print(str(exc), file=sys.stderr)
            return 1
        if split:
            print(
                f"{n} values re-indexed. The new key's shares are in {args.shares_dir}: "
                "replace share A in seetact's secret store, give share B to the sentinel, "
                "keep share C offline. The old shares open nothing any more."
            )
        elif configured:
            print(
                f"{n} values re-indexed. Put the new key in your secret store "
                "(SEETACT_SECRETS__VAULT_KEY or its _FILE) before starting the server: "
                "it refuses the old one now."
            )
        else:
            staged.replace(key_path)
            print(f"{n} values re-indexed; {key_path} holds the new key. Back it up.")
        return 0

    return asyncio.run(_with_runtime(settings, go, exclusive=True))


SHARE_FILES = {"A": "vault-share-a.txt", "B": "vault-share-b.txt", "C": "vault-share-c.txt"}


def _write_shares(key: bytes, out: Path, *, recovery_to_screen: bool) -> list[str]:
    """Split ``key`` and write its shares (ADR 0069); the lines for the screen, if any."""
    from teufelsberg.shares import encode, split

    out.mkdir(mode=0o700, parents=True, exist_ok=True)
    said = []
    for share in split(key):
        text = encode(share, key)
        if share.name == "C" and recovery_to_screen:
            said.append(text)
            continue
        path = out / SHARE_FILES[share.name]
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text + "\n")
    return said


def _shares_target_ok(out: Path) -> bool:
    if out.exists() and any(out.iterdir()):
        print(f"{out} is not empty: choose a new folder for the shares", file=sys.stderr)
        return False
    return True


def cmd_vault_split(args: argparse.Namespace) -> int:
    """Split the vault key in three shares, two of which open it (ADR 0069)."""
    from teufelsberg.evidence.chain import GLOBAL_CHAIN

    settings = _settings(args)
    if settings.secrets.vault_share is not None:
        print("the vault key is already split", file=sys.stderr)
        return 1
    out = Path(args.out)
    if not _shares_target_ok(out):
        return 1
    generated = settings.data_dir / "secrets" / "vault.key"
    from_file = settings.secrets.vault_key is None

    async def go(writer: Any) -> int:
        said = _write_shares(writer.vault._key, out, recovery_to_screen=args.recovery_to_screen)
        await writer.append_audit(
            chain_id=GLOBAL_CHAIN,
            site_id=None,
            actor_type="system",
            actor_id="cli",
            action="vault.split",
            subject="vault",
            details={"shares": 3, "needed": 2},
        )
        if from_file:  # the whole key must not stay next to share A
            generated.unlink(missing_ok=True)
        print(f"The vault key is split in three shares in {out}; any two open it.")
        if said:
            print("Share C, for recovery (write it down now; it is not stored anywhere):")
            for line in said:
                print(line)
        print(
            "Next: put share A in seetact's secret store as SEETACT_SECRETS__VAULT_SHARE_FILE "
            "and remove the whole key"
            + (f" ({generated} is deleted)" if from_file else " (SEETACT_SECRETS__VAULT_KEY_FILE)")
            + "; give share B to the sentinel; keep share C offline, away from the others. "
            "Then delete the share files from this folder."
        )
        return 0

    return asyncio.run(_with_runtime(settings, go, exclusive=True))


def cmd_vault_adopt(args: argparse.Namespace) -> int:
    """The old vault key is lost (e.g. a restore elsewhere): rebuild the index with this one."""
    from teufelsberg.evidence.chain import GLOBAL_CHAIN, chain_lock
    from teufelsberg.vault import adopt

    settings = _settings(args)

    async def go(writer: Any) -> int:
        async with chain_lock(GLOBAL_CHAIN), writer.sessionmaker.begin() as s:
            n, erased = await adopt(s, writer.vault)
            await writer.append_audit_in(
                s,
                chain_id=GLOBAL_CHAIN,
                site_id=None,
                actor_type="system",
                actor_id="cli",
                action="vault.key_adopted",
                subject="vault",
                details={"reindexed": n, "erased": erased},
            )
        print(f"{n} values re-indexed with the key in use; the server accepts it now.")
        if erased:
            print(
                f"{erased} values were sealed with the lost key and cannot be read any more: "
                "they are erased; their tokens and the evidence stay."
            )
        return 0

    return asyncio.run(_with_runtime(settings, go, exclusive=True, check_vault_key=False))


def cmd_backup(args: argparse.Namespace) -> int:
    """Back up, check a backup, or restore one (ADR 0012)."""
    from teufelsberg import backup

    settings = _settings(args)
    target = Path(args.dir)
    url = settings.database_url

    if args.backup_cmd == "verify":
        try:
            check = asyncio.run(backup.verify(target))
        except backup.BackupError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(check.public(), indent=2))
        return 0 if check.ok else 1

    if args.backup_cmd == "create":

        async def create(writer: Any) -> int:
            from teufelsberg.evidence.chain import GLOBAL_CHAIN

            try:
                manifest = await backup.create(url, settings.data_dir, target)
            except backup.BackupError as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 1
            digest = hashlib.sha256((target / backup.MANIFEST).read_bytes()).hexdigest()
            await writer.append_audit(
                chain_id=GLOBAL_CHAIN,
                site_id=None,
                actor_type="system",
                actor_id="cli",
                action="backup.created",
                subject="backup",
                details={"database": manifest["database"], "manifest_sha256": digest},
            )
            print(
                f"backup written to {target} ({len(manifest['files'])} files). "
                "The vault key is not in it: keep it separately."
            )
            return 0

        return asyncio.run(_with_runtime(settings, create))

    async def restore() -> int:
        from teufelsberg.bootstrap import make_vault
        from teufelsberg.db.engine import make_engine, make_sessionmaker
        from teufelsberg.evidence.chain import GLOBAL_CHAIN
        from teufelsberg.evidence.writer import EvidenceWriter
        from teufelsberg.instance_lock import InstanceLock

        engine = make_engine(settings)
        lock = InstanceLock(engine, settings.data_dir)
        try:
            if not await lock.acquire():
                print("a server is running on this database: stop it first", file=sys.stderr)
                return 1
            await engine.dispose()  # the SQLite file is about to be replaced
            try:
                manifest = await backup.restore(url, settings.data_dir, target, force=args.force)
            except backup.BackupError as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 1
            fresh = make_engine(settings)
            try:
                vault = make_vault(settings)
                writer = EvidenceWriter(make_sessionmaker(fresh), vault)
                await writer.append_audit(
                    chain_id=GLOBAL_CHAIN,
                    site_id=None,
                    actor_type="system",
                    actor_id="cli",
                    action="backup.restored",
                    subject="backup",
                    details={"created_at": manifest["created_at"], "heads": len(manifest["heads"])},
                )
            finally:
                await fresh.dispose()
            print(f"restored the backup of {manifest['created_at']}.")
            if manifest.get("key_check") not in (None, vault.key_check()):
                print(
                    "The vault key in use is not the one of this backup. Use that key, or run "
                    "`seetact vault adopt-key` to keep this one; the server refuses to "
                    "start until then.",
                    file=sys.stderr,
                )
            return 0
        finally:
            await lock.release()
            await engine.dispose()

    return asyncio.run(restore())


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="seetact", description="seetact " + __version__)
    p.add_argument("--config", help="YAML config file (default: $SEETACT_CONFIG)")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("serve", help="run the web server").set_defaults(func=cmd_serve)
    sub.add_parser("migrate", help="apply database migrations").set_defaults(func=cmd_migrate)
    cf = sub.add_parser("config", help="configuration helpers")
    cfs = cf.add_subparsers(dest="config_command", required=True)
    cfs.add_parser(
        "env", help="the SEETACT_ name of each TEUFELSBERG_ variable in use (no values)"
    ).set_defaults(func=cmd_config_env)
    ca = sub.add_parser(
        "create-admin", help="create an admin user (password prompted or from file)"
    )
    ca.add_argument("--login", required=True)
    ca.add_argument("--password-file", help="read the password from this file instead of prompting")
    ca.set_defaults(func=cmd_create_admin)
    us = sub.add_parser(
        "user", help="list, create and change people, or erase one who left (ADR 0012, 0062)"
    )
    uss = us.add_subparsers(dest="user_cmd", required=True)
    uss.add_parser("list").set_defaults(func=cmd_user)
    ue = uss.add_parser(
        "erase", help="erase a person's login, tokens and sessions; evidence stays valid"
    )
    ue.add_argument("--login", required=True)
    ue.set_defaults(func=cmd_user)
    uc = uss.add_parser(
        "create",
        help="create a person with a role on all sites, or on one site with --site "
        "(password prompted or from file)",
    )
    uc.add_argument("--login", required=True)
    uc.add_argument("--role", choices=("viewer", "analyst", "admin"), required=True)
    uc.add_argument("--site", help="the role is on this site only (ADR 0062)")
    uc.add_argument(
        "--identity", action="store_true", help="may see personal data in clear (ADR 0062)"
    )
    uc.add_argument("--password-file", help="read the password from this file instead of prompting")
    uc.set_defaults(func=cmd_user)
    ust = uss.add_parser(
        "set",
        help="change a person's role on all sites, or on one site with --site, or their "
        "identity grant; --role none takes a role away",
    )
    ust.add_argument("--login", required=True)
    ust.add_argument("--role", choices=("viewer", "analyst", "admin", "none"))
    ust.add_argument("--site", help="the role is on this site only (ADR 0062)")
    ust.add_argument("--identity", choices=("on", "off"))
    ust.add_argument(
        "--break-glass",
        choices=("on", "off"),
        help="an emergency account: signs in with its password when that is off (ADR 0063)",
    )
    ust.set_defaults(func=cmd_user)
    acc = sub.add_parser("access", help="sign-in settings (ADR 0063)")
    accs = acc.add_subparsers(dest="access_cmd", required=True)
    al = accs.add_parser(
        "local-sign-in",
        help="turn sign-in with a password back on, from the host, when single sign-on and "
        "the emergency accounts are lost",
    )
    al.add_argument("state", choices=("on",))
    al.set_defaults(func=cmd_access)
    mo = sub.add_parser("model", help="the local helper model (ADR 0064)")
    mos = mo.add_subparsers(dest="model_cmd", required=True)
    mos.add_parser("status", help="whether its files are there and checked")
    mi = mos.add_parser(
        "install", help="install it from an offline copy (model.onnx and vocab.txt), checked"
    )
    mi.add_argument("--from", dest="source", required=True, metavar="DIR")
    mo.set_defaults(func=cmd_model)
    rt = sub.add_parser("retention", help="what the nightly retention run removes, or run it now")
    rts = rt.add_subparsers(dest="retention_cmd", required=True)
    rts.add_parser("plan", help="count what a run would remove now; changes nothing").set_defaults(
        func=cmd_retention
    )
    rts.add_parser("run", help="run it now (it also runs once a day in the server)").set_defaults(
        func=cmd_retention
    )
    va = sub.add_parser("vault", help="vault key management (ADR 0012)")
    vas = va.add_subparsers(dest="vault_cmd", required=True)
    vr = vas.add_parser(
        "rotate-key", help="re-index the vault with a new key; stop the server first"
    )
    vr.add_argument("--new-key-file", help="hex key (32 bytes); required if the key is configured")
    vr.add_argument("--shares-dir", help="a split key: where the new key's shares go")
    vr.set_defaults(func=cmd_vault)
    vsp = vas.add_parser(
        "split", help="split the key in three shares, two of which open it; stop the server first"
    )
    vsp.add_argument("--out", required=True, help="a new folder for the shares")
    vsp.add_argument(
        "--recovery-to-screen",
        action="store_true",
        help="print share C instead of writing it to a file",
    )
    vsp.set_defaults(func=cmd_vault_split)
    vas.add_parser(
        "adopt-key", help="the old key is lost: rebuild the vault index with the key in use"
    ).set_defaults(func=cmd_vault_adopt)
    bk = sub.add_parser("backup", help="back up, check a backup, or restore one")
    bks = bk.add_subparsers(dest="backup_cmd", required=True)
    for verb, text in (
        ("create", "write a backup to a new directory (online)"),
        ("verify", "check a backup before restoring it"),
        ("restore", "replace the database and raw bodies with a backup; stop the server first"),
    ):
        b = bks.add_parser(verb, help=text)
        b.add_argument("dir")
        if verb == "restore":
            b.add_argument(
                "--force", action="store_true", help="replace a database holding evidence"
            )
        b.set_defaults(func=cmd_backup)
    sn = sub.add_parser(
        "sentinel",
        help="the sentinel: a second service that raises an alarm when seetact goes quiet "
        "or is tampered with (ADR 0065); run these on the sentinel's node",
    )
    sn.add_argument("--sentinel-config", help="its YAML file (default: $SEETACT_SENTINEL_CONFIG)")
    sns = sn.add_subparsers(dest="sentinel_cmd", required=True)
    sns.add_parser("serve", help="run the sentinel")
    sns.add_parser("status", help="last heartbeat, open alarms, queued deliveries")
    snm = sns.add_parser("maintenance", help="no warning for restarts during this window")
    snm.add_argument("duration", help="30m, 2h or 1d")
    snc = sns.add_parser("clear", help="clear alarms a person has looked into (all, or one)")
    snc.add_argument("key", nargs="?")
    sns.add_parser(
        "release", help="give the vault key's share again after it was kept back (ADR 0069)"
    )
    snsh = sns.add_parser("share", help="the vault key's share B (ADR 0069)")
    snshs = snsh.add_subparsers(dest="share_cmd", required=True)
    sni = snshs.add_parser("import", help="keep share B, sealed; from a file or stdin")
    sni.add_argument("--file", help="the share file (default: stdin)")
    snt = sns.add_parser("test", help="send a test message to every channel, or to one")
    snt.add_argument("channel", nargs="?")
    sn.set_defaults(func=cmd_sentinel)
    wt = sub.add_parser(
        "watcher",
        help="the watcher: in a third place, raises an alarm when the sentinel's beacon "
        "stops (ADR 0065)",
    )
    wt.add_argument("--watcher-config", help="its YAML file (default: $SEETACT_WATCHER_CONFIG)")
    wts = wt.add_subparsers(dest="watcher_cmd", required=True)
    wts.add_parser("serve", help="run the watcher")
    wts.add_parser("status", help="last beacon, open alarms")
    wtt = wts.add_parser("test", help="send a test message to every channel, or to one")
    wtt.add_argument("channel", nargs="?")
    wt.set_defaults(func=cmd_watcher)
    dc = sub.add_parser(
        "decoy",
        help="decoys nothing legitimate uses: any use is reported and raises the level (ADR 0065)",
    )
    dcs = dc.add_subparsers(dest="decoy_cmd", required=True)
    dct = dcs.add_parser(
        "token", help="a decoy API token, printed once; leave it where an intruder would look"
    )
    dct.add_argument("--name", required=True)
    dct.add_argument("--owner", required=True, help="the login whose tokens it is listed with")
    dct.add_argument("--scopes", default="admin", help="what it pretends to hold (never used)")
    dca = dcs.add_parser("account", help="a decoy account with no password and no role")
    dca.add_argument("--login", required=True)
    dcsrc = dcs.add_parser(
        "source",
        help="a paused source whose address is the sentinel's trap and whose keys are "
        "random: keys decrypted from a stolen database lead there",
    )
    dcsrc.add_argument("--name", required=True)
    dcsrc.add_argument(
        "--plugin", required=True, help="a tool read by address and key, e.g. misp-feed"
    )
    dcsrc.add_argument("--site", required=True)
    dcsrc.add_argument("--trap-url", required=True, help="https address of the sentinel's trap")
    dcs.add_parser("list")
    dc.set_defaults(func=cmd_decoy)
    tk = sub.add_parser("token", help="manage API tokens")
    tks = tk.add_subparsers(dest="token_cmd", required=True)
    tc = tks.add_parser("create")
    tc.add_argument("--name", required=True)
    tc.add_argument("--scopes", default="read", help="comma-separated: read, admin, identity")
    tc.add_argument("--user", required=True, help="owner login")
    tc.add_argument(
        "--site",
        action="append",
        help="limit it to this site of the owner's (repeat for more); default: all of them",
    )
    tks.add_parser("list")
    tr = tks.add_parser("revoke")
    tr.add_argument("token_id")
    tk.set_defaults(func=cmd_token)
    tp = sub.add_parser("tls", help="the HTTPS certificate seetact serves (ADR 0046)")
    tps = tp.add_subparsers(dest="tls_cmd", required=True)
    tpsh = tps.add_parser("show", help="fingerprint, validity and names; --pem prints it")
    tpsh.add_argument("--pem", action="store_true")
    tp.set_defaults(func=cmd_tls)
    gp = sub.add_parser("geoip", help="IP geolocation for the live display (ADR 0041)")
    gps = gp.add_subparsers(dest="geoip_cmd", required=True)
    gps.add_parser("status")
    gps.add_parser("update", help="download this month's file now")
    gp.set_defaults(func=cmd_geoip)
    dp = sub.add_parser("display", help="list and revoke paired displays (ADR 0041)")
    dps = dp.add_subparsers(dest="display_cmd", required=True)
    dps.add_parser("list")
    dpr = dps.add_parser("revoke")
    dpr.add_argument("name")
    dp.set_defaults(func=cmd_display)
    so = sub.add_parser("source", help="list, show and manage sources (ADR 0020)")
    sos = so.add_subparsers(dest="source_cmd", required=True)
    sos.add_parser("list")
    sosh = sos.add_parser("show")
    sosh.add_argument("name")
    soc = sos.add_parser("create", help="create a source managed through the API/CLI")
    soc.add_argument("name")
    soc.add_argument("--plugin", required=True)
    soc.add_argument("--site", default="default")
    soc.add_argument("--allowed-ip", action="append", help="repeatable; CIDR or address")
    soc.add_argument(
        "--sender",
        action="append",
        help="syslog sources: a device allowed to send, address or CIDR; repeatable",
    )
    soc.add_argument(
        "--sender-cert",
        action="append",
        help="syslog sources: SHA-256 fingerprint of a device's TLS certificate; repeatable",
    )
    soc.add_argument("--option", action="append", help="repeatable: key=value (JSON values)")
    soc.add_argument("--disabled", action="store_true", help="create it paused")
    socr = sos.add_parser(
        "credential", help="store or clear an outbound credential, encrypted (ADR 0020)"
    )
    socrs = socr.add_subparsers(dest="credential_cmd", required=True)
    for verb, text in (("set", "the value is read from standard input"), ("clear", "remove it")):
        c = socrs.add_parser(verb, help=text)
        c.add_argument("name")
        c.add_argument("option", help="the plugin's file option, e.g. key_file")
    con = sos.add_parser(
        "connect", help="create if needed, issue a token, print ready-to-paste setup"
    )
    con.add_argument("name")
    con.add_argument("--plugin", required=True)
    con.add_argument("--site", default="default")
    con.add_argument("--allowed-ip", action="append", help="repeatable; CIDR or address")
    con.add_argument(
        "--sender",
        action="append",
        help="syslog sources: a device allowed to send, address or CIDR; repeatable",
    )
    con.add_argument(
        "--sender-cert",
        action="append",
        help="syslog sources: SHA-256 fingerprint of a device's TLS certificate; repeatable",
    )
    con.add_argument("--option", action="append", help="repeatable: key=value (JSON values)")
    con.add_argument("--token-name", default="setup")
    con.add_argument(
        "--wait", type=float, default=0, metavar="SECONDS", help="then watch for the first push"
    )
    con.set_defaults(func=cmd_source_connect)
    sost = sos.add_parser("status", help="has the newest token been used yet; if not, why")
    sost.add_argument("name")
    sost.add_argument(
        "--wait", type=float, default=0, metavar="SECONDS", help="keep watching until received"
    )
    sost.set_defaults(func=cmd_source_status)
    sse = sos.add_parser(
        "senders",
        help="syslog sources: show the devices allowed to send, or replace them with the "
        "--sender and --sender-cert given",
    )
    sse.add_argument("name")
    sse.add_argument("--sender", action="append", help="address or CIDR; repeatable")
    sse.add_argument(
        "--sender-cert", action="append", help="SHA-256 fingerprint of a device's TLS certificate"
    )
    for verb in ("retire", "restore"):
        sp = sos.add_parser(verb)
        sp.add_argument("name")
    so.set_defaults(func=cmd_source)
    st = sub.add_parser("source-token", help="manage ingest tokens of push sources")
    sts = st.add_subparsers(dest="source_token_cmd", required=True)
    stc = sts.add_parser("create", help="create a token (printed once)")
    stc.add_argument("source")
    stc.add_argument("--name", required=True)
    stc.add_argument("--expires-days", type=int, default=None)
    stro = sts.add_parser(
        "rotate", help="new token and setup; the old one stays valid for a grace period"
    )
    stro.add_argument("source")
    stro.add_argument("--token", help="token id; needed when several are active")
    stro.add_argument("--grace-hours", type=int, default=24, help="0 revokes the old one now")
    stro.add_argument("--name", help="name of the new token")
    stl = sts.add_parser("list")
    stl.add_argument("source")
    stk = sts.add_parser("check", help="check a token read from standard input (not echoed)")
    stk.add_argument("source")
    str_ = sts.add_parser("revoke")
    str_.add_argument("source")
    str_.add_argument("token_id")
    st.set_defaults(func=cmd_source_token)
    sub.add_parser(
        "verify", help="verify the evidence hash chains and ingest rollups"
    ).set_defaults(func=cmd_verify)
    acp = sub.add_parser(
        "actions", help="the kill switch of approved actions (ADR 0007): status, stop, resume"
    )
    acps = acp.add_subparsers(dest="actions_cmd", required=True)
    for verb, text in (
        ("status", "whether approved actions may run, and what is in place"),
        ("stop", "nothing new runs; what is in place stays until its time ends or is undone"),
        ("resume", "approved actions run again"),
    ):
        acps.add_parser(verb, help=text).set_defaults(func=cmd_actions)
    atp = sub.add_parser(
        "actuator", help="actuators (ADR 0072): list them, check one, set its credential"
    )
    atps = atp.add_subparsers(dest="actuator_cmd", required=True)
    atps.add_parser("list").set_defaults(func=cmd_actuator)
    atc = atps.add_parser("check", help="reach the system and log in, writing nothing")
    atc.add_argument("name")
    atc.set_defaults(func=cmd_actuator)
    atcr = atps.add_parser("credential", help="store or clear its write credential, encrypted")
    atcrs = atcr.add_subparsers(dest="credential_cmd", required=True)
    for verb, text in (("set", "the value is read from standard input"), ("clear", "remove it")):
        c = atcrs.add_parser(verb, help=text)
        c.add_argument("name")
        c.add_argument("option", help="the plugin's credential option, e.g. password_file")
        c.set_defaults(func=cmd_actuator)
    np_ = sub.add_parser("notify", help="notification channels: list them or send a test")
    nps = np_.add_subparsers(dest="notify_cmd", required=True)
    nps.add_parser("list").set_defaults(func=cmd_notify)
    nt = nps.add_parser("test")
    nt.add_argument("channel")
    nt.set_defaults(func=cmd_notify)
    aip = sub.add_parser(
        "ai",
        help="AI connections: list them and the roles, test one, evaluate the triage, or "
        "audit the stored requests",
    )
    aips = aip.add_subparsers(dest="ai_cmd", required=True)
    aips.add_parser("list").set_defaults(func=cmd_ai)
    ait = aips.add_parser("test", help="list the models and make one tiny call (it is billed)")
    ait.add_argument("connection")
    ait.set_defaults(func=cmd_ai)
    aie = aips.add_parser(
        "eval",
        help="triage the labelled episodes of the shipped scenarios and score the answers "
        "(paid calls, counted in the budget)",
    )
    aie.add_argument("connection")
    aie.add_argument("--model", help="a model of the connection other than its default")
    aie.add_argument("--scenario", help="only the episodes of this scenario")
    aie.add_argument(
        "--role",
        choices=("triage", "investigation", "response", "verify"),
        default="triage",
        help="investigation: the triage, then an investigation from it, whose checks read "
        "a world built from the scenario (ADR 0060); response: the triage, then proposed "
        "actions scored against the scenario's expect_actions (ADR 0072); verify: the look "
        "after an action, judged by code, then read by the model (ADR 0071)",
    )
    aie.set_defaults(func=cmd_ai)
    aia = aips.add_parser(
        "audit",
        help="check that no stored triage request holds a clear address, host or account "
        "name (exits 1 if one does)",
    )
    aia.add_argument("--since", help="only requests from this time on (ISO 8601, UTC)")
    aia.set_defaults(func=cmd_ai)
    rpl = sub.add_parser(
        "replay", help="re-run a site's input log: verify its timeline or compare a what-if"
    )
    rpl.add_argument("--site", default="default")
    rpl.add_argument("--file", help="replay an export file (seetact export) instead")
    rpl.add_argument("--from", dest="since", help="report window start (ISO 8601, UTC)")
    rpl.add_argument("--to", dest="until", help="report window end (ISO 8601, UTC)")
    rpl.add_argument(
        "--engine-config",
        help="another engine configuration (what-if); --config stays the settings file",
    )
    rpl.add_argument("--rules", help="another correlation rules directory (what-if)")
    rpl.add_argument("--json", action="store_true")
    rpl.set_defaults(func=cmd_replay)
    exp = sub.add_parser(
        "export", help="write a site's events, input log and evidence as JSONL (for a SIEM)"
    )
    exp.add_argument("--site", default="default")
    exp.add_argument("--since", help="start (ISO 8601, UTC), inclusive")
    exp.add_argument("--until", help="end (ISO 8601, UTC), exclusive")
    exp.add_argument(
        "--include-personal-data",
        action="store_true",
        help="clear addresses, usernames and free text; by default they are pseudonymized",
    )
    exp.add_argument("-o", "--output", default="-", help="file to write (mode 0600); - for stdout")
    exp.set_defaults(func=cmd_export)
    scp = sub.add_parser("scenario", help="run synthetic scenarios through the engines")
    scps = scp.add_subparsers(dest="scenario_cmd", required=True)
    for verb in ("list", "run"):
        sp = scps.add_parser(verb)
        if verb == "run":
            sp.add_argument("name", nargs="?", help="one scenario (default: all)")
            sp.add_argument("--json", action="store_true")
        sp.add_argument("--directory", help="scenarios directory (default: shipped)")
        sp.add_argument("--config", help="engine configuration (default: shipped)")
        sp.add_argument("--rules", help="correlation rules directory (default: shipped)")
        sp.set_defaults(func=cmd_scenario)
    rp = sub.add_parser("rules", help="correlation rules: list them or run their examples")
    rps = rp.add_subparsers(dest="rules_cmd", required=True)
    for verb in ("list", "test", "export", "bench"):
        sp = rps.add_parser(verb)
        sp.add_argument("directory", nargs="?", help="a rules directory (default: shipped)")
        if verb == "export":
            sp.add_argument("--out", help="write one Sigma file per rule here (default: stdout)")
        if verb == "bench":
            sp.add_argument("--events", type=int, default=100_000, help="events to feed")
            sp.add_argument("--actors", type=int, default=20_000, help="distinct addresses")
            sp.add_argument("--seed", type=int, default=1)
            sp.add_argument("--json", action="store_true")
            sp.add_argument(
                "--worst-case",
                action="store_true",
                help="measure the memory of every rule filled to its bounds instead",
            )
            sp.add_argument(
                "--sample", type=int, default=1000, help="worst-case groups built per rule"
            )
            sp.add_argument("--sites", type=int, default=1, help="sites, for the worst-case total")
        sp.set_defaults(func=cmd_rules)
    return p


def cmd_config_env(args: argparse.Namespace) -> int:
    """The new name of each old variable in use (ADR 0042); never a value."""
    from teufelsberg.config import legacy_env_names, new_name

    names = legacy_env_names(os.environ)
    if not names:
        print("No TEUFELSBERG_ variables are set: nothing to rename.")
        return 0
    print("Rename these variables (the values stay the same):")
    for name in names:
        print(f"  {name} -> {new_name(name)}")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    configure_logging("WARNING" if args.command != "serve" else "INFO")
    result: int = args.func(args)
    return result


if __name__ == "__main__":
    raise SystemExit(main())
