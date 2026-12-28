# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Source registry (ADR 0020): one lifecycle for YAML and API sources, applied live.

The registry owns the shared ``sources`` map (name -> SourceRuntime) that ingestion,
freshness and the plugin host read. Only *active* sources are in it: a ``disabled``
(paused) or ``retired`` (removed) source is absent, so its endpoint answers 401 and
its plugin task is stopped. Rows are never deleted: events and evidence reference
them by id.

Every change goes through one lock: a database transaction (revision + 1), audit
entries, then the in-memory swap. A rebuilt runtime keeps the previous lock and
rate windows, so dedup stays serialized and a change cannot reset a limit. Changes
written by another process (the CLI) are picked up by ``refresh``.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from pydantic import ValidationError
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from teufelsberg import credentials
from teufelsberg.config import (
    HEARTBEAT_MISSED,
    ConfigError,
    Settings,
    SourceSettings,
    SyslogSenders,
    sender_conflicts,
)
from teufelsberg.db.models import IngestToken, IocIndicator, Source
from teufelsberg.decoys import is_decoy_source
from teufelsberg.evidence.chain import GLOBAL_CHAIN
from teufelsberg.evidence.writer import EvidenceWriter
from teufelsberg.ingest.limits import SlidingWindow
from teufelsberg.ingest.sources import (
    SourceRuntime,
    _config_version,
    _plugin_and_options,
    _read_secret,
)
from teufelsberg.ingest.vocab import CORE_CATEGORIES
from teufelsberg.plugins.api import file_options
from teufelsberg.plugins.registry import available_plugins

# Fields an API client may change on a runtime source. Name, plugin and site define
# the source: changing them means a new source.
PATCHABLE = frozenset(
    {
        "enabled",
        "allowed_ips",
        "senders",
        "expected_freshness_s",
        "heartbeat_interval_s",
        "liveness_warning",
        "store_raw",
        "dedup_window_s",
        "soft_limit_per_min",
        "hard_limit_per_min",
        "max_body_bytes",
        "options",
        "scoring",
    }
)
NOT_FROM_API = frozenset({"secret_file"})  # file references are never accepted from the API


class SourceError(Exception):
    """A rejected change. ``status`` is the HTTP status the API answers with."""

    def __init__(self, status: int, message: str, **extra: Any) -> None:
        super().__init__(message)
        self.status = status
        self.extra = extra


@dataclass
class _Carry:
    """State that survives a rebuild of the same source."""

    lock: asyncio.Lock
    soft: SlidingWindow
    hard: SlidingWindow


def _definition(cfg: SourceSettings) -> dict[str, Any]:
    data: dict[str, Any] = cfg.model_dump(mode="json", exclude={"secret_file"})
    return data


def _one_line(exc: ValidationError, prefix: str) -> str:
    parts = []
    for err in exc.errors(include_input=False, include_url=False):
        where = ".".join(str(p) for p in err["loc"])
        msg = str(err["msg"]).removeprefix("Value error, ")
        parts.append(f"{prefix}{where}: {msg}" if where else f"{prefix.rstrip('.')}: {msg}")
    return "; ".join(parts)


class _DecoyResumed(SourceError):
    pass


class SourceRegistry:
    def __init__(
        self,
        sessionmaker: async_sessionmaker[AsyncSession],
        writer: EvidenceWriter,
        settings: Settings,
        site_ids: dict[str, str],
        sources: dict[str, SourceRuntime] | None = None,
    ) -> None:
        self.sessionmaker = sessionmaker
        self.writer = writer
        self.settings = settings
        self.site_ids = site_ids
        # A site's effective domains (ADR 0031): the app wires the settings store here.
        self.domains_for: Callable[[str], list[str]] = lambda name: next(
            (list(s.domains) for s in settings.sites if s.name == name), []
        )
        self.sources: dict[str, SourceRuntime] = {} if sources is None else sources
        self.revisions: dict[str, int] = {}  # runtime sources: last revision applied
        # Decrypted outbound credentials by source id (ADR 0020), loaded at startup and
        # kept in step by set_credential / clear_credential.
        self.credentials: dict[str, dict[str, str]] = {}
        self._carry: dict[str, _Carry] = {}
        self._lock = asyncio.Lock()
        # Set by the app once the plugin host exists: (name, runtime or None) -> None.
        self.on_change: Callable[[str, SourceRuntime | None], None] = lambda _n, _r: None

    # --- building ---------------------------------------------------------------------

    def _build(self, row: Source, cfg: SourceSettings) -> SourceRuntime:
        plugin_cls, options = _plugin_and_options(cfg)
        plugin = plugin_cls()
        site = next(s for s in self.settings.sites if s.name == cfg.site)
        networks = list(site.internal_networks)
        domains = tuple(self.domains_for(site.name)) if plugin.targets_from_requests else ()
        carry = self._carry.get(cfg.name)
        if carry is None:
            carry = _Carry(
                asyncio.Lock(),
                SlidingWindow(cfg.soft_limit_per_min),
                SlidingWindow(cfg.hard_limit_per_min),
            )
            self._carry[cfg.name] = carry
        carry.soft.limit = cfg.soft_limit_per_min
        carry.hard.limit = cfg.hard_limit_per_min
        return SourceRuntime(
            name=cfg.name,
            id=row.id,
            site_id=row.site_id,
            cfg=cfg,
            plugin=plugin,
            secret=_read_secret(cfg),
            networks=networks,
            config_version=_config_version(cfg, plugin, networks, domains),
            expected_freshness_s=(
                cfg.heartbeat_interval_s * HEARTBEAT_MISSED
                if cfg.heartbeat_interval_s
                else cfg.expected_freshness_s or plugin.default_freshness_s(options)
            ),
            store_raw=plugin.default_store_raw if cfg.store_raw is None else cfg.store_raw,
            categories=CORE_CATEGORIES | plugin.extra_categories,
            options=options,
            soft=carry.soft,
            hard=carry.hard,
            lock=carry.lock,
            domains=domains,
            credentials=dict(self.credentials.get(row.id, {})),
        )

    def _activate(self, row: Source, cfg: SourceSettings) -> None:
        runtime = self._build(row, cfg)
        self.sources[cfg.name] = runtime
        self.on_change(cfg.name, runtime)

    def _deactivate(self, name: str) -> None:
        if self.sources.pop(name, None) is not None:
            self.on_change(name, None)

    # --- audit --------------------------------------------------------------------------

    async def _audit(
        self, row: Source, action: str, actor_type: str, actor_id: str, **details: Any
    ) -> None:
        await self.writer.append_audit(
            chain_id=row.site_id,
            site_id=row.site_id,
            actor_type=actor_type,  # type: ignore[arg-type]
            actor_id=actor_id,
            action=action,
            subject=f"source:{row.config_ref}",
            details={
                "source": row.config_ref,
                "origin": row.origin,
                "revision": row.revision,
                **details,
            },
        )

    async def _revoke_tokens(self, session: AsyncSession, row: Source) -> list[str]:
        now = datetime.now(UTC)
        revoked = []
        for token in (
            await session.execute(
                select(IngestToken).where(
                    IngestToken.source_id == row.id, IngestToken.revoked_at.is_(None)
                )
            )
        ).scalars():
            token.revoked_at = now
            revoked.append(token.id)
        return revoked

    async def _audit_revoked(
        self, row: Source, token_ids: list[str], actor: tuple[str, str]
    ) -> None:
        for token_id in token_ids:
            await self.writer.append_audit(
                chain_id=row.site_id,
                site_id=row.site_id,
                actor_type=actor[0],  # type: ignore[arg-type]
                actor_id=actor[1],
                action="ingest_token.revoked",
                subject=f"source:{row.config_ref}",
                details={"token_id": token_id, "reason": "source_retired"},
            )

    # --- startup ------------------------------------------------------------------------

    async def load(self) -> dict[str, SourceRuntime]:
        """Reconcile YAML sources and load API sources (startup)."""
        async with self._lock:
            await self._load()
        return self.sources

    async def _load(self) -> None:
        async with self.sessionmaker() as s:
            self.credentials = await credentials.load_all(s, self.writer.vault)
        config_names = {cfg.name for cfg in self.settings.sources}
        pending_audit: list[tuple[Source, str, dict[str, Any]]] = []
        revoked: list[tuple[Source, list[str]]] = []
        activate: list[tuple[Source, SourceSettings]] = []
        async with self.sessionmaker.begin() as s:
            rows = {r.config_ref: r for r in (await s.execute(select(Source))).scalars()}
            for cfg in self.settings.sources:
                row = rows.get(cfg.name)
                if row is not None and row.origin == "runtime":
                    raise ConfigError(
                        f"sources.{cfg.name}: the name belongs to a source created through "
                        "the API; rename the YAML source"
                    )
                plugin_cls, _ = _plugin_and_options(cfg)
                definition = _definition(cfg)
                if row is None:
                    row = Source(
                        config_ref=cfg.name,
                        site_id=self.site_ids[cfg.site],
                        plugin_type=cfg.plugin,
                        role="collector",
                        mode=plugin_cls.mode,
                        expected_freshness_s=0,
                        status="pending" if cfg.enabled else "disabled",
                        origin="config",
                        definition=definition,
                        revision=1,
                        created_by="config",
                        updated_at=datetime.now(UTC),
                    )
                    s.add(row)
                    await s.flush()
                    pending_audit.append(
                        (row, "source.added", {"plugin": cfg.plugin, "site": cfg.site})
                    )
                else:
                    if row.definition != definition:
                        changed = sorted(
                            k
                            for k in set(definition) | set(row.definition or {})
                            if definition.get(k) != (row.definition or {}).get(k)
                        )
                        row.definition = definition
                        row.revision += 1
                        row.updated_at = datetime.now(UTC)
                        if row.status != "retired":
                            pending_audit.append((row, "source.updated", {"fields": changed}))
                    row.site_id = self.site_ids[cfg.site]
                    row.plugin_type = cfg.plugin
                    row.mode = plugin_cls.mode
                    if row.status == "retired":
                        row.status = "pending" if cfg.enabled else "disabled"
                        pending_audit.append((row, "source.restored", {}))
                    elif row.status == "disabled" and cfg.enabled:
                        row.status = "pending"
                        pending_audit.append((row, "source.reenabled", {}))
                    elif row.status != "disabled" and not cfg.enabled:
                        row.status = "disabled"
                        pending_audit.append((row, "source.disabled", {}))
                if cfg.enabled:
                    activate.append((row, cfg))
            for name, row in rows.items():
                if row.origin == "config" and name not in config_names:
                    if row.status != "retired":
                        row.status = "retired"
                        row.revision += 1
                        row.updated_at = datetime.now(UTC)
                        revoked.append((row, await self._revoke_tokens(s, row)))
                        pending_audit.append((row, "source.retired", {"reason": "not_configured"}))
                elif row.origin == "runtime":
                    self.revisions[name] = row.revision
                    if row.status in ("retired", "disabled"):
                        continue
                    try:
                        cfg = SourceSettings.model_validate(row.definition or {})
                        self._build(row, cfg)  # validates plugin, options, site
                    except (ValidationError, ConfigError, StopIteration, LookupError):
                        row.status = "error"
                        row.last_error = "the stored definition is no longer valid"
                        continue
                    activate.append((row, cfg))
            for row, cfg in activate:
                built = self._build(row, cfg)
                row.expected_freshness_s = built.expected_freshness_s
        for row, cfg in activate:
            self._activate(row, cfg)
        for row, action, details in pending_audit:
            await self._audit(row, action, "system", "config", **details)
        for row, token_ids in revoked:
            await self._audit_revoked(row, token_ids, ("system", "config"))

    # --- API operations -----------------------------------------------------------------

    def _validate(self, data: dict[str, Any]) -> SourceSettings:
        for key in NOT_FROM_API & set(data):
            raise SourceError(422, f"{key}: file references are not accepted through the API")
        try:
            cfg = SourceSettings.model_validate(data)
        except ValidationError as exc:
            raise SourceError(422, _one_line(exc, "")) from exc
        if cfg.site not in self.site_ids:
            raise SourceError(422, f"site: unknown site {cfg.site}")
        try:
            plugin_cls, _ = _plugin_and_options(cfg)
        except ConfigError as exc:
            raise SourceError(422, str(exc).removeprefix(f"sources.{cfg.name}.")) from exc
        for name in sorted(file_options(plugin_cls.options_model) & set(cfg.options)):
            if cfg.options[name] != credentials.STORED:
                raise SourceError(
                    422,
                    f"options.{name}: file references are not accepted through the API; "
                    f'send the value in credentials.{name} (the option becomes "@stored")',
                )
        if (
            cfg.senders is not None
            and cfg.senders.cert_sha256
            and self.settings.syslog.tls_port is None
        ):
            raise SourceError(
                422,
                "senders: certificates need the TLS listener; set syslog.tls_port "
                "(see the syslog guide) or name the devices by address",
            )
        return cfg

    async def _check_senders(self, session: AsyncSession, cfg: SourceSettings) -> None:
        """A sender belongs to one source (ADR 0032): refuse one another source claims."""
        if cfg.senders is None:
            return
        claimed = {s.name: s.senders for s in self.settings.sources if s.senders is not None}
        rows = await session.execute(
            select(Source.config_ref, Source.definition).where(
                Source.origin == "runtime", Source.status != "retired"
            )
        )
        for name, definition in rows:
            raw = (definition or {}).get("senders")
            if raw:
                claimed[name] = SyslogSenders.model_validate(raw)
        conflict = sender_conflicts(cfg.name, cfg.senders, claimed)
        if conflict:
            raise SourceError(409, f"senders: {conflict}")

    async def _row(self, session: AsyncSession, name: str) -> Source:
        row = (
            await session.execute(select(Source).where(Source.config_ref == name, Source.managed()))
        ).scalar_one_or_none()
        if row is None:
            raise SourceError(404, "source not found")
        return row

    @staticmethod
    def _check_revision(row: Source, if_match: str | None) -> None:
        if if_match is None:
            return
        wanted = if_match.strip().removeprefix("W/").strip('"')
        if wanted != str(row.revision):
            raise SourceError(
                412,
                "the source changed since it was read",
                revision=row.revision,
                definition=row.definition,
            )

    def _take_credentials(self, data: dict[str, Any]) -> tuple[dict[str, Any], dict[str, str]]:
        """Split ``credentials`` off a body; each names a file option of the plugin, which
        is set to ``@stored``."""
        data = dict(data)
        given = data.pop("credentials", None) or {}
        if not isinstance(given, dict):
            raise SourceError(422, "credentials: an object of option names and values")
        if not given:
            return data, {}
        plugin_cls = available_plugins().get(str(data.get("plugin") or ""))
        allowed = file_options(plugin_cls.options_model) if plugin_cls else set()
        values: dict[str, str] = {}
        for option, value in given.items():
            if option not in allowed:
                raise SourceError(422, f"credentials.{option}: not a credential of this plugin")
            try:
                values[option] = credentials.check_value(value)
            except credentials.CredentialError as exc:
                raise SourceError(422, f"credentials.{option}: {exc}") from exc
        data["options"] = {
            **(data.get("options") or {}),
            **dict.fromkeys(values, credentials.STORED),
        }
        return data, values

    def _missing_credentials(self, cfg: SourceSettings, have: set[str]) -> None:
        for option, value in sorted(cfg.options.items()):
            if value == credentials.STORED and option not in have:
                raise SourceError(
                    422, f"options.{option}: no stored credential; send it in credentials.{option}"
                )

    async def create(self, data: dict[str, Any], actor: str) -> Source:
        data, secrets_given = self._take_credentials(data)
        cfg = self._validate(data)
        self._missing_credentials(cfg, set(secrets_given))
        async with self._lock:
            async with self.sessionmaker.begin() as s:
                existing = (
                    await s.execute(
                        select(Source).where(Source.config_ref == cfg.name, Source.managed())
                    )
                ).scalar_one_or_none()
                if existing is not None:
                    raise SourceError(409, f"name: {cfg.name} is already used")
                await self._check_senders(s, cfg)
                plugin_cls, _ = _plugin_and_options(cfg)
                row = Source(
                    config_ref=cfg.name,
                    site_id=self.site_ids[cfg.site],
                    plugin_type=cfg.plugin,
                    role="collector",
                    mode=plugin_cls.mode,
                    expected_freshness_s=0,
                    status="pending" if cfg.enabled else "disabled",
                    origin="runtime",
                    definition=_definition(cfg),
                    revision=1,
                    created_by=actor,
                    updated_at=datetime.now(UTC),
                )
                s.add(row)
                await s.flush()
                now = datetime.now(UTC)
                for option, value in sorted(secrets_given.items()):
                    await credentials.store(s, self.writer.vault, row.id, option, value, actor, now)
                if secrets_given:
                    self.credentials[row.id] = dict(secrets_given)
                if cfg.enabled:
                    row.expected_freshness_s = self._build(row, cfg).expected_freshness_s
            self.revisions[cfg.name] = row.revision
            if cfg.enabled:
                self._activate(row, cfg)
            await self._audit(
                row,
                "source.added",
                "user",
                actor,
                plugin=cfg.plugin,
                site=cfg.site,
                fields=sorted(data),
            )
            for option in sorted(secrets_given):
                await self._audit(row, "credential.set", "user", actor, option=option)
            return row

    async def update(
        self, name: str, patch: dict[str, Any], actor: str, if_match: str | None = None
    ) -> Source:
        try:
            return await self._update(name, patch, actor, if_match)
        except _DecoyResumed as exc:
            # someone tried to start a decoy (ADR 0065): never; and reported
            await self.writer.append_audit(
                chain_id=GLOBAL_CHAIN,
                site_id=None,
                actor_type="user",
                actor_id=actor,
                action="auth.decoy_used",
                subject=f"source:{exc.extra['source']}",
                details={"kind": "source"},
            )
            raise SourceError(exc.status, str(exc)) from None

    def _decoy(self, row: Source) -> bool:
        secret = self.settings.sentinel.secret
        return is_decoy_source(
            row.plugin_state, row.id, secret.get_secret_value().encode() if secret else None
        )

    async def _update(
        self, name: str, patch: dict[str, Any], actor: str, if_match: str | None = None
    ) -> Source:
        bad = sorted(set(patch) - PATCHABLE - {"credentials"})
        if bad:
            raise SourceError(422, f"{bad[0]}: cannot be changed; create a new source instead")
        async with self._lock:
            async with self.sessionmaker.begin() as s:
                row = await self._row(s, name)
                if row.origin != "runtime":
                    raise SourceError(409, "configured in the YAML; change it there")
                if row.status == "retired":
                    raise SourceError(409, "retired; restore it first")
                self._check_revision(row, if_match)
                given = patch.get("credentials")
                patch = {k: v for k, v in patch.items() if k != "credentials"}
                merged = {**(row.definition or {}), **patch}
                if given:
                    merged["credentials"] = given
                merged, secrets_given = self._take_credentials(merged)
                cfg = self._validate(merged)
                self._missing_credentials(
                    cfg, set(secrets_given) | set(self.credentials.get(row.id, {}))
                )
                await self._check_senders(s, cfg)
                now = datetime.now(UTC)
                for option, value in sorted(secrets_given.items()):
                    await credentials.store(s, self.writer.vault, row.id, option, value, actor, now)
                if secrets_given:
                    self.credentials[row.id] = {
                        **self.credentials.get(row.id, {}),
                        **secrets_given,
                    }
                old = row.definition or {}
                new = _definition(cfg)
                changed = sorted(k for k in new if new.get(k) != old.get(k))
                if not changed and not secrets_given:
                    return row
                row.definition = new
                row.revision += 1
                row.updated_at = datetime.now(UTC)
                was_enabled = bool(old.get("enabled", True))
                if cfg.enabled and not was_enabled and self._decoy(row):
                    raise _DecoyResumed(409, "the source cannot be resumed", source=row.config_ref)
                if cfg.enabled and not was_enabled:
                    row.status = "pending"
                elif not cfg.enabled:
                    row.status = "disabled"
                if cfg.enabled:
                    row.expected_freshness_s = self._build(row, cfg).expected_freshness_s
            self.revisions[name] = row.revision
            if cfg.enabled:
                self._activate(row, cfg)
            else:
                self._deactivate(name)
            other = [f for f in changed if f != "enabled"]
            if other:
                extra: dict[str, Any] = {}
                if "options" in other:  # which options, never their values
                    before = dict(old.get("options") or {})
                    after = dict(new.get("options") or {})
                    extra["options"] = sorted(
                        k for k in set(before) | set(after) if before.get(k) != after.get(k)
                    )
                await self._audit(row, "source.updated", "user", actor, fields=other, **extra)
            for option in sorted(secrets_given):
                await self._audit(row, "credential.set", "user", actor, option=option)
            if "enabled" in changed:
                action = "source.reenabled" if cfg.enabled else "source.disabled"
                await self._audit(row, action, "user", actor)
            return row

    async def set_credential(self, name: str, option: str, value: Any, actor: str) -> None:
        """Store or replace one credential; the source's plugin restarts with it."""
        await self._change_credential(name, option, value, actor)

    async def clear_credential(self, name: str, option: str, actor: str) -> None:
        await self._change_credential(name, option, None, actor)

    async def _change_credential(self, name: str, option: str, value: Any, actor: str) -> None:
        async with self._lock:
            async with self.sessionmaker.begin() as s:
                row = await self._row(s, name)
                if row.status == "retired":
                    raise SourceError(409, "retired; restore it first")
                plugin_cls = available_plugins().get(row.plugin_type)
                if plugin_cls is None or option not in file_options(plugin_cls.options_model):
                    raise SourceError(404, f"{option}: not a credential of this plugin")
                if value is None:
                    if not await credentials.remove(s, row.id, option):
                        raise SourceError(404, f"{option}: no credential is stored")
                    self.credentials.get(row.id, {}).pop(option, None)
                else:
                    try:
                        clean = credentials.check_value(value)
                    except credentials.CredentialError as exc:
                        raise SourceError(422, str(exc)) from exc
                    await credentials.store(
                        s, self.writer.vault, row.id, option, clean, actor, datetime.now(UTC)
                    )
                    self.credentials.setdefault(row.id, {})[option] = clean
                # a new revision: another process (the server, the CLI) picks it up
                row.revision += 1
                row.updated_at = datetime.now(UTC)
            self.revisions[name] = row.revision
            active = self.sources.get(name)
            if active is not None:  # restart the plugin with the new value
                self._activate(row, active.cfg)
            action = "credential.cleared" if value is None else "credential.set"
            await self._audit(row, action, "user", actor, option=option)

    async def retire(self, name: str, actor: str, if_match: str | None = None) -> None:
        async with self._lock:
            async with self.sessionmaker.begin() as s:
                row = await self._row(s, name)
                if row.origin != "runtime":
                    raise SourceError(409, "configured in the YAML; remove it there")
                if row.status == "retired":
                    return
                self._check_revision(row, if_match)
                row.status = "retired"
                row.revision += 1
                row.updated_at = datetime.now(UTC)
                token_ids = await self._revoke_tokens(s, row)
                # A retired indicator feed keeps no third-party list (ADR 0040, 0023).
                await s.execute(delete(IocIndicator).where(IocIndicator.source_id == row.id))
                # Nor any outbound credential: a restore asks for it again (ADR 0020).
                await credentials.remove(s, row.id)
                self.credentials.pop(row.id, None)
            self.revisions[name] = row.revision
            self._deactivate(name)
            await self._audit(row, "source.retired", "user", actor)
            await self._audit_revoked(row, token_ids, ("user", actor))

    async def restore(self, name: str, actor: str, if_match: str | None = None) -> Source:
        async with self._lock:
            async with self.sessionmaker.begin() as s:
                row = await self._row(s, name)
                if row.origin != "runtime":
                    raise SourceError(409, "configured in the YAML; declare it there again")
                if row.status != "retired":
                    raise SourceError(409, "not retired")
                self._check_revision(row, if_match)
                cfg = self._validate(row.definition or {})
                await self._check_senders(s, cfg)
                row.status = "pending" if cfg.enabled else "disabled"
                row.revision += 1
                row.updated_at = datetime.now(UTC)
            self.revisions[name] = row.revision
            if cfg.enabled:
                self._activate(row, cfg)
            await self._audit(row, "source.restored", "user", actor)
            return row

    # --- other processes ----------------------------------------------------------------

    def apply_domains(self, site: str) -> None:
        """A site's domains changed: its sources whose targets come from requests use
        them for the events received from now on, without a restart."""
        site_id = self.site_ids.get(site)
        domains = tuple(self.domains_for(site))
        for src in self.sources.values():
            if src.site_id == site_id and src.plugin.targets_from_requests:
                src.domains = domains
                src.config_version = _config_version(src.cfg, src.plugin, src.networks, domains)

    async def refresh(self) -> None:
        """Apply runtime-source changes written by another process (the CLI)."""
        async with self._lock, self.sessionmaker() as s:
            rows = (
                (await s.execute(select(Source).where(Source.origin == "runtime"))).scalars().all()
            )
            for row in rows:
                name = row.config_ref
                if self.revisions.get(name) == row.revision:
                    continue
                self.revisions[name] = row.revision
                # "error" is a failing fetch, not an invalid definition (that is checked
                # below): a source in error stays active, as at startup.
                if row.status in ("retired", "disabled"):
                    self._deactivate(name)
                    continue
                self.credentials[row.id] = await credentials.load_for(s, self.writer.vault, row.id)
                try:
                    cfg = SourceSettings.model_validate(row.definition or {})
                    self._activate(row, cfg)
                except (ValidationError, ConfigError, StopIteration, LookupError):
                    self._deactivate(name)


def public(row: Source, site_name: str | None, active_tokens: int | None = None) -> dict[str, Any]:
    """API view of a source row: no secrets are ever stored in it."""

    def iso(value: datetime | None) -> str | None:
        return value.isoformat() if value else None

    data = {
        "name": row.config_ref,
        "origin": row.origin,
        "site": site_name,
        "plugin": row.plugin_type,
        "mode": row.mode,
        "status": row.status,
        "revision": row.revision,
        "expected_freshness_s": row.expected_freshness_s,
        "last_event_at": iso(row.last_event_at),
        "last_success_at": iso(row.last_success_at),
        "last_heartbeat_at": iso(row.last_heartbeat_at),
        "last_error_at": iso(row.last_error_at),
        "last_error": row.last_error,
        "last_error_code": row.last_error_code,
        "last_error_status": row.last_error_status,
        "retry_after_until": iso(row.retry_after_until),
        "updated_at": iso(row.updated_at),
    }
    if active_tokens is not None:
        data["active_tokens"] = active_tokens
    return data


def definition_json(row: Source) -> str:
    return json.dumps(row.definition or {}, sort_keys=True)
