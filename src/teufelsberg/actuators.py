# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Actuators of the sites (ADR 0006, 0020, 0072): which plugin acts on which site, with
which options and write credential.

Actuators come from the YAML (``response.actuators``, read-only here, their credentials
in files) or from the API and the UI (rows of ``actuator``, credentials encrypted in
``actuator_credential``). A name is unique across both; the YAML wins.

An actuator is off until a person enables it. It carries out only the actions its
plugin declares, and only for its own site.
"""

from __future__ import annotations

import secrets
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from structlog import get_logger

from teufelsberg.credentials import STORED, check_value
from teufelsberg.db.models import ActionExecution, Actuator, ActuatorCredential
from teufelsberg.plugins.actuators import (
    ActionLimits,
    ActuatorPlugin,
    CheckResult,
    available_actuators,
)
from teufelsberg.plugins.api import PluginLog, credential_options, redact_ips

if TYPE_CHECKING:
    from teufelsberg.config import ActuatorSettings, Settings
    from teufelsberg.vault import Vault

log = get_logger(__name__)
INFO = b"teufelsberg actuator credential v1"
ACTIVE = ("queued", "executing", "succeeded", "reverting", "held")


class ActuatorStoreError(ValueError):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


class ActuatorSpec(BaseModel):
    """An actuator as the API creates it. Credentials are set apart, never here."""

    model_config = ConfigDict(extra="forbid")
    name: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,62}$")
    plugin: str = Field(min_length=1, max_length=100)
    site: str = Field(min_length=1, max_length=100)
    enabled: bool = False
    dry_run: bool = False
    options: dict[str, Any] = Field(default_factory=dict)


def _aead(vault: Vault) -> AESGCM:
    return AESGCM(vault.derive(INFO))


def _aad(actuator_id: str, option: str) -> bytes:
    return f"{actuator_id}\x1f{option}".encode()


def seal(vault: Vault, actuator_id: str, option: str, value: str) -> tuple[bytes, bytes]:
    nonce = secrets.token_bytes(12)
    return nonce, _aead(vault).encrypt(nonce, value.encode("utf-8"), _aad(actuator_id, option))


def unseal(vault: Vault, row: ActuatorCredential) -> str | None:
    try:
        plain = _aead(vault).decrypt(row.nonce, row.ciphertext, _aad(row.actuator_id, row.option))
    except InvalidTag:  # another key, or a row moved by hand: as if not set
        return None
    return plain.decode("utf-8")


async def reencrypt(session: AsyncSession, old: Vault, new: Vault) -> int:
    """With the vault key rotation (same transaction): every credential under the new key."""
    n = 0
    for row in await session.scalars(select(ActuatorCredential)):
        value = unseal(old, row)
        if value is None:
            continue
        row.nonce, row.ciphertext = seal(new, row.actuator_id, row.option, value)
        n += 1
    return n


class _SafeLog:
    """The plugin's log: third-party text is IP-redacted and cut short."""

    def __init__(self, name: str) -> None:
        self._log = get_logger(f"actuator.{name}")

    def _clean(self, kw: dict[str, Any]) -> dict[str, Any]:
        return {k: redact_ips(str(v))[:300] if isinstance(v, str) else v for k, v in kw.items()}

    def info(self, event: str, **kw: Any) -> Any:
        return self._log.info(event, **self._clean(kw))

    def warning(self, event: str, **kw: Any) -> Any:
        return self._log.warning(event, **self._clean(kw))

    def error(self, event: str, **kw: Any) -> Any:
        return self._log.error(event, **self._clean(kw))


@dataclass
class Entry:
    name: str
    site: str  # the site's name
    site_id: str
    plugin_name: str
    origin: str  # config | runtime
    enabled: bool
    dry_run: bool
    raw_options: dict[str, Any]
    options: dict[str, Any] = field(default_factory=dict)  # validated, defaults applied
    plugin: ActuatorPlugin | None = None
    error: str | None = None  # unknown plugin, invalid options
    id: str | None = None  # runtime actuators
    revision: int = 0
    credentials: dict[str, str] = field(default_factory=dict)  # runtime, decrypted
    credential_changes: dict[str, datetime] = field(default_factory=dict)

    def carries(self, action: str) -> bool:
        return self.plugin is not None and action in type(self.plugin).actions

    def limits(self, action: str) -> ActionLimits:
        assert self.plugin is not None
        return type(self.plugin).actions[action]

    @property
    def needed_credentials(self) -> set[str]:
        if self.plugin is None:
            return set()
        return credential_options(type(self.plugin).options_model)

    @property
    def missing_credentials(self) -> list[str]:
        if self.origin == "config":
            return sorted(k for k in self.needed_credentials if not self.raw_options.get(k))
        return sorted(k for k in self.needed_credentials if k not in self.credentials)

    @property
    def usable(self) -> bool:
        return self.enabled and self.error is None and not self.missing_credentials


class Context:
    """What the actuator may use (ADR 0014): its options, its secrets, a log."""

    def __init__(self, entry: Entry) -> None:
        self._entry = entry
        self._log: PluginLog = _SafeLog(entry.name)

    @property
    def actuator_name(self) -> str:
        return self._entry.name

    @property
    def options(self) -> Mapping[str, Any]:
        return self._entry.options

    @property
    def log(self) -> PluginLog:
        return self._log

    def secret(self, option: str) -> str:
        if self._entry.origin == "runtime":
            value = self._entry.credentials.get(option)
            if value is None:
                raise KeyError(f"no credential is stored for {option!r} of {self._entry.name!r}")
            return value
        path = self._entry.raw_options.get(option)
        if not path:
            raise KeyError(f"option {option!r} is not set for actuator {self._entry.name!r}")
        return Path(str(path)).read_text(encoding="utf-8").strip()


def _messages(exc: ValidationError) -> str:
    parts = []
    for e in exc.errors():
        where = ".".join(str(p) for p in e["loc"])
        parts.append(f"options.{where}: {e['msg']}" if where else e["msg"])
    return "; ".join(parts)[:500]


class ActuatorStore:
    def __init__(
        self,
        sessionmaker: async_sessionmaker[AsyncSession],
        vault: Vault,
        settings: Settings,
        site_ids: Mapping[str, str],
    ) -> None:
        self.sessionmaker = sessionmaker
        self.vault = vault
        self.settings = settings
        self.site_ids = site_ids
        self.entries: dict[str, Entry] = {}

    def acting(self, site: str | None = None) -> bool:
        """Whether a responder can change another system now: enabled, out of dry run,
        with its credential (ADR 0072), on ``site`` or on any site. While none can,
        seetact is observe-only and says so."""
        return any(
            e.usable and not e.dry_run and (site is None or e.site == site)
            for e in self.entries.values()
        )

    # --- loading ------------------------------------------------------------------------

    def _site_name(self, site_id: str) -> str:
        return next((n for n, i in self.site_ids.items() if i == site_id), site_id)

    def _build(
        self,
        *,
        name: str,
        site: str,
        plugin: str,
        origin: str,
        enabled: bool,
        dry_run: bool,
        options: dict[str, Any],
        row_id: str | None = None,
        revision: int = 0,
    ) -> Entry:
        entry = Entry(
            name=name,
            site=site,
            site_id=self.site_ids.get(site, ""),
            plugin_name=plugin,
            origin=origin,
            enabled=enabled,
            dry_run=dry_run,
            raw_options=dict(options),
            id=row_id,
            revision=revision,
        )
        cls = available_actuators().get(plugin)
        if cls is None:
            entry.error = "unknown_plugin"
            return entry
        entry.plugin = cls()
        given = dict(options)
        if origin == "runtime":  # credentials are apart: valid as long as they are set later
            for key in credential_options(cls.options_model):
                given[key] = STORED
        try:
            entry.options = cls.options_model.model_validate(given).model_dump()
        except ValidationError as exc:
            entry.error = "invalid_options"
            log.warning("actuator_invalid_options", actuator=name, detail=_messages(exc))
        return entry

    def _from_settings(self, a: ActuatorSettings) -> Entry:
        return self._build(
            name=a.name,
            site=a.site,
            plugin=a.plugin,
            origin="config",
            enabled=a.enabled,
            dry_run=a.dry_run,
            options=dict(a.options),
        )

    async def load(self) -> None:
        self.entries = {a.name: self._from_settings(a) for a in self.settings.response.actuators}
        async with self.sessionmaker() as s:
            rows = list(await s.scalars(select(Actuator)))
            creds = list(await s.scalars(select(ActuatorCredential)))
        for row in rows:
            if row.name in self.entries:
                log.warning("actuator_shadowed", actuator=row.name)
                continue
            self._install(row, [c for c in creds if c.actuator_id == row.id])

    def _install(self, row: Actuator, creds: list[ActuatorCredential]) -> None:
        entry = self._build(
            name=row.name,
            site=self._site_name(row.site_id),
            plugin=row.plugin,
            origin="runtime",
            enabled=row.enabled,
            dry_run=row.dry_run,
            options=dict(row.options or {}),
            row_id=row.id,
            revision=row.revision,
        )
        for c in creds:
            value = unseal(self.vault, c)
            if value is not None:
                entry.credentials[c.option] = value
                entry.credential_changes[c.option] = c.changed_at
        self.entries[row.name] = entry

    async def _reload(self, name: str) -> None:
        async with self.sessionmaker() as s:
            row = await s.scalar(select(Actuator).where(Actuator.name == name))
            creds = (
                list(
                    await s.scalars(
                        select(ActuatorCredential).where(ActuatorCredential.actuator_id == row.id)
                    )
                )
                if row is not None
                else []
            )
        if row is None:
            self.entries.pop(name, None)
        else:
            self._install(row, creds)

    # --- reading ------------------------------------------------------------------------

    def get(self, name: str) -> Entry:
        entry = self.entries.get(name)
        if entry is None:
            raise ActuatorStoreError(404, "actuator not found")
        return entry

    def for_action(self, site_id: str, action: str) -> Entry | None:
        """The usable actuator of the site that carries out the action, first by name."""
        for name in sorted(self.entries):
            e = self.entries[name]
            if e.site_id == site_id and e.usable and e.carries(action):
                return e
        return None

    def context(self, entry: Entry) -> Context:
        return Context(entry)

    def public(self, site_ids: set[str] | None = None) -> list[dict[str, Any]]:
        return [self.one(n) for n in sorted(self.entries) if self._visible(n, site_ids)]

    def _visible(self, name: str, site_ids: set[str] | None) -> bool:
        return site_ids is None or self.entries[name].site_id in site_ids

    def one(self, name: str) -> dict[str, Any]:
        e = self.get(name)
        plugin = type(e.plugin) if e.plugin is not None else None
        needed = e.needed_credentials
        return {
            "name": e.name,
            "site": e.site,
            "plugin": e.plugin_name,
            "title": (plugin.title or e.plugin_name) if plugin else e.plugin_name,
            "origin": e.origin,
            "enabled": e.enabled,
            "dry_run": e.dry_run,
            "usable": e.usable,
            "error": e.error,
            "revision": e.revision,
            "options": {k: v for k, v in e.raw_options.items() if k not in needed},
            "actions": {
                a: {"default_s": lim.default_s, "max_s": lim.max_s}
                for a, lim in (plugin.actions.items() if plugin else [])
            },
            "credentials": {
                k: {
                    "set": k not in e.missing_credentials,
                    "changed_at": e.credential_changes[k].isoformat()
                    if k in e.credential_changes
                    else None,
                }
                for k in sorted(needed)
            },
        }

    # --- changing (runtime actuators only) ------------------------------------------------

    def _runtime(self, name: str, revision: int | None = None) -> Entry:
        e = self.get(name)
        if e.origin != "runtime":
            raise ActuatorStoreError(409, f"{name} is in the configuration file: change it there")
        if revision is not None and revision != e.revision:
            raise ActuatorStoreError(409, f"{name} was changed meanwhile; reload and try again")
        return e

    async def create(self, data: dict[str, Any], actor: str) -> dict[str, Any]:
        try:
            spec = ActuatorSpec.model_validate(data)
        except ValidationError as exc:
            raise ActuatorStoreError(422, _messages(exc)) from None
        if spec.name in self.entries:
            raise ActuatorStoreError(409, f"an actuator named {spec.name} exists")
        site_id = self.site_ids.get(spec.site)
        if site_id is None:
            raise ActuatorStoreError(422, f"site: no such site: {spec.site}")
        cls = available_actuators().get(spec.plugin)
        if cls is None:
            raise ActuatorStoreError(422, f"plugin: no such actuator: {spec.plugin}")
        secret_keys = credential_options(cls.options_model) & set(spec.options)
        if secret_keys:
            raise ActuatorStoreError(
                422, "credentials are set apart, never with the options: " + ", ".join(secret_keys)
            )
        if spec.enabled:
            raise ActuatorStoreError(422, "enabled: set the credential first, then enable it")
        self._validate(cls, spec.options)
        now = datetime.now(UTC)
        async with self.sessionmaker.begin() as s:
            s.add(
                Actuator(
                    site_id=site_id,
                    name=spec.name,
                    plugin=spec.plugin,
                    enabled=False,
                    dry_run=spec.dry_run,
                    options=spec.options,
                    revision=1,
                    created_by=actor[:64],
                    created_at=now,
                    updated_at=now,
                )
            )
        await self._reload(spec.name)
        return {
            "name": spec.name,
            "site": spec.site,
            "plugin": spec.plugin,
            "dry_run": spec.dry_run,
        }

    @staticmethod
    def _validate(cls: type[ActuatorPlugin], options: dict[str, Any]) -> None:
        given = {**options, **{k: STORED for k in credential_options(cls.options_model)}}
        try:
            cls.options_model.model_validate(given)
        except ValidationError as exc:
            raise ActuatorStoreError(422, _messages(exc)) from None

    async def update(
        self, name: str, changes: dict[str, Any], revision: int, actor: str
    ) -> dict[str, Any] | None:
        e = self._runtime(name, revision)
        unknown = set(changes) - {"enabled", "dry_run", "options"}
        if unknown:
            raise ActuatorStoreError(422, f"cannot change: {', '.join(sorted(unknown))}")
        if "options" in changes:
            if not isinstance(changes["options"], dict) or e.plugin is None:
                raise ActuatorStoreError(422, "options: an object")
            secret_keys = e.needed_credentials & set(changes["options"])
            if secret_keys:
                raise ActuatorStoreError(422, "credentials are set apart, never with the options")
            self._validate(type(e.plugin), changes["options"])
        for key in ("enabled", "dry_run"):
            if key in changes and not isinstance(changes[key], bool):
                raise ActuatorStoreError(422, f"{key}: true or false")
        if changes.get("enabled") and e.error is not None:
            raise ActuatorStoreError(409, f"{name} cannot be enabled: {e.error}")
        if changes.get("enabled") and e.missing_credentials:
            raise ActuatorStoreError(
                409, f"set the credential first: {', '.join(e.missing_credentials)}"
            )
        done = {
            k: v
            for k, v in changes.items()
            if (k == "options" and v != e.raw_options) or (k != "options" and v != getattr(e, k))
        }
        if not done:
            return None
        async with self.sessionmaker.begin() as s:
            row = await s.get(Actuator, e.id)
            assert row is not None
            for k, v in done.items():
                setattr(row, k, v)
            row.revision += 1
            row.updated_at = datetime.now(UTC)
        await self._reload(name)
        return {"name": name, **{k: v for k, v in done.items() if k != "options"}} | (
            {"options": sorted(done["options"])} if "options" in done else {}
        )

    async def delete(self, name: str, revision: int, actor: str) -> dict[str, Any]:
        e = self._runtime(name, revision)
        async with self.sessionmaker.begin() as s:
            live = await s.scalar(
                select(ActionExecution.id)
                .where(ActionExecution.actuator == name, ActionExecution.state.in_(ACTIVE))
                .limit(1)
            )
            if live is not None:
                raise ActuatorStoreError(
                    409, f"{name} has actions still in place or waiting: undo them first"
                )
            await s.execute(
                delete(ActuatorCredential).where(ActuatorCredential.actuator_id == e.id)
            )
            await s.execute(delete(Actuator).where(Actuator.id == e.id))
        self.entries.pop(name, None)
        return {"name": name, "site": e.site}

    async def set_credential(self, name: str, option: str, value: object, actor: str) -> None:
        e = self._runtime(name)
        if option not in e.needed_credentials:
            raise ActuatorStoreError(404, f"{name} has no credential named {option}")
        try:
            clean = check_value(value)
        except ValueError as exc:
            raise ActuatorStoreError(422, str(exc)) from None
        assert e.id is not None
        now = datetime.now(UTC)
        nonce, ciphertext = seal(self.vault, e.id, option, clean)
        async with self.sessionmaker.begin() as s:
            row = await s.scalar(
                select(ActuatorCredential).where(
                    ActuatorCredential.actuator_id == e.id, ActuatorCredential.option == option
                )
            )
            if row is None:
                s.add(
                    ActuatorCredential(
                        actuator_id=e.id,
                        option=option,
                        nonce=nonce,
                        ciphertext=ciphertext,
                        changed_at=now,
                        changed_by=actor[:100],
                    )
                )
            else:
                row.nonce, row.ciphertext = nonce, ciphertext
                row.changed_at, row.changed_by = now, actor[:100]
        await self._reload(name)

    async def clear_credential(self, name: str, option: str, actor: str) -> bool:
        """Remove a credential; an enabled actuator is turned off with it."""
        e = self._runtime(name)
        if option not in e.needed_credentials:
            raise ActuatorStoreError(404, f"{name} has no credential named {option}")
        async with self.sessionmaker.begin() as s:
            result = await s.execute(
                delete(ActuatorCredential).where(
                    ActuatorCredential.actuator_id == e.id, ActuatorCredential.option == option
                )
            )
            removed = bool(getattr(result, "rowcount", 0))
            if removed and e.enabled:
                row = await s.get(Actuator, e.id)
                assert row is not None
                row.enabled = False
                row.revision += 1
        await self._reload(name)
        return removed

    async def check(self, name: str) -> CheckResult:
        """Reach the system and log in, writing nothing (also when off)."""
        e = self.get(name)
        if e.plugin is None or e.error is not None:
            return CheckResult(ok=False, code=e.error or "unknown_plugin")
        if e.missing_credentials:
            return CheckResult(ok=False, code="credential_missing")
        try:
            return await e.plugin.check(self.context(e))
        except Exception as exc:
            from teufelsberg.plugins.actuators import ActuatorError

            code = exc.code if isinstance(exc, ActuatorError) else "check_failed"
            log.warning("actuator_check_failed", actuator=name, code=code)
            return CheckResult(ok=False, code=code)
