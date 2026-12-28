# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""AI connections, the models assigned to each role, and their monthly budget (ADR 0047).

Connections in the YAML are read-only here and take their key from a file; a runtime
connection is a row of ``ai_connection`` and its key a row of ``ai_credential``:

- **The key** is sealed with AES-GCM under a key derived from the vault key for this
  purpose only, bound to its connection. It is never returned; the API says whether it is
  set, when and by whom, and the vault key rotation re-encrypts it.
- **Roles** (ADR 0009) take an ordered list of models: a connection and, optionally, a
  model other than its default. v0.2 runs the first model of ``triage``; the list is
  there so several models per role, and voting between three or more, can follow.
- **Budget:** each call's tokens are added to the connection's month (UTC). At 80 % of
  its monthly tokens the connection warns, at 100 % it is exhausted until the next month:
  callers must check :meth:`AiStore.can_spend` first, and say why nothing ran. Prices
  are optional and only give an estimated cost; presets ship none.
"""

from __future__ import annotations

import secrets as pysecrets
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal

import httpx2 as httpx
import structlog
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pydantic import BaseModel, ConfigDict, ValidationError
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from teufelsberg.ai.presets import (
    LOCATION_LABELS,
    check_location,
    name_location,
    presets,
    regional_offers,
)
from teufelsberg.ai.providers import (
    ANTHROPIC_TIMEOUT_S,
    LOCAL_TIMEOUT_S,
    TIMEOUT_S,
    Anthropic,
    Completion,
    Message,
    OpenAICompatible,
    Provider,
    ProviderError,
)
from teufelsberg.ai.spec import (
    MAX_MODELS_PER_ROLE,
    NAME,
    ROLES,
    AiError,
    ConnectionSpec,
    Resolved,
    RoleModel,
    resolve,
)
from teufelsberg.config import Settings
from teufelsberg.db.models import AiConnection, AiCredential, AiTriage, AiUsage, Setting
from teufelsberg.i18n import _
from teufelsberg.vault import Vault

log = structlog.get_logger("teufelsberg.ai")

INFO = b"teufelsberg ai credential v1"
KEY_FIELD = "api_key"
MAX_KEY = 4096
ROLES_KEY = "ai.roles"  # a runtime setting row (ADR 0031): {role: [RoleModel, ...]}
# Connections a person chose to keep on the global endpoint although the provider offers a
# regional one: {"names": [...]}. Changing the location forgets it.
KEPT_KEY = "ai.location_kept"
# A monthly token budget per role, on top of each connection's (ADR 0071): {role: tokens}.
# A role without one has no limit of its own.
ROLE_BUDGETS_KEY = "ai.role_budgets"
MIN_ROLE_TOKENS = 1_000
MAX_ROLE_TOKENS = 1_000_000_000
WARN_SHARE = 0.8
BudgetState = Literal["ok", "warning", "exhausted"]


def _messages(exc: ValidationError) -> str:
    parts = []
    for e in exc.errors():
        where = ".".join(str(p) for p in e["loc"])
        msg = e["msg"].removeprefix("Value error, ")
        parts.append(f"{where}: {msg}" if where else msg)
    return "; ".join(parts)


def key_required(resolved: Resolved) -> bool:
    """A preset says; a custom Anthropic connection always needs one; a custom
    OpenAI-compatible one may run without (a local Ollama)."""
    if resolved.preset is not None:
        return presets()[resolved.preset].key_required
    return resolved.kind == "anthropic"


def check_key(value: object) -> str:
    """A key's own checks; the value is never echoed in an error."""
    if not isinstance(value, str) or not value.strip():
        raise AiError(422, "api_key: a non-empty text")
    value = value.strip()
    if len(value.encode("utf-8")) > MAX_KEY or any(c.isspace() for c in value):
        raise AiError(422, f"api_key: one line, at most {MAX_KEY} bytes, no spaces")
    return value


def _aead(vault: Vault) -> AESGCM:
    return AESGCM(vault.derive(INFO))


def _aad(connection_id: str, field: str) -> bytes:
    return f"{connection_id}\x1f{field}".encode()


def seal(vault: Vault, connection_id: str, field: str, value: str) -> tuple[bytes, bytes]:
    nonce = pysecrets.token_bytes(12)
    return nonce, _aead(vault).encrypt(nonce, value.encode("utf-8"), _aad(connection_id, field))


def unseal(vault: Vault, row: AiCredential) -> str | None:
    try:
        plain = _aead(vault).decrypt(row.nonce, row.ciphertext, _aad(row.connection_id, row.field))
    except InvalidTag:  # another key, or a row moved by hand
        return None
    return plain.decode("utf-8")


async def reencrypt(session: AsyncSession, old: Vault, new: Vault) -> int:
    """With the vault key rotation (same transaction): every AI key under the new vault
    key. One that the old key cannot open is left as it is."""
    n = 0
    for row in await session.scalars(select(AiCredential)):
        value = unseal(old, row)
        if value is None:
            continue
        row.nonce, row.ciphertext = seal(new, row.connection_id, row.field, value)
        n += 1
    return n


def month_of(at: datetime) -> str:
    return at.astimezone(UTC).strftime("%Y-%m")


class Ping(BaseModel):
    """The answer a connection test asks for."""

    model_config = ConfigDict(extra="forbid")
    ok: bool


PING: list[Message] = [
    {"role": "system", "content": "This is a connection test. Follow the schema exactly."},
    {"role": "user", "content": 'Reply with {"ok": true}.'},
]


@dataclass
class Entry:
    name: str
    origin: Literal["config", "runtime"]
    spec: ConnectionSpec
    resolved: Resolved
    key: str | None
    usable: bool  # the key it needs is set and can be opened
    id: str | None = None
    revision: int = 0
    updated_at: datetime | None = None
    updated_by: str | None = None
    key_changed: tuple[datetime, str] | None = None


class AiStore:
    def __init__(
        self,
        sessionmaker: async_sessionmaker[AsyncSession],
        vault: Vault,
        settings: Settings,
    ) -> None:
        self.sessionmaker = sessionmaker
        self.vault = vault
        self.settings = settings
        self.config_names = {c.name for c in settings.ai.connections}
        self.entries: dict[str, Entry] = {}
        self.shadowed: list[str] = []
        self.roles: dict[str, list[RoleModel]] = {}
        self.roles_revision = 0
        self.kept: set[str] = set()
        self.role_budgets: dict[str, int] = {}
        # Tests hand the clients a fake provider here; never set in production.
        self.transport: httpx.AsyncBaseTransport | None = None

    # --- loading ------------------------------------------------------------------------

    async def load(self) -> None:
        self.entries, self.shadowed = {}, []
        for c in self.settings.ai.connections:
            spec = ConnectionSpec.model_validate(c.model_dump(exclude={"name", "key_file"}))
            resolved = resolve(spec)
            key = None
            if c.key_file is not None:
                try:
                    key = check_key(c.key_file.read_text(encoding="utf-8"))
                except (OSError, AiError):
                    log.error("ai_connection_key_unreadable", connection=c.name)
            usable = key is not None or not key_required(resolved)
            self.entries[c.name] = Entry(c.name, "config", spec, resolved, key, usable)
        async with self.sessionmaker() as s:
            rows = (await s.scalars(select(AiConnection))).all()
            creds = (await s.scalars(select(AiCredential))).all()
            roles_row = await s.get(Setting, ROLES_KEY)
            kept_row = await s.get(Setting, KEPT_KEY)
            budgets_row = await s.get(Setting, ROLE_BUDGETS_KEY)
        by_connection: dict[str, list[AiCredential]] = {}
        for cred in creds:
            by_connection.setdefault(cred.connection_id, []).append(cred)
        for row in rows:
            if row.name in self.config_names:
                self.shadowed.append(row.name)
                log.warning("ai_connection_shadowed", connection=row.name)
                continue
            self._install(row, by_connection.get(row.id, []))
        names = (kept_row.value or {}).get("names") if kept_row is not None else None
        self.kept = {str(n) for n in names or [] if isinstance(n, str)}
        budgets = budgets_row.value if budgets_row is not None else {}
        self.role_budgets = {
            str(r): int(v)
            for r, v in (budgets or {}).items()
            if r in ROLES and isinstance(v, int) and not isinstance(v, bool) and v > 0
        }
        self.roles, self.roles_revision = {}, 0
        if roles_row is not None:
            self.roles_revision = roles_row.revision
            for role, items in (roles_row.value or {}).items():
                if role in ROLES and isinstance(items, list):
                    try:
                        self.roles[role] = [RoleModel.model_validate(i) for i in items]
                    except ValidationError:
                        log.error("ai_role_invalid", role=role)

    def _install(self, row: AiConnection, creds: list[AiCredential]) -> None:
        try:
            spec = ConnectionSpec.model_validate(row.config)
            resolved = resolve(spec)
        except (ValidationError, AiError):
            log.error("ai_connection_invalid", connection=row.name)
            self.entries.pop(row.name, None)
            return
        cred = next((c for c in creds if c.field == KEY_FIELD), None)
        key = unseal(self.vault, cred) if cred is not None else None
        if cred is not None and key is None:
            log.error("ai_connection_key_unreadable", connection=row.name)
        self.entries[row.name] = Entry(
            name=row.name,
            origin="runtime",
            spec=spec,
            resolved=resolved,
            key=key,
            usable=key is not None or not key_required(resolved),
            id=row.id,
            revision=row.revision,
            updated_at=row.updated_at,
            updated_by=row.updated_by,
            key_changed=(cred.changed_at, cred.changed_by) if cred is not None else None,
        )

    async def _reload(self, name: str) -> None:
        async with self.sessionmaker() as s:
            row = await s.scalar(select(AiConnection).where(AiConnection.name == name))
            creds = (
                []
                if row is None
                else (
                    await s.scalars(
                        select(AiCredential).where(AiCredential.connection_id == row.id)
                    )
                ).all()
            )
        if row is None:
            self.entries.pop(name, None)
            return
        self._install(row, list(creds))

    # --- connections ----------------------------------------------------------------------

    def _get_runtime(self, name: str) -> Entry:
        if name in self.config_names:
            raise AiError(409, f"{name}: set in the configuration file")
        found = self.entries.get(name)
        if found is None or found.origin != "runtime":
            raise AiError(404, f"{name}: no such AI connection")
        return found

    @staticmethod
    def _spec(data: dict[str, Any]) -> ConnectionSpec:
        try:
            return ConnectionSpec.model_validate(data)
        except ValidationError as exc:
            raise AiError(422, _messages(exc)) from None

    async def create(
        self, name: str, data: dict[str, Any], api_key: str | None, actor: str
    ) -> dict[str, Any]:
        """Store a new connection and its key; returns the audit details."""
        if not NAME.match(name):
            raise AiError(422, "name: lower-case letters, digits, - and _, at most 63")
        if name in self.config_names or name in self.entries:
            raise AiError(409, f"{name}: an AI connection with this name exists")
        spec = self._spec(data)
        resolved = resolve(spec)
        key = check_key(api_key) if api_key is not None else None
        if key is None and key_required(resolved):
            raise AiError(422, "api_key: this connection needs a key")
        now = datetime.now(UTC)
        async with self.sessionmaker.begin() as s:
            if await s.scalar(select(AiConnection.id).where(AiConnection.name == name)):
                raise AiError(409, f"{name}: an AI connection with this name exists")
            row = AiConnection(
                name=name,
                config=spec.model_dump(exclude_none=True),
                revision=1,
                created_at=now,
                created_by=actor[:100],
                updated_at=now,
                updated_by=actor[:100],
            )
            s.add(row)
            await s.flush()
            if key is not None:
                await self._write_key(s, row.id, key, actor, now)
        await self._reload(name)
        return {
            "name": name,
            "preset": resolved.preset,
            "location": resolved.location,
            "model": resolved.model,
            "key": key is not None,
        }

    async def update(
        self,
        name: str,
        changes: dict[str, Any],
        api_key: str | None,
        revision: int,
        actor: str,
    ) -> dict[str, Any] | None:
        """Change a connection's settings and, optionally, its key; returns the audit
        details (field names, never values), or None when nothing changed."""
        current = self._get_runtime(name)
        if "preset" in changes and changes["preset"] != current.spec.preset:
            raise AiError(422, "preset: cannot be changed; create a new connection")
        merged = {**current.spec.model_dump(exclude_none=True), **changes}
        merged = {k: v for k, v in merged.items() if v is not None}
        spec = self._spec(merged)
        resolved = resolve(spec)
        key = check_key(api_key) if api_key is not None else None
        if key is None and current.key_changed is None and key_required(resolved):
            raise AiError(422, "api_key: this connection needs a key")
        before = current.spec.model_dump(exclude_none=True)
        after = spec.model_dump(exclude_none=True)
        fields = sorted(k for k in before.keys() | after.keys() if before.get(k) != after.get(k))
        if not fields and key is None:
            return None
        now = datetime.now(UTC)
        async with self.sessionmaker.begin() as s:
            row = await s.get(AiConnection, current.id)
            if row is None:
                raise AiError(404, f"{name}: no such AI connection")
            if row.revision != revision:
                raise AiError(409, _("The connection was changed meanwhile; reload and try again."))
            row.config = after
            row.revision += 1
            row.updated_at, row.updated_by = now, actor[:100]
            if key is not None:
                await self._write_key(s, row.id, key, actor, now)
            if name in self.kept and current.resolved.location != resolved.location:
                await self._save_kept(s, self.kept - {name}, actor, now)
        await self._reload(name)
        return {"name": name, "fields": fields, "key": key is not None}

    async def _write_key(
        self, s: AsyncSession, connection_id: str, value: str, actor: str, now: datetime
    ) -> None:
        nonce, ciphertext = seal(self.vault, connection_id, KEY_FIELD, value)
        row = await s.scalar(
            select(AiCredential).where(
                AiCredential.connection_id == connection_id, AiCredential.field == KEY_FIELD
            )
        )
        if row is None:
            s.add(
                AiCredential(
                    connection_id=connection_id,
                    field=KEY_FIELD,
                    nonce=nonce,
                    ciphertext=ciphertext,
                    changed_at=now,
                    changed_by=actor[:100],
                )
            )
        else:
            row.nonce, row.ciphertext = nonce, ciphertext
            row.changed_at, row.changed_by = now, actor[:100]

    async def delete(self, name: str, revision: int, actor: str) -> dict[str, Any]:
        current = self._get_runtime(name)
        serving = self.roles_of(name)
        if serving:
            raise AiError(
                409, f"{name}: serves the role {', '.join(serving)}; change the role first"
            )
        async with self.sessionmaker.begin() as s:
            row = await s.get(AiConnection, current.id)
            if row is None:
                raise AiError(404, f"{name}: no such AI connection")
            if row.revision != revision:
                raise AiError(409, _("The connection was changed meanwhile; reload and try again."))
            await s.execute(delete(AiCredential).where(AiCredential.connection_id == row.id))
            await s.delete(row)
            if name in self.kept:
                await self._save_kept(s, self.kept - {name}, actor, datetime.now(UTC))
        self.entries.pop(name, None)
        return {"name": name}

    # --- where inference runs ----------------------------------------------

    def offers_region(self, name: str) -> bool:
        """The connection runs globally while its provider offers a regional endpoint."""
        e = self.entries.get(name)
        return e is not None and bool(regional_offers(e.resolved.preset, e.resolved.location))

    async def keep_global(self, name: str, actor: str) -> dict[str, Any] | None:
        """A person chose the global endpoint knowingly: the reminder in *Needs attention*
        closes. None when it was already kept."""
        if name not in self.entries:
            raise AiError(404, f"{name}: no such AI connection")
        if not self.offers_region(name):
            raise AiError(409, f"{name}: runs in a region already, or its provider offers none")
        if name in self.kept:
            return None
        async with self.sessionmaker.begin() as s:
            await self._save_kept(s, self.kept | {name}, actor, datetime.now(UTC))
        return {"name": name, "location": "global"}

    async def _save_kept(self, s: AsyncSession, names: set[str], actor: str, now: datetime) -> None:
        row = await s.get(Setting, KEPT_KEY)
        value = {"names": sorted(names)}
        if row is None:
            s.add(
                Setting(
                    key=KEPT_KEY, value=value, revision=1, updated_at=now, updated_by=actor[:36]
                )
            )
        else:
            row.value, row.updated_at, row.updated_by = value, now, actor[:36]
            row.revision += 1
        self.kept = set(names)

    # --- roles ------------------------------------------------------------------------------

    def roles_of(self, name: str) -> list[str]:
        return sorted(
            r for r, models in self.roles.items() if any(m.connection == name for m in models)
        )

    async def set_role(
        self, role: str, models: list[dict[str, Any]], revision: int, actor: str
    ) -> dict[str, Any] | None:
        """Assign the ordered models of a role; an empty list leaves the role off."""
        if role not in ROLES:
            raise AiError(404, f"{role}: no such role (roles: {', '.join(ROLES)})")
        if len(models) > MAX_MODELS_PER_ROLE:
            raise AiError(422, f"models: at most {MAX_MODELS_PER_ROLE} per role")
        try:
            chosen = [RoleModel.model_validate(m) for m in models]
        except ValidationError as exc:
            raise AiError(422, _messages(exc)) from None
        for m in chosen:
            if m.connection not in self.entries:
                raise AiError(422, f"connection: no such AI connection: {m.connection}")
        pairs = [
            (m.connection, m.model or self.entries[m.connection].resolved.model) for m in chosen
        ]
        if len(set(pairs)) != len(pairs):
            raise AiError(422, "models: each connection and model once per role")
        new = {**{r: [m.model_dump() for m in ms] for r, ms in self.roles.items()}}
        old = new.get(role, [])
        new[role] = [m.model_dump() for m in chosen]
        if old == new[role]:
            return None
        now = datetime.now(UTC)
        async with self.sessionmaker.begin() as s:
            row = await s.get(Setting, ROLES_KEY)
            current = row.revision if row is not None else 0
            if revision != current:
                raise AiError(409, _("The roles were changed meanwhile; reload and try again."))
            if row is None:
                s.add(
                    Setting(
                        key=ROLES_KEY, value=new, revision=1, updated_at=now, updated_by=actor[:36]
                    )
                )
                current = 1
            else:
                row.value, row.updated_at, row.updated_by = new, now, actor[:36]
                row.revision += 1
                current = row.revision
        self.roles[role] = chosen
        self.roles_revision = current
        return {"role": role, "models": [f"{c}/{m}" for c, m in pairs]}

    def models_for(self, role: str) -> list[tuple[Entry, str]]:
        """The usable connections and models serving a role, in order."""
        out = []
        for m in self.roles.get(role, []):
            entry = self.entries.get(m.connection)
            if entry is not None and entry.usable:
                out.append((entry, m.model or entry.resolved.model))
        return out

    # --- clients, usage and budget ------------------------------------------------------------

    def client(self, name: str) -> Provider:
        entry = self.entries.get(name)
        if entry is None:
            raise AiError(404, f"{name}: no such AI connection")
        r = entry.resolved
        if r.kind == "anthropic":
            return Anthropic(
                r.base_url,
                entry.key,
                inference_geo=r.inference_geo,
                timeout=float(r.timeout_s or ANTHROPIC_TIMEOUT_S),
                transport=self.transport,
            )
        default = LOCAL_TIMEOUT_S if r.location == "local" else TIMEOUT_S
        return OpenAICompatible(
            r.base_url,
            entry.key,
            timeout=float(r.timeout_s or default),
            transport=self.transport,
        )

    async def usage(self, name: str, now: datetime) -> AiUsage | None:
        async with self.sessionmaker() as s:
            return await s.scalar(
                select(AiUsage).where(AiUsage.connection == name, AiUsage.month == month_of(now))
            )

    async def record(self, name: str, done: Completion[Any], now: datetime) -> float | None:
        """Add a call to its connection's month; returns its estimated cost, if the
        connection has prices."""
        entry = self.entries[name]
        cost = entry.resolved.cost(done.input_tokens, done.output_tokens)
        month = month_of(now)
        async with self.sessionmaker.begin() as s:
            row = await s.scalar(
                select(AiUsage)
                .where(AiUsage.connection == name, AiUsage.month == month)
                .with_for_update()
            )
            if row is None:
                row = AiUsage(
                    connection=name,
                    month=month,
                    calls=0,
                    input_tokens=0,
                    output_tokens=0,
                    cost_micros=0,
                    updated_at=now,
                )
                s.add(row)
            row.calls += 1
            row.input_tokens += done.input_tokens
            row.output_tokens += done.output_tokens
            row.cost_micros += round((cost or 0.0) * 1_000_000)
            row.updated_at = now
        return cost

    async def budget(self, name: str, now: datetime) -> dict[str, Any]:
        r = self.entries[name].resolved
        row = await self.usage(name, now)
        used = (row.input_tokens + row.output_tokens) if row else 0
        share = used / r.monthly_tokens
        state: BudgetState = (
            "exhausted" if share >= 1 else "warning" if share >= WARN_SHARE else "ok"
        )
        return {
            "month": month_of(now),
            "tokens": used,
            "monthly_tokens": r.monthly_tokens,
            "share": round(share, 4),
            "state": state,
            "calls": row.calls if row else 0,
            # what one call costs on average: a richer input shows here first
            "average_tokens": used // row.calls if row and row.calls else 0,
            # an estimate from the person's own prices; None without them
            "estimated_cost": round(row.cost_micros / 1_000_000, 4)
            if row and r.prices
            else (0.0 if r.prices else None),
            "currency": r.prices.currency if r.prices else None,
        }

    async def can_spend(self, name: str, now: datetime) -> bool:
        state: BudgetState = (await self.budget(name, now))["state"]
        return state != "exhausted"

    async def test(self, name: str, now: datetime) -> dict[str, Any]:
        """List the models and make one tiny call. The call counts in the budget; the
        result holds error codes only, never the provider's text beyond its detail."""
        entry = self.entries.get(name)
        if entry is None:
            raise AiError(404, f"{name}: no such AI connection")
        result: dict[str, Any] = {
            "name": name,
            "usable": entry.usable,
            "models_listed": None,
            "model_available": None,
            "call_ok": False,
            "error": None,
            "detail": None,
            "location": entry.resolved.location,
            "reported_location": None,
            "location_check": None,
        }
        if not entry.usable:
            result["error"] = "key_missing"
            return result
        if not await self.can_spend(name, now):
            result["error"] = "budget_exhausted"
            return result
        client = self.client(name)
        try:
            listed = await client.models()
            result["models_listed"] = len(listed)
            result["model_available"] = entry.resolved.model in listed
        except ProviderError as exc:
            result["error"], result["detail"] = exc.code, exc.detail
            return result
        try:
            max_tokens = 2048 if entry.resolved.kind == "anthropic" else 64
            done = await client.complete(
                PING, Ping, model=entry.resolved.model, max_tokens=max_tokens
            )
        except ProviderError as exc:
            result["error"], result["detail"] = exc.code, exc.detail
            return result
        await self.record(name, done, now)
        result["call_ok"] = done.answer.ok
        result["reported_location"] = done.reported_location
        result["location_check"] = (
            "declared"
            if entry.resolved.declared
            else check_location(entry.resolved.location, done.reported_location)
        )
        return result

    # --- views ----------------------------------------------------------------------------------

    async def public(self, now: datetime) -> list[dict[str, Any]]:
        """Every connection, YAML and runtime, without its key."""
        out = []
        for name in sorted(self.entries, key=lambda n: (self.entries[n].origin != "config", n)):
            e = self.entries[name]
            r = e.resolved
            out.append(
                {
                    "name": name,
                    "origin": e.origin,
                    "preset": r.preset,
                    "kind": r.kind,
                    "location": r.location,
                    "location_label": _(LOCATION_LABELS[r.location]),
                    "location_declared": r.declared,
                    "location_geography": r.geography,
                    "in_europe": r.in_europe,
                    # problem 38: what the provider offers that this connection does not use,
                    # and a name that suggests another place than where it runs
                    "regional_offers": [
                        {
                            "location": p.location,
                            "label": _(LOCATION_LABELS[p.location]),
                            "price_factor": p.price_factor,
                        }
                        for p in regional_offers(r.preset, r.location)
                    ],
                    "name_location": hint
                    if (hint := name_location(name)) is not None and hint != r.location
                    else None,
                    "location_kept": name in self.kept,
                    "base_url": r.base_url,
                    "model": r.model,
                    "monthly_tokens": r.monthly_tokens,
                    "prices": {
                        "input": r.prices.input,
                        "output": r.prices.output,
                        "currency": r.prices.currency,
                    }
                    if r.prices
                    else None,
                    "price_factor": r.price_factor,
                    "timeout_s": r.timeout_s,
                    "budget": await self.budget(name, now),
                    "usable": e.usable,
                    "roles": self.roles_of(name),
                    "revision": e.revision,
                    "updated_at": e.updated_at.isoformat() if e.updated_at else None,
                    "updated_by": e.updated_by,
                    "key": {
                        "required": key_required(r),
                        "set": e.key is not None,
                        "changed_at": e.key_changed[0].isoformat() if e.key_changed else None,
                        "changed_by": e.key_changed[1] if e.key_changed else None,
                    },
                }
            )
        return out

    async def one(self, name: str, now: datetime) -> dict[str, Any]:
        for c in await self.public(now):
            if c["name"] == name:
                return c
        raise AiError(404, f"{name}: no such AI connection")

    def roles_view(self) -> dict[str, Any]:
        return {
            "revision": self.roles_revision,
            "max_models": MAX_MODELS_PER_ROLE,
            "roles": {role: [m.model_dump() for m in self.roles.get(role, [])] for role in ROLES},
            "budgets": {role: self.role_budgets.get(role) for role in ROLES},
        }

    # --- budgets per role (ADR 0071) ----------------------------------------------------------

    async def role_used(self, role: str, now: datetime) -> int:
        """Tokens the role used this calendar month (UTC), on every site and connection."""
        start = now.astimezone(UTC).replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        async with self.sessionmaker() as s:
            used = await s.scalar(
                select(
                    func.coalesce(func.sum(AiTriage.input_tokens + AiTriage.output_tokens), 0)
                ).where(AiTriage.role == role, AiTriage.created_at >= start)
            )
        return int(used or 0)

    async def role_can_spend(self, role: str, now: datetime) -> bool:
        """The role is within its own monthly budget, if it has one."""
        limit = self.role_budgets.get(role)
        return limit is None or await self.role_used(role, now) < limit

    async def set_role_budget(self, role: str, tokens: int | None, actor: str) -> dict[str, Any]:
        """Set or clear (``None``) a role's monthly tokens."""
        if role not in ROLES:
            raise AiError(404, f"{role}: no such role (roles: {', '.join(ROLES)})")
        if tokens is not None and not MIN_ROLE_TOKENS <= tokens <= MAX_ROLE_TOKENS:
            raise AiError(
                422, f"monthly_tokens: between {MIN_ROLE_TOKENS:,} and {MAX_ROLE_TOKENS:,}"
            )
        budgets = dict(self.role_budgets)
        if tokens is None:
            budgets.pop(role, None)
        else:
            budgets[role] = tokens
        now = datetime.now(UTC)
        async with self.sessionmaker.begin() as s:
            row = await s.get(Setting, ROLE_BUDGETS_KEY)
            if row is None:
                s.add(
                    Setting(
                        key=ROLE_BUDGETS_KEY,
                        value=budgets,
                        revision=1,
                        updated_at=now,
                        updated_by=actor[:36],
                    )
                )
            else:
                row.value, row.updated_at, row.updated_by = budgets, now, actor[:36]
                row.revision += 1
        self.role_budgets = budgets
        return {"role": role, "monthly_tokens": tokens}
