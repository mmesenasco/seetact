# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Events about seetact itself (ADR 0065).

What the core already audits becomes events of the category ``self``: failed sign-ins,
a sign-in from a new network, a new admin, a removed second factor, a changed
credential and so on. A loop reads the audit entries after a cursor per evidence chain,
so actions taken from the command line, in another process, are seen too; on the first
start the cursor begins at the current heads and history is not replayed.

- The events belong to one internal source per site (``seetact.<site>``), which no
  person manages and which never counts towards confidence.
- An event about an account goes to that account's sites, everything else to every site.
- The level and correlation leave the category out (the engine filters it), except a
  used decoy, ``seetact.decoy.used``, which raises the level to at least 4.
- Each new event is notified at once on every channel serving one of its sites; repeats
  inside a burst grow its count without a new message.
- Personal data follows the ingest rules: the address is the actor, an attempted name a
  pseudonym, an existing account a vault token. Networks seen at sign-in are keyed
  hashes, kept 90 days.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
from collections import deque
from collections.abc import Awaitable, Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any

import structlog
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from teufelsberg.db.models import (
    CORE_ORIGIN,
    AuditEntry,
    ChainHead,
    Event,
    SelfSignalCursor,
    SignInPlace,
    Site,
    Source,
    User,
    UserSiteRole,
)
from teufelsberg.vault import TOKEN_PREFIX, Vault

if TYPE_CHECKING:
    from teufelsberg.notify.outbox import Outbox

log = structlog.get_logger("teufelsberg.self_signals")

CATEGORY = "self"
ORIGIN = CORE_ORIGIN  # a source the core owns: not listed, not managed, no freshness
PLUGIN = "seetact"
CONFIG_VERSION = "seetact"
FIRST_START = ""  # the cursor row that marks the first start

FAILURE_THRESHOLD = 5
FAILURE_WINDOW = timedelta(minutes=15)
PLACE_MEMORY = timedelta(days=90)
BATCH = 500

FAILURES = frozenset(
    {"auth.login_failed", "auth.login_rate_limited", "auth.second_factor_failed", "auth.sso_failed"}
)

# type -> severity (0-100), as a source would rate it
SEVERITY: dict[str, int] = {
    "seetact.signin.failures": 40,
    "seetact.signin.new_place": 50,
    "seetact.admin.created": 60,
    "seetact.token.admin_created": 60,
    "seetact.break_glass.used": 70,
    "seetact.second_factor.removed": 60,
    "seetact.access.changed": 60,
    "seetact.vault.key_changed": 60,
    "seetact.vault.recovery_used": 70,
    "seetact.backup.restored": 60,
    "seetact.notify.channel_changed": 50,
    # what can act on other systems (ADR 0072), only when it can do more (ADR 0065,
    # amended 2026-12-16): a responder armed, autonomy widened, actions resumed
    "seetact.responder.armed": 70,
    "seetact.autonomy.widened": 70,
    "seetact.actions.resumed": 50,
    "seetact.decoy.used": 90,
    # no longer made (ordinary changes stay in the audit chain); kept for stored events
    "seetact.credential.changed": 50,
    "seetact.responder.changed": 60,
    "seetact.actions.switch_changed": 50,
    "seetact.autonomy.changed": 70,
}
DECOY_USED = "seetact.decoy.used"  # the one type that counts towards the level
TYPES = frozenset(SEVERITY)
# someone trying to get in, as against a change made from inside (how lists label them)
ATTEMPTS = frozenset({"seetact.signin.failures", "seetact.signin.new_place", DECOY_USED})


def kind_of(event_type: str) -> str:
    """``attempt`` (someone trying to get in) or ``change`` (seetact changed so that it,
    or someone, can do more): the label of the event in a list."""
    return "attempt" if event_type in ATTEMPTS else "change"


# actions whose event goes to every site, with no other condition
EVERY_SITE: dict[str, str] = {
    "auth.break_glass_used": "seetact.break_glass.used",
    "auth.local_sign_in_changed": "seetact.access.changed",
    "sso.changed": "seetact.access.changed",
    "sso.removed": "seetact.access.changed",
    "vault.key_rotated": "seetact.vault.key_changed",
    "vault.key_adopted": "seetact.vault.key_changed",
    "vault.split": "seetact.vault.key_changed",
    "vault.recovery_share_used": "seetact.vault.recovery_used",
    "backup.restored": "seetact.backup.restored",
    "notification.channel_changed": "seetact.notify.channel_changed",
    "notification.channel_deleted": "seetact.notify.channel_changed",
}
# facts from the audit details an event may carry: names of configuration, never people
KEPT = ("scopes", "fields", "option", "source", "name", "on", "reason", "action")


def source_name(site: str) -> str:
    """The internal source of a site: a dot, which no person can put in a source name."""
    return f"{PLUGIN}.{site}"


def place_of(ip: str) -> str | None:
    """The network a sign-in came from: the IPv4 /24 or the IPv6 /56."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    prefix = 24 if addr.version == 4 else 56
    return str(ipaddress.ip_network(f"{addr}/{prefix}", strict=False))


@dataclass
class Signal:
    type: str
    at: datetime
    site_ids: tuple[str, ...]
    dedup: str
    actor: str | None = None
    personal: dict[str, str] = field(default_factory=dict)
    identity: dict[str, str] = field(default_factory=dict)
    attributes: dict[str, Any] = field(default_factory=dict)
    fold_within: timedelta = timedelta(0)  # a repeat inside it grows the event's count
    count: int = 1


@dataclass
class _Burst:
    """Failures of one account or one address, and the event they are counted into."""

    times: deque[datetime] = field(default_factory=deque)
    open_until: datetime | None = None
    dedup: str | None = None


def _hash(*parts: str) -> str:
    return hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()


class SelfSignals:
    def __init__(
        self,
        sessionmaker: async_sessionmaker[AsyncSession],
        vault: Vault,
        site_ids: Mapping[str, str],
        *,
        pseudonymize: Callable[[str, str, str], str],
        tokenize: Callable[[AsyncSession, str, str], Awaitable[str]],
        outbox: Outbox | None = None,
    ) -> None:
        self.sessionmaker = sessionmaker
        self.vault = vault
        self.site_ids = site_ids  # name -> id
        self.pseudonymize = pseudonymize
        self.tokenize = tokenize
        self.outbox = outbox
        self.sources: dict[str, str] = {}  # site id -> internal source id
        self.networks: dict[str, list[ipaddress.IPv4Network | ipaddress.IPv6Network]] = {}
        self.bursts: dict[str, _Burst] = {}
        self.lock = asyncio.Lock()

    # --- start ---------------------------------------------------------------------------

    async def start(self) -> None:
        """Create the internal sources and, at the very first start, put the cursor at
        the current heads: what happened before is not replayed."""
        async with self.sessionmaker.begin() as s:
            for name, site_id in self.site_ids.items():
                ref = source_name(name)
                row = await s.scalar(select(Source).where(Source.config_ref == ref))
                if row is None:
                    row = Source(
                        site_id=site_id,
                        plugin_type=PLUGIN,
                        role="system",
                        mode="internal",
                        config_ref=ref,
                        expected_freshness_s=0,
                        status="ok",
                        origin=ORIGIN,
                        definition={},
                    )
                    s.add(row)
                    await s.flush()
                self.sources[site_id] = row.id
                site = await s.get(Site, site_id)
                nets = []
                for n in (site.internal_networks if site else None) or []:
                    try:
                        nets.append(ipaddress.ip_network(n, strict=False))
                    except ValueError:
                        continue
                self.networks[site_id] = nets
            if await s.get(SelfSignalCursor, FIRST_START) is None:
                for head in (await s.scalars(select(ChainHead))).all():
                    await s.merge(SelfSignalCursor(chain_id=head.chain_id, seq=head.seq))
                s.add(SelfSignalCursor(chain_id=FIRST_START, seq=0))

    # --- the loop ------------------------------------------------------------------------

    async def run_once(self, now: datetime) -> int:
        """Turn new audit entries into events; return how many events were created."""
        async with self.lock:
            if not self.sources:
                await self.start()
            created = 0
            async with self.sessionmaker() as s:
                heads = {h.chain_id: h.seq for h in (await s.scalars(select(ChainHead))).all()}
                cursors = {
                    c.chain_id: c.seq for c in (await s.scalars(select(SelfSignalCursor))).all()
                }
            for chain_id, head in sorted(heads.items()):
                done = cursors.get(chain_id, 0)
                if head <= done:
                    if head < done:  # never expected; do not stay stuck past the head
                        await self._advance(chain_id, head)
                    continue
                created += await self._read(chain_id, done, head)
            await self._forget_places(now)
            return created

    async def _advance(self, chain_id: str, seq: int) -> None:
        async with self.sessionmaker.begin() as s:
            await s.merge(SelfSignalCursor(chain_id=chain_id, seq=seq))

    async def _read(self, chain_id: str, after: int, head: int) -> int:
        created = 0
        async with self.sessionmaker.begin() as s:
            entries = (
                await s.scalars(
                    select(AuditEntry)
                    .where(
                        AuditEntry.chain_id == chain_id,
                        AuditEntry.seq > after,
                        AuditEntry.seq <= head,
                    )
                    .order_by(AuditEntry.seq)
                    .limit(BATCH)
                )
            ).all()
            last = head if len(entries) < BATCH else entries[-1].seq
            for entry in entries:
                try:
                    signals = await self._signals(s, entry)
                except Exception:  # one odd entry never stops the others
                    log.exception("self_signal_failed", action=entry.action)
                    continue
                for signal in signals:
                    created += await self._record(s, signal)
            await s.merge(SelfSignalCursor(chain_id=chain_id, seq=last))
        return created

    async def _forget_places(self, now: datetime) -> None:
        async with self.sessionmaker.begin() as s:
            await s.execute(
                delete(SignInPlace).where(SignInPlace.last_seen_at < now - PLACE_MEMORY)
            )

    # --- from an audit entry to signals --------------------------------------------------

    async def _clear(self, s: AsyncSession, value: Any) -> str | None:
        if isinstance(value, str) and value.startswith(TOKEN_PREFIX):
            return await self.vault.resolve(s, value)
        return None

    def _all(self) -> tuple[str, ...]:
        return tuple(sorted(self.site_ids.values()))

    def _named(self, names: Iterable[str]) -> tuple[str, ...]:
        return tuple(sorted({self.site_ids[n] for n in names if n in self.site_ids}))

    async def _sites_of(self, s: AsyncSession, user_id: str | None) -> tuple[str, ...]:
        user = await s.get(User, user_id) if user_id else None
        if user is None or user.role is not None:
            return self._all()
        rows = await s.scalars(select(UserSiteRole.site_id).where(UserSiteRole.user_id == user_id))
        mine = tuple(sorted(x for x in rows.all() if x in set(self.site_ids.values())))
        return mine or self._all()

    @staticmethod
    def _user_id(entry: AuditEntry) -> str | None:
        kind, _, rest = entry.subject.partition(":")
        return rest if kind == "user" and rest else None

    def _kept(self, entry: AuditEntry) -> dict[str, Any]:
        details = entry.details or {}
        out: dict[str, Any] = {"audit_action": entry.action}
        for key in KEPT:
            value = details.get(key)
            if isinstance(value, str) and value.startswith(TOKEN_PREFIX):
                continue  # personal data stays in the vault
            if isinstance(value, str | bool | int) or (
                isinstance(value, list) and all(isinstance(v, str) for v in value)
            ):
                out[key] = value[:20] if isinstance(value, list) else value
        return out

    async def _signals(self, s: AsyncSession, entry: AuditEntry) -> list[Signal]:
        action = entry.action
        details = entry.details or {}
        at = entry.at

        def simple(kind: str, sites: tuple[str, ...]) -> Signal:
            return Signal(
                type=kind,
                at=at,
                site_ids=sites,
                dedup=f"{entry.chain_id}:{entry.seq}",
                attributes=self._kept(entry),
            )

        if action == "auth.decoy_used":
            ip = await self._clear(s, details.get("client_ip"))
            kind = details.get("kind")
            return [
                Signal(
                    type=DECOY_USED,
                    at=at,
                    site_ids=self._all(),
                    dedup="decoy:" + entry.subject,
                    actor=ip,
                    attributes={
                        "audit_action": action,
                        "decoy": kind if kind in ("token", "account", "source") else "other",
                    },
                    fold_within=FAILURE_WINDOW,
                )
            ]
        if action in FAILURES:
            return await self._failure(s, entry)
        if action == "auth.login":
            return await self._signed_in(s, entry)
        if action in ("vault.key_rotated", "vault.key_adopted"):
            # the networks are keyed with the vault key: start again rather than call
            # every next sign-in new
            await s.execute(delete(SignInPlace))
        if action in EVERY_SITE:
            return [simple(EVERY_SITE[action], self._all())]
        # Ordinary changes (credentials, AI connections, a responder's settings, autonomy
        # made narrower) stay in the audit chain only; what lets seetact, or whoever holds
        # a session, do more on other systems is an event (ADR 0065, amended 2026-12-16).
        if action == "actions.switch_changed":
            return [simple("seetact.actions.resumed", self._all())] if details.get("on") else []
        if action == "autonomy.envelope_changed" and details.get("widened") is True:
            site = entry.site_id
            return [simple("seetact.autonomy.widened", (site,) if site else self._all())]
        if action == "actuator.changed" and details.get("armed") is True:
            site = entry.site_id
            return [simple("seetact.responder.armed", (site,) if site else self._all())]
        if action == "token.created":
            if "admin" not in (details.get("scopes") or []):
                return []
            names = details.get("sites")
            sites = self._named(names) if isinstance(names, list) and names else self._all()
            return [simple("seetact.token.admin_created", sites or self._all())]
        if action in (
            "user.second_factor_removed",
            "user.second_factor_reset",
            "user.security_key_removed",
            "user.security_key_reset",
        ):
            return [
                simple(
                    "seetact.second_factor.removed", await self._sites_of(s, self._user_id(entry))
                )
            ]
        if action == "user.created":
            sites = self._new_admin({}, None, details)
            return [simple("seetact.admin.created", sites)] if sites else []
        if action == "user.changed":
            before, after = details.get("from") or {}, details.get("to") or {}
            if not isinstance(before, dict) or not isinstance(after, dict):
                return []
            if after.get("disabled") is True:
                return []
            sites = self._new_admin(before.get("sites") or {}, before.get("role"), after)
            return [simple("seetact.admin.created", sites)] if sites else []
        return []

    def _new_admin(
        self, before_sites: Mapping[str, Any], before_role: Any, after: Mapping[str, Any]
    ) -> tuple[str, ...]:
        """The sites where the person became an admin, from the details of the entry."""
        if after.get("role") == "admin":
            return () if before_role == "admin" else self._all()
        now = after.get("sites") or {}
        if not isinstance(now, Mapping):
            return ()
        names = [n for n, r in now.items() if r == "admin" and before_sites.get(n) != "admin"]
        return self._named(names)

    async def _failure(self, s: AsyncSession, entry: AuditEntry) -> list[Signal]:
        details = entry.details or {}
        login = await self._clear(s, details.get("login"))
        ip = await self._clear(s, details.get("client_ip"))
        user: User | None = None
        user_id = self._user_id(entry)
        if user_id:
            user = await s.get(User, user_id)
        elif login:
            user = await s.scalar(select(User).where(User.login == login.strip()))
        keys = []
        if user is not None:
            keys.append("account:" + user.id)
        elif login:
            keys.append("login:" + self.vault.keyed_hash("self.login", login.strip().lower()))
        if ip:
            keys.append("ip:" + self.vault.keyed_hash("self.ip", ip))
        if not keys:
            return []
        at = entry.at
        crossing: str | None = None
        repeat: str | None = None
        highest = 0
        for key in keys:
            burst = self.bursts.setdefault(key, _Burst())
            while burst.times and burst.times[0] < at - FAILURE_WINDOW:
                burst.times.popleft()
            burst.times.append(at)
            if burst.open_until is not None and burst.open_until >= at and burst.dedup:
                repeat = repeat or burst.dedup
            elif len(burst.times) >= FAILURE_THRESHOLD and crossing is None:
                crossing = key
            highest = max(highest, len(burst.times))
        self._forget_bursts(at)
        dedup = repeat or (_hash("failures", crossing) if crossing else None)
        if dedup is None:
            return []
        for key in keys:
            burst = self.bursts[key]
            burst.open_until, burst.dedup = at + FAILURE_WINDOW, dedup
        sites = await self._sites_of(s, user.id) if user is not None else self._all()
        signal = Signal(
            type="seetact.signin.failures",
            at=at,
            site_ids=sites,
            dedup=dedup,
            actor=ip,
            attributes=self._kept(entry),
            fold_within=FAILURE_WINDOW,
            count=1 if repeat else highest,
        )
        if user is not None:
            signal.identity = {"user": user.login}
        elif login:
            signal.personal = {"user": login[:100]}
        return [signal]

    def _forget_bursts(self, at: datetime) -> None:
        if len(self.bursts) < 10_000:
            return
        horizon = at - FAILURE_WINDOW
        self.bursts = {
            k: b
            for k, b in self.bursts.items()
            if (b.times and b.times[-1] >= horizon) or (b.open_until and b.open_until >= at)
        }

    async def _signed_in(self, s: AsyncSession, entry: AuditEntry) -> list[Signal]:
        user_id = self._user_id(entry)
        ip = await self._clear(s, (entry.details or {}).get("client_ip"))
        place = place_of(ip) if ip else None
        if user_id is None or ip is None or place is None:
            return []
        key = self.vault.keyed_hash("self.place", user_id, place)
        at = entry.at
        known = (
            await s.scalars(
                select(SignInPlace).where(
                    SignInPlace.user_id == user_id,
                    SignInPlace.last_seen_at >= at - PLACE_MEMORY,
                )
            )
        ).all()
        mine = next((p for p in known if p.place_key == key), None)
        if mine is not None:
            mine.last_seen_at = max(mine.last_seen_at, at)
            return []
        stale = await s.scalar(
            select(SignInPlace).where(SignInPlace.user_id == user_id, SignInPlace.place_key == key)
        )
        if stale is not None:
            stale.last_seen_at = at
        else:
            s.add(SignInPlace(user_id=user_id, place_key=key, first_seen_at=at, last_seen_at=at))
        if not known:  # nothing to compare with: the first place is not news
            return []
        user = await s.get(User, user_id)
        if user is None:
            return []
        return [
            Signal(
                type="seetact.signin.new_place",
                at=at,
                site_ids=await self._sites_of(s, user_id),
                dedup=f"{entry.chain_id}:{entry.seq}",
                actor=ip,
                identity={"user": user.login},
                attributes={"audit_action": entry.action},
            )
        ]

    # --- recording -----------------------------------------------------------------------

    async def _record(self, s: AsyncSession, signal: Signal) -> int:
        """Insert the signal's event on each of its sites, or fold a repeat into it; notify
        once when it is new. Returns the number of events created."""
        created: list[tuple[str, Event]] = []
        for site_id in signal.site_ids:
            source_id = self.sources.get(site_id)
            if source_id is None:
                continue
            key = _hash(source_id, signal.type, signal.dedup)
            if signal.fold_within > timedelta(0):
                existing = await s.scalar(
                    select(Event)
                    .where(
                        Event.dedup_key == key,
                        Event.last_seen_at >= signal.at - signal.fold_within,
                        Event.dismissed_at.is_(None),
                    )
                    .order_by(Event.last_seen_at.desc())
                    .limit(1)
                )
                if existing is not None:
                    existing.count += signal.count
                    existing.last_seen_at = max(existing.last_seen_at, signal.at)
                    continue
            attributes = dict(signal.attributes)
            for name, value in sorted(signal.personal.items()):
                attributes[f"{name}_pseudonym"] = self.pseudonymize(site_id, name, value)
            for name, value in sorted(signal.identity.items()):
                attributes[f"{name}_ref"] = await self.tokenize(s, site_id, value)
            internal = False
            if signal.actor:
                try:
                    addr = ipaddress.ip_address(signal.actor)
                    internal = any(addr in n for n in self.networks.get(site_id, []))
                except ValueError:
                    pass
            event = Event(
                site_id=site_id,
                source_id=source_id,
                observed_at=signal.at,
                received_at=signal.at,
                last_seen_at=signal.at,
                count=signal.count,
                aggregated=False,
                category=CATEGORY,
                type=signal.type,
                severity=SEVERITY[signal.type],
                actor=signal.actor,
                actor_internal=internal,
                target=None,
                peer=None,
                attributes=attributes,
                dedup_key=key,
                config_version=CONFIG_VERSION,
                raw_ref=None,
            )
            s.add(event)
            created.append((site_id, event))
        if not created:
            return 0
        await s.flush()
        if self.outbox is not None:
            names = {v: k for k, v in self.site_ids.items()}
            for row in self.outbox.self_rows(
                sorted((names[site_id], site_id, event.id) for site_id, event in created),
                signal.type,
                signal.at,
            ):
                s.add(row)
        return len(created)
