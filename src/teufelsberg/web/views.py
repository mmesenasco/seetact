# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Data for the pages. Pages read the same data as the API (docs/design/ui-ia.md).

Everything that came from an ingested event stays a plain value here; templates
escape it. Sentences come from ``engine.reasons`` and ``teufelsberg.i18n``.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from teufelsberg import source_errors
from teufelsberg.ai.allowed import allowed_for, permitted, places_text
from teufelsberg.ai.presets import regional_offers
from teufelsberg.db.models import (
    ConfidenceChange,
    Event,
    LevelChange,
    ScopedException,
    SiteState,
    Source,
    User,
)
from teufelsberg.engine.reasons import describe
from teufelsberg.episodes import listed_by
from teufelsberg.explain import SELF_TEXT as SELF_TEXT  # also read by routes
from teufelsberg.hosts import DEFAULT_HOSTS
from teufelsberg.i18n import _, ngettext
from teufelsberg.ingest.indicators import Context
from teufelsberg.ingest.liveness import heartbeat_url, liveness
from teufelsberg.ingest.sources import SourceRuntime
from teufelsberg.neighbours import outcome_across
from teufelsberg.notify.outbox import status as notify_status
from teufelsberg.plain import plain_type, plain_types
from teufelsberg.plugins.api import endpoint_url
from teufelsberg.plugins.registry import available_plugins
from teufelsberg.proxy_ranges import NOTICE_DAYS, OPERATORS
from teufelsberg.reach import furthest, is_request, requests_across
from teufelsberg.runtime import Runtime
from teufelsberg.scoped_exceptions import WARN_BEFORE
from teufelsberg.self_signals import CATEGORY as SELF_CATEGORY
from teufelsberg.self_signals import kind_of
from teufelsberg.tls import TlsChange
from teufelsberg.web import localtime

HOURS = 24
ATTENTION_STATUSES = ("pending", "stale", "error")


def ioc_context(value: Any) -> list[dict[str, Any]]:
    """What the listing feeds say about a matched indicator (ADR 0052), ready for the page.

    The stored context is read through ``Context.load`` again, so the page only shows bounded,
    cleaned text even if a row was written by an older version.
    """
    if not isinstance(value, list):
        return []
    out: list[dict[str, Any]] = []
    for item in value[:3]:
        if not isinstance(item, dict):
            continue
        context = Context.load(item)
        if context is None:
            continue
        facts: list[str] = []
        if context.names:
            facts.append(_("linked to {names}").format(names=", ".join(context.names)))
        if context.labels:
            facts.append(_("labelled {labels}").format(labels=", ".join(context.labels)))
        if context.confidence is not None:
            facts.append(_("confidence {n}").format(n=context.confidence))
        if context.first_seen:
            facts.append(_("first seen {day}").format(day=context.first_seen))
        out.append({"feed": str(item.get("feed", ""))[:64], "title": context.title, "facts": facts})
    return out


def ago(delta: timedelta) -> str:
    """A short duration for people: 40 s, 12 min, 3 h, 2 d."""
    s = max(0, int(delta.total_seconds()))
    if s < 90:
        return _("{n} s").format(n=s)
    if s < 90 * 60:
        return _("{n} min").format(n=s // 60)
    if s < 48 * 3600:
        return _("{n} h").format(n=s // 3600)
    return _("{n} d").format(n=s // 86400)


def ago_seconds(seconds: int) -> str:
    return ago(timedelta(seconds=seconds))


@dataclass
class Change:
    kind: str  # level | confidence
    seq: int
    at: datetime
    old: Any
    new: Any
    sentence: str
    contributions: list[dict[str, Any]] = field(default_factory=list)
    template: str = ""
    triggers: list[dict[str, Any]] = field(default_factory=list)  # in force at the change
    trigger_ids: list[str] = field(default_factory=list)  # rows without an explanation


def entity_role(c: dict[str, Any]) -> str:
    """actor, target or source; older rows carry no role: a vault token is an actor."""
    if c.get("entity_role") in ("actor", "target", "source"):
        return str(c["entity_role"])
    entity = str(c.get("entity") or "")
    if entity.startswith("pd:"):
        return "actor"
    return "source" if entity.startswith("source:") else "target"


@dataclass
class Cell:
    level: int | None  # highest level in force during the hour; None: no reliable level
    unknown: bool


def hourly(levels: list[Change], confidences: list[Change], now: datetime) -> list[Cell]:
    """One cell per hour for the last 24 hours, oldest first.

    ``levels`` and ``confidences`` are ascending and include the last change before
    the window, so the state at its start is known. An hour is unknown when no level
    existed yet or the confidence was unknown at any moment of it.
    """
    start = now - timedelta(hours=HOURS)
    cells = []
    for h in range(HOURS):
        lo, hi = start + timedelta(hours=h), start + timedelta(hours=h + 1)
        before = [c for c in levels if c.at <= lo]
        inside = [c for c in levels if lo < c.at <= hi]
        in_force = [before[-1].new] if before else []
        level = max(in_force + [c.new for c in inside], default=None)
        cb = [c for c in confidences if c.at <= lo]
        states = ([cb[-1].new] if cb else ["unknown"]) + [
            c.new for c in confidences if lo < c.at <= hi
        ]
        cells.append(Cell(level, level is None or "unknown" in states))
    return cells


async def changes(
    s: AsyncSession,
    runtime: Runtime,
    site_id: str,
    since: datetime | None,
    limit: int = 200,
    *,
    names: bool = True,
) -> tuple[list[Change], list[Change]]:
    """Level and confidence changes (ascending), from ``since`` plus the one before it.
    ``names=False`` leaves out who decided and the addresses behind each contribution
    (a wall screen): sentences then say "a person"."""

    async def fetch(model: Any) -> list[Any]:
        q = select(model).where(model.site_id == site_id)
        rows: list[Any] = []
        if since is not None:
            prior = await s.scalar(q.where(model.at < since).order_by(model.seq.desc()).limit(1))
            rows = [prior] if prior is not None else []
            q = q.where(model.at >= since)
        rows += (await s.scalars(q.order_by(model.seq.desc()).limit(limit))).all()[::-1]
        return rows

    level_rows = await fetch(LevelChange)
    logins = (
        await user_logins(s, {lc.reason_params.get("by") for lc in level_rows}) if names else {}
    )
    levels = []
    for lc in level_rows:
        contributions = []
        for c in lc.contributions or []:
            shown = dict(c)
            shown["entity_role"] = entity_role(c)
            entity = c.get("entity")
            if isinstance(entity, str) and entity.startswith("pd:"):
                shown["entity"] = (
                    await runtime.vault.resolve(s, entity) or _("erased") if names else None
                )
            contributions.append(shown)
        levels.append(
            Change(
                "level",
                lc.seq,
                lc.at,
                lc.from_level,
                lc.to_level,
                describe(
                    lc.reason_template,
                    {**lc.reason_params, "who": logins.get(lc.reason_params.get("by") or "")},
                ),
                contributions,
                lc.reason_template,
                list((lc.reason_params.get("explanation") or {}).get("triggers") or []),
                [str(t) for t in lc.reason_params.get("triggers") or []],
            )
        )
    confidences = [
        Change(
            "confidence",
            cc.seq,
            cc.at,
            cc.from_state,
            cc.to_state,
            describe(cc.reason_template, cc.reason_params),
        )
        for cc in await fetch(ConfidenceChange)
    ]
    return levels, confidences


async def user_logins(s: AsyncSession, ids: set[Any]) -> dict[str, str]:
    """Logins for user ids named in reasons; a removed account simply has none."""
    wanted = {i for i in ids if isinstance(i, str) and i}
    if not wanted:
        return {}
    rows = await s.execute(
        select(User.id, User.login).where(User.id.in_(wanted), User.erased_at.is_(None))
    )
    return {uid: login for uid, login in rows.all()}


def liveness_text(
    src: SourceRuntime, public_url: str | None, last_heartbeat: datetime | None = None
) -> str:
    """How seetact knows the source is alive, in one sentence (ADR 0050)."""
    kind = liveness(src, last_heartbeat)
    if kind == "heartbeat_unset":
        return _(
            "Heartbeats arrive, but no interval is set: set one (heartbeat_interval_s), so "
            "that a missing heartbeat turns the source stale."
        )
    if kind == "heartbeat":
        return _(
            "Heartbeat every {every}: three missed beats make it stale, even if events arrive."
        ).format(every=ago_seconds(int(src.cfg.heartbeat_interval_s or 0)))
    if kind == "polling":
        return _("seetact fetches it: every successful fetch is a sign of life.")
    if kind == "signal":
        return _("seetact checks the tool itself, besides its events.")
    if kind == "messages":
        return _("Any message from the device counts, events or not.")
    return _(
        "Liveness unknown: this source sends only events, so seetact cannot tell a quiet "
        "tool from a broken one. Add a heartbeat: a POST to {url} every few minutes from "
        "the tool's machine, with the source's token, then set heartbeat_interval_s."
    ).format(url=heartbeat_url(endpoint_url(public_url, src.name)))


def tls_waiting(runtime: Runtime, rows: Sequence[Source]) -> list[str]:
    """Push sources that sent before the last change of certificate or protocol and not
    since: they probably still use the old address or do not trust the certificate."""
    change = runtime.tls_change
    if change is None:
        return []
    waiting = []
    for src in rows:
        if src.mode != "push" or src.status in ("disabled", "retired"):
            continue
        seen = [t for t in (src.last_event_at, src.last_success_at) if t is not None]
        if seen and max(seen) < change.at:
            waiting.append(src.config_ref)
    return waiting


def tls_change_text(change: TlsChange) -> str:
    if change.current is None:
        return _(
            "seetact now serves plain HTTP. These push sources have not sent since: give "
            "them the http address again."
        )
    if change.previous is None:
        return _(
            "seetact now serves HTTPS. These push sources have not sent since: give them the "
            "https address and the certificate, or they cannot send."
        )
    return _(
        "seetact has a new certificate. These push sources have not sent since: give them "
        "the new certificate, or they refuse the connection."
    )


CLIENT_CERTIFICATE_WARN_DAYS = 30


def client_certificate_expiry(state: Any, now: datetime) -> tuple[str, int] | None:
    """(date, days left) when a source's client certificate expires within 30 days or
    has expired; None otherwise."""
    facts = state.get("client_certificate") if isinstance(state, dict) else None
    expires = facts.get("expires") if isinstance(facts, dict) else None
    try:
        day = date.fromisoformat(str(expires))
    except ValueError:
        return None
    left = (day - now.date()).days
    return (day.isoformat(), left) if left <= CLIENT_CERTIFICATE_WARN_DAYS else None


def ai_location_attention(runtime: Runtime) -> list[dict[str, Any]]:
    """Connections that serve a role on a provider's global endpoint while the provider
    offers inference in Europe. Connections made before the European
    endpoints existed stay global after an update: told once, closed with *Keep it
    global* or by choosing a location. Only for admins of every site, who can change it."""
    store = runtime.ai_store
    out = []
    for name, entry in sorted(store.entries.items()):
        r = entry.resolved
        if name in store.kept or not store.roles_of(name):
            continue
        if not any(p.location == "europe" for p in regional_offers(r.preset, r.location)):
            continue
        out.append(
            {
                "kind": "ai_location",
                "name": name,
                "text": _(
                    "The AI connection {name} uses the provider's global endpoint, where it "
                    "commits to no location, although it also offers inference in Europe."
                ).format(name=name),
            }
        )
    return out


def ai_allowed_attention(runtime: Runtime, site_id: str) -> list[dict[str, Any]]:
    """A role with models, none of which runs where the site allows AI inference (ADR
    0047, amended 2026-12-13): the role stops for this site, and is never silent about it."""
    allowed = allowed_for(runtime, site_id)
    if allowed is None:
        return []
    store = runtime.ai_store
    names = {
        "triage": _("triage"),
        "validator": _("second opinion"),
        "investigation": _("investigation"),
    }
    out = []
    for role, label in names.items():
        models = store.models_for(role)
        if models and not permitted(models, allowed):
            out.append(
                {
                    "kind": "ai_allowed",
                    "text": _(
                        "This site allows AI inference only in: {places}. No model of the "
                        "{role} role runs there, so the {role} does not run for this site."
                    ).format(places=places_text(allowed), role=label),
                }
            )
    return out


PROXY_SCAN_ROWS = 20_000  # distinct (source, actor) pairs read for the notice below


async def proxy_attention(
    s: AsyncSession, runtime: Runtime, site_id: str, now: datetime
) -> list[dict[str, Any]]:
    """Sources that reported a CDN's or proxy's address as the actor in the last 7 days
    (ADR 0070, point 3): the origin does not take the visitor's address from the proxy's
    header. Closes by itself after 7 days without such events; worked out when read and
    kept 5 minutes."""
    proxies = runtime.proxies
    if proxies is None or not proxies.ranges:
        return []
    found = proxies.notices_cached(site_id, now)
    if found is None:
        rows = await s.execute(
            select(Event.source_id, Event.actor)
            .where(
                Event.site_id == site_id,
                Event.received_at >= now - timedelta(days=NOTICE_DAYS),
                Event.actor.is_not(None),
                Event.actor_internal.is_(False),
            )
            .distinct()
            .limit(PROXY_SCAN_ROWS)
        )
        by_source: dict[str, str] = {}
        for source_id, actor in rows.all():
            op = proxies.operator_of(actor)
            if op is not None:
                by_source.setdefault(str(source_id), op.key)
        names = dict(
            (
                await s.execute(
                    select(Source.id, Source.config_ref).where(Source.site_id == site_id)
                )
            ).all()
        )
        found = sorted((str(names.get(k, k)), op) for k, op in by_source.items())
        proxies.remember(site_id, now, found)
    out = []
    for source, key in found:
        op = OPERATORS[key]
        out.append(
            {
                "kind": "proxy_actor",
                "text": _(
                    "{source} reports {who} addresses as attackers: configure the real "
                    "client address at the origin (for {who}, the {header} header), so "
                    "seetact and {source} see the visitor."
                ).format(source=source, who=op.name, header=op.header),
            }
        )
    return out


async def attention(
    s: AsyncSession, runtime: Runtime, site_id: str, state: SiteState | None, now: datetime
) -> list[dict[str, Any]]:
    """What a person should fix: silent or broken sources, failing notifications, level 5."""
    out: list[dict[str, Any]] = []
    if state is not None and state.acknowledgement_pending:
        out.append(
            {
                "kind": "acknowledge",
                "text": _(
                    "Level 5 waits for a person to acknowledge the incident before it can go down."
                ),
            }
        )
    rows = (
        await s.scalars(
            select(Source)
            .where(Source.site_id == site_id, Source.managed())
            .order_by(Source.config_ref)
        )
    ).all()
    waiting = [src.config_ref for src in rows if src.status == "pending"]
    if len(waiting) > 1:  # one thing to know, not one for each
        out.append(
            {
                "kind": "source",
                "name": waiting[0],
                "status": "pending",
                "text": _(
                    "{names} have not reported yet. Each counts as silent only once its "
                    "expected interval passes. If that happens, check its setup."
                ).format(names=", ".join(waiting)),
            }
        )
    for src in rows:
        if src.status not in ATTENTION_STATUSES:
            continue
        if src.status == "pending":
            if len(waiting) > 1:
                continue
            text = _(
                "{name} has not reported yet: it counts as silent only once its expected "
                "interval passes. If that happens, check its setup."
            ).format(name=src.config_ref)
        elif src.status == "error":
            words = source_errors.error_text(
                src.last_error_code,
                src.last_error_status,
                now=now,
                retry_until=src.retry_after_until,
                last_good=src.last_success_at,
                state=src.plugin_state,
            )
            text = (
                _("{name}: {words}").format(name=src.config_ref, words=words)
                if words
                else _("{name} reports an error ({code}).").format(
                    name=src.config_ref, code=(src.last_error or _("unknown"))[:120]
                )
            )
        else:
            last = src.last_event_at or src.last_success_at
            text = (
                _("{name} has been silent for {ago}; expected every {every}.").format(
                    name=src.config_ref,
                    ago=ago(now - last),
                    every=ago(timedelta(seconds=src.expected_freshness_s)),
                )
                if last
                else _("{name} is silent.").format(name=src.config_ref)
            )
            if src.last_error_code == "rate_limited":
                words = source_errors.error_text(
                    "rate_limited",
                    src.last_error_status,
                    now=now,
                    retry_until=src.retry_after_until,
                    last_good=src.last_success_at,
                )
                text = f"{text} {words}"
        out.append({"kind": "source", "name": src.config_ref, "status": src.status, "text": text})
    for src in rows:
        expiring = client_certificate_expiry(src.plugin_state, now)
        if expiring is not None:
            out.append(
                {
                    "kind": "client_certificate",
                    "name": src.config_ref,
                    "text": (
                        _("{name}: its client certificate expired on {date}.")
                        if expiring[1] <= 0
                        else _(
                            "{name}: its client certificate expires on {date}: ask the "
                            "provider for a new one."
                        )
                    ).format(name=src.config_ref, date=expiring[0]),
                }
            )
    for c in await notify_status(s, runtime.channels):
        if c["failed"]:
            out.append(
                {
                    "kind": "notification",
                    "text": ngettext(
                        "{n} notification to {name} could not be delivered ({code}).",
                        "{n} notifications to {name} could not be delivered ({code}).",
                        c["failed"],
                    ).format(n=c["failed"], name=c["name"], code=c["last_error"]),
                }
            )
        elif c["pending"] and c["last_error"]:
            out.append(
                {
                    "kind": "notification",
                    "text": _(
                        "Notifications to {name} are failing ({code}) and will be retried."
                    ).format(name=c["name"], code=c["last_error"]),
                }
            )
    tls = runtime.tls
    if tls is not None and tls.expires_soon(now):
        day = f"{tls.not_after:%Y-%m-%d}"
        out.append(
            {
                "kind": "tls",
                "text": (
                    _(
                        "The HTTPS certificate expires on {day}. Restart seetact: it makes a "
                        "new one when it starts."
                    )
                    if tls.mode == "self-signed"
                    else _(
                        "The HTTPS certificate expires on {day}. Replace the certificate file "
                        "and restart seetact."
                    )
                ).format(day=day),
            }
        )
    if tls is not None and tls.only_loopback:
        out.append(
            {
                "kind": "tls",
                "text": _(
                    "The HTTPS certificate covers only localhost: tools on your network cannot "
                    "verify it. Set server.public_url or server.tls.hostnames "
                    "(TB_TLS_HOSTNAMES on Swarm) and restart seetact, then give the new "
                    "certificate to every push source."
                ),
            }
        )
    waiting = tls_waiting(runtime, rows)
    if waiting and runtime.tls_change is not None:
        out.append(
            {
                "kind": "tls_change",
                "title": _("The HTTPS connection to seetact changed on {day}").format(
                    day=localtime.stamp(runtime.tls_change.at)
                ),
                "text": tls_change_text(runtime.tls_change),
                "sources": waiting,
            }
        )
    if not runtime.settings.secure_cookies:
        # plain HTTP and a cookie without Secure (ADR 0049): never silent
        out.append(
            {
                "kind": "plain_http",
                "title": _("Passwords and sessions travel in clear on your network"),
                "text": _(
                    "Turn HTTPS on (TB_TLS or server.tls.mode), or put an HTTPS proxy in "
                    "front of seetact and set auth.cookie_secure; tools that push must then "
                    "use the https address."
                ),
            }
        )
    site_name = next((n for n, i in runtime.site_ids.items() if i == site_id), None)
    site_cfg = next((x for x in runtime.settings.sites if x.name == site_name), None)
    plugins = available_plugins()
    asking = [
        src.config_ref
        for src in rows
        if src.status not in ("disabled", "retired")
        and getattr(plugins.get(src.plugin_type), "targets_from_requests", False)
    ]
    if asking and site_cfg is not None and not runtime.settings_store.domains(site_cfg.name):
        # rendered by overview.html: a title, the sources as links, then why and how
        out.append(
            {
                "kind": "domains",
                "title": _("Add your domains so seetact can recognise your sites"),
                "sources": asking,
                "text": "",
            }
        )
    beats = {row.config_ref: row.last_heartbeat_at for row in rows}
    unknown = [
        src
        for src in runtime.sources.values()
        if src.site_id == site_id
        and src.cfg.liveness_warning
        and liveness(src, beats.get(src.name)) == "events"
    ]
    if unknown:
        out.append(
            {
                "kind": "liveness",
                "text": ngettext(
                    "{n} push source can only be judged by its events: seetact cannot tell "
                    "whether it works. Add a heartbeat ({names}).",
                    "{n} push sources can only be judged by their events: seetact cannot tell "
                    "whether they work. Add a heartbeat ({names}).",
                    len(unknown),
                ).format(n=len(unknown), names=", ".join(sorted(x.name for x in unknown))),
            }
        )
    names = {src.id: src.config_ref for src in rows}
    ending = (
        await s.scalars(
            select(ScopedException)
            .where(
                ScopedException.site_id == site_id,
                ScopedException.expires_at > now,
                ScopedException.expires_at <= now + WARN_BEFORE,
            )
            .order_by(ScopedException.expires_at)
        )
    ).all()
    for x in ending:
        out.append(
            {
                "kind": "exception",
                "text": _(
                    "The exception for {types} from {actor} on {source} expires in {left}. "
                    "Renew it if this activity is still expected; otherwise it counts again."
                ).format(
                    types=", ".join(x.types[:3]),
                    actor=x.actor,
                    source=names.get(x.source_id, x.source_id),
                    left=ago(x.expires_at - now),
                ),
            }
        )
    out.extend(await _self_signals(s, site_id, now))
    link = runtime.sentinel_link
    silent = link.silent_since(now) if link is not None else None
    if link is not None and silent is not None:
        out.append(
            {
                "kind": "sentinel",
                "text": _(
                    "The sentinel has not confirmed seetact's heartbeat since {when} ({code}). "
                    "Nobody outside seetact would notice if it stopped: check that the "
                    "sentinel runs and that seetact reaches it."
                ).format(
                    when=localtime.stamp(silent),
                    code=link.last_error or _("no answer yet"),
                ),
            }
        )
    out.extend(await proxy_attention(s, runtime, site_id, now))
    out.extend(ai_allowed_attention(runtime, site_id))
    return out


SELF_RECENT = timedelta(days=7)


async def _self_signals(s: AsyncSession, site_id: str, now: datetime) -> list[dict[str, Any]]:
    """Actions on seetact itself in the last 7 days that nobody dismissed (ADR 0065): one
    line per type, with how many and a link to them."""
    rows = (
        await s.execute(
            select(Event.type, func.count(), func.sum(Event.count))
            .where(
                Event.site_id == site_id,
                Event.category == SELF_CATEGORY,
                Event.last_seen_at >= now - SELF_RECENT,
                Event.dismissed_at.is_(None),
            )
            .group_by(Event.type)
            .order_by(Event.type)
        )
    ).all()
    out: list[dict[str, Any]] = []
    for kind, events, _times in rows:
        found = SELF_TEXT.get(str(kind))
        if found is None:
            continue
        out.append(
            {
                "kind": "self",
                "type": str(kind),
                "events": int(events),
                "title": _(found[0]),
                "text": ngettext(
                    "Once in the last 7 days.",
                    "{n} times in the last 7 days.",
                    int(events),
                ).format(n=int(events)),
            }
        )
    return out


LEVEL_TITLES = {
    1: "Level 1: no sign of an attack",
    2: "Level 2: something to look at",
    3: "Level 3: suspicious activity",
    4: "Level 4: an attack is likely under way",
    5: "Level 5: incident",
}


def headline(state: SiteState | None) -> str:
    if state is None:
        return _("No reliable level: no source has reported recently")
    if state.level == 1 and state.confidence != "ok":
        # silence is not safety: a calm level nobody confirms is not said to be calm
        return _("Level 1, but it cannot be relied on now")
    return _(LEVEL_TITLES.get(state.level, "Level {level}")).format(level=state.level)


def stamp(at: datetime | None) -> str:
    """Date, time and zone in the site's time zone: 2026-12-08 17:19 CET."""
    if at is None:
        return "-"
    return localtime.stamp(at)


def clock(at: datetime, now: datetime) -> str:
    """HH:MM for today (the site's calendar day), otherwise the date too."""
    at, now = localtime.local(at), localtime.local(now)
    if at.date() == now.date():
        return f"{at:%H:%M}"
    if at.year == now.year:
        return f"{at:%d %b %H:%M}"
    return f"{at:%d %b %Y %H:%M}"


def day(at: datetime, now: datetime) -> str:
    """The site's calendar day of ``at``, as a list heading: Today, Yesterday or the date."""
    at, now = localtime.local(at), localtime.local(now)
    if at.date() == now.date():
        return _("Today")
    if at.date() == (now - timedelta(days=1)).date():
        return _("Yesterday")
    return f"{at:%a %d %b}" if at.year == now.year else f"{at:%a %d %b %Y}"


# Severity bands, as correlation rules name them (docs/correlation.md).
SEVERITY_BANDS = (
    (90, "critical", "Critical"),
    (70, "high", "High"),
    (40, "medium", "Medium"),
    (20, "low", "Low"),
    (0, "info", "Informational"),
)


def severity_band(value: int) -> dict[str, str]:
    for floor, key, label in SEVERITY_BANDS:
        if value >= floor:
            return {"key": key, "label": _(label)}
    return {"key": "info", "label": _("Informational")}


# Targets that name no site: the catch-all host of a reverse proxy.


# What identifies an IDS rule and where it looked: folded on the event's page.
RULE_KEYS = frozenset(
    {"actor_request", "category", "direction", "gid", "in_iface", "rev", "signature_id"}
)
INTEL_KEYS = frozenset({"ioc_match", "ioc_feeds", "ioc_on"})


def intel(attributes: dict[str, Any]) -> dict[str, Any] | None:
    """What an event's indicator match means, for its page; None without a match."""
    feeds = listed_by(attributes)
    if not feeds:
        return None
    return {
        "feeds": ", ".join(feeds),
        "on": "peer" if attributes.get("ioc_on") == "peer" else "actor",
        "c2": attributes.get("c2_connection") is True,
        # marked by a list read after the event (ADR 0054), not when it arrived
        "later": isinstance(attributes.get("ioc_listed_at"), str),
    }


def attribute_text(value: Any) -> str | int | float | bool:
    """An attribute as a page shows it: a list as its items, never as Python writes it."""
    if isinstance(value, str | int | float | bool):
        return value
    if isinstance(value, list | tuple):
        return ", ".join(str(v) for v in value)
    return str(value)


def attribute_label(key: str) -> str:
    """An attribute's name in words. A key we have no words for is shown as the tool sent it."""
    base = key.removesuffix("_pseudonym")
    known = {
        "dst_port": _("Port"),
        "dstport": _("Port"),
        "actor_request": _("A request of the actor"),
        "dest_port": _("Port"),
        "src_port": _("Port it came from"),
        "srcport": _("Port it came from"),
        "logtype": _("Kind of log line"),
        "logdata": _("Log line"),
        "outcome": _("Outcome"),
        "blocked": _("Blocked"),
        "change": _("Change"),
        "scenario": _("Scenario"),
        "scenario_version": _("Scenario version"),
        "native_count": _("Counted by the tool"),
        "country": _("Country"),
        "as_name": _("Network"),
        "username": _("Account"),
        "user": _("Account"),
        "account": _("Account"),
        "service": _("Service"),
        "app": _("Application"),
        "action": _("Action"),
        "url": _("Address requested"),
        "path": _("Path"),
        "method": _("Method"),
        "rule_id": _("Rule"),
        "description": _("Description"),
        "command": _("Command"),
        "share": _("Share"),
        "role": _("Role"),
        "msg": _("Message"),
        "device": _("Device"),
        "devname": _("Device"),
        "cve": "CVE",
        "mfa": _("Second factor"),
        "decoy_credential": _("Decoy credential"),
        "attempts": _("Attempts"),
        "table": _("Firewall table"),
        "signature": _("IDS rule"),
        "signature_id": _("Rule id"),
        "gid": _("Rule group id"),
        "rev": _("Rule revision"),
        "category": _("Class"),
        "direction": _("Direction"),
        "in_iface": _("Interface"),
        "proto": _("Protocol"),
        "app_proto": _("Application protocol"),
    }
    label = known.get(base, base)
    return _("{name} (pseudonym)").format(name=label) if base != key else label


def attribute_is_empty(value: Any) -> bool:
    """Nothing to show: false and zero are answers, an empty list or object is not."""
    return value is None or (isinstance(value, str | list | tuple | dict) and not value)


def event_row(e: dict[str, Any], now: datetime) -> dict[str, Any]:
    """An event of the API, with what a list row shows (time, day, severity band).

    The time is the last occurrence: a repeat is news. The first is shown with the count."""
    at = datetime.fromisoformat(e.get("last_seen_at") or e["received_at"]).astimezone(UTC)
    first = datetime.fromisoformat(e["received_at"]).astimezone(UTC)
    arrived = None
    if e.get("happened_at"):  # inside its episode: when it happened, not when it came
        arrived = clock(first, now)
        at = first = datetime.fromisoformat(e["happened_at"]).astimezone(UTC)
    local_at, local_first = localtime.local(at), localtime.local(first)
    attributes = e.get("attributes") or {}
    requested = (
        str(attributes.get("requested_host"))[:255]
        if attributes.get("target_unverified") is True and attributes.get("requested_host")
        else None
    )
    return {
        **e,
        "what": plain_type(
            e.get("type"), is_request(e.get("actor"), e.get("actor_internal"), attributes)
        ),
        "clock": clock(at, now),
        "arrived": arrived,
        "time": f"{local_at:%H:%M}",
        "utc": localtime.utc_stamp(at),
        "day": day(at, now),
        "first_clock": (
            f"{local_first:%H:%M}" if local_first.date() == local_at.date() else clock(first, now)
        ),
        "band": severity_band(int(e["severity"])),
        "default_host": e.get("target") in DEFAULT_HOSTS,
        # a host name the requester chose and the site does not recognise (ADR 0022)
        "requested": requested,
        "requested_default": requested in DEFAULT_HOSTS,
        "listed_by": listed_by(attributes),
        "c2": attributes.get("c2_connection") is True,
        **about_seetact(e),
    }


def seen_by_text(seen_by: Sequence[Mapping[str, Any]]) -> str:
    """Which tools saw an episode and what each says became of it."""
    said = {
        "blocked": _("{tools} blocked it"),
        "not_blocked": _("{tools} let it through"),
        "seen": _("{tools} saw it"),
        None: _("not said whether it was stopped by {tools}"),
    }
    by_outcome: dict[str | None, list[str]] = {}
    for t in seen_by:
        by_outcome.setdefault(t.get("outcome"), []).append(str(t["source"]))
    if set(by_outcome) == {None}:
        return _("Seen by {n} tools: {tools}. None says whether it was stopped").format(
            n=len(seen_by), tools=", ".join(by_outcome[None])
        )
    silent = by_outcome.pop(None, [])
    parts = [said[k].format(tools=", ".join(v)) for k, v in by_outcome.items()]
    if silent:
        parts.append(said[None].format(tools=", ".join(silent)))
    return _("Seen by {n} tools: {what}").format(n=len(seen_by), what="; ".join(parts))


def about_seetact(e: Mapping[str, Any]) -> dict[str, Any]:
    """For an event about seetact itself (ADR 0065): its label (``attempt``, someone
    trying to get in; ``change``, seetact changed so that it or someone can do more)
    and its sentence, so that a list never shows it as an event of a tool."""
    if e.get("category") != SELF_CATEGORY:
        return {"seetact": None, "sentence": None}
    kind = str(e.get("type") or "")
    found = SELF_TEXT.get(kind)
    return {"seetact": kind_of(kind), "sentence": _(found[0]) if found else kind}


def episode_row(ep: dict[str, Any], now: datetime) -> dict[str, Any]:
    """An episode of the API, with what a list row shows (ADR 0037)."""
    rows = [event_row(e, now) for e in ep["items"]]
    first = datetime.fromisoformat(ep["first_seen_at"]).astimezone(UTC)
    last = datetime.fromisoformat(ep["last_seen_at"]).astimezone(UTC)
    lf, ll = localtime.local(first), localtime.local(last)
    span = f"{lf:%H:%M}"
    if f"{ll:%H:%M}" != span:
        span = (
            f"{span}\u2013{ll:%H:%M}"
            if lf.date() == ll.date()
            else f"{clock(first, now)}\u2013{ll:%H:%M}"
        )
    return {
        **ep,
        "utc": localtime.utc_stamp(first),
        "day": day(last, now),
        "span": span,
        "band": severity_band(int(ep["max_severity"])),
        "seen_by_text": seen_by_text(ep["seen_by"]) if len(ep["seen_by"]) > 1 else None,
        "shown_types": (plain := plain_types(ep["types"], ep.get("request_types") or []))[:3],
        "more_types": max(0, len(plain) - 3),
        "tools_text": tools_text(ep),
        "shown_targets": (places := _places(ep["targets"], ep.get("machines") or []))[:3],
        "more_targets": max(0, len(places) - 3),
        "rows": rows,
        # an episode of events about seetact (they have no actor): its labels, sentences
        "seetact": (
            ("attempt" if any(r["seetact"] == "attempt" for r in rows) else "change")
            if rows and all(r["seetact"] for r in rows)
            else None
        ),
        "sentences": list(dict.fromkeys(r["sentence"] for r in rows if r["sentence"])),
    }


def _places(targets: Sequence[str], machines: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """What was reached, one entry per machine: a device by its name, followed by the names
    and addresses it was reached by (ADR 0053), since they say which site was meant."""
    held = {t: m for m in machines for t in m["targets"]}
    out: dict[str, dict[str, Any]] = {}
    for t in targets:
        machine = held.get(t)
        key = str(machine["id"]) if machine else t
        entry = out.setdefault(
            key,
            {
                "name": machine["name"] if machine else t,
                "device": bool(machine),
                "default_host": t in DEFAULT_HOSTS,
                "via": [],
            },
        )
        if machine and t != machine["name"]:
            entry["via"].append(t)
    for entry in out.values():
        entry["more_via"] = max(0, len(entry["via"]) - 3)
        entry["via"] = entry["via"][:3]
    return list(out.values())


def tools_text(ep: Mapping[str, Any]) -> str:
    """Which tools saw it, and what each did when any of them says."""
    seen_by = ep.get("seen_by") or []
    if len(seen_by) > 1 and any(t.get("outcome") for t in seen_by):
        return seen_by_text(seen_by)
    return ", ".join(str(s) for s in ep.get("sources") or [])


def lasted(first: datetime, last: datetime) -> str:
    """How long something went on, in the unit that says it best."""
    minutes = int((last - first).total_seconds() // 60)
    if minutes >= 48 * 60:
        return ngettext("{n} day", "{n} days", minutes // 1440).format(n=minutes // 1440)
    if minutes >= 90:
        hours = round(minutes / 60)
        return ngettext("{n} hour", "{n} hours", hours).format(n=hours)
    return ngettext("{n} minute", "{n} minutes", max(1, minutes)).format(n=max(1, minutes))


def with_campaigns(rows: list[dict[str, Any]], now: datetime) -> list[dict[str, Any]]:
    """Episode rows with each campaign (ADR 0077) as one row, at the place of its newest
    episode; its episodes open inside it, none hidden."""
    members: dict[str, list[dict[str, Any]]] = {}
    for r in rows:
        if r.get("campaign"):
            members.setdefault(str(r["campaign"]["id"]), []).append(r)
    out: list[dict[str, Any]] = []
    placed: set[str] = set()
    for r in rows:
        campaign = str((r.get("campaign") or {}).get("id") or "")
        inside = members.get(campaign, [])
        if len(inside) < 2:
            # its other episodes are not on this page: the row says it has some
            out.append({**r, "of_campaign": r["campaign"]} if campaign else r)
        elif campaign not in placed:
            placed.add(campaign)
            out.append(_campaign_row(campaign, inside, now))
    return out


def _campaign_row(campaign: str, inside: list[dict[str, Any]], now: datetime) -> dict[str, Any]:
    first = min(datetime.fromisoformat(m["first_seen_at"]) for m in inside)
    last = max(datetime.fromisoformat(m["last_seen_at"]) for m in inside)
    plain = plain_types((t for m in inside for t in m["types"]), requests_across(inside))
    places = _places(
        list(dict.fromkeys(t for m in inside for t in m["targets"])),
        [p for m in inside for p in m.get("machines") or []],
    )
    actors = list(dict.fromkeys(m["actor"] for m in inside))
    severity = max(int(m["max_severity"]) for m in inside)
    return {
        "id": f"campaign:{campaign}",
        "campaign_id": campaign,
        "is_campaign": True,
        "site": inside[0]["site"],
        "day": day(last.astimezone(UTC), now),
        "span": f"{localtime.local(last):%H:%M}",
        "utc": localtime.utc_stamp(last.astimezone(UTC)),
        "lasted": lasted(first, last),
        "visits": inside[0]["campaign"]["episodes"],
        "elsewhere": max(0, inside[0]["campaign"]["episodes"] - len(inside)),
        "events": sum(int(m["events"]) for m in inside),
        "actor": actors[0] if len(actors) == 1 else None,
        "addresses": len(actors),
        "members": inside,
        "shown_types": plain[:3],
        "more_types": max(0, len(plain) - 3),
        "types": list(dict.fromkeys(t for m in inside for t in m["types"])),
        "shown_targets": places[:3],
        "more_targets": max(0, len(places) - 3),
        "sources": list(dict.fromkeys(s for m in inside for s in m["sources"])),
        "outcome": outcome_across([m["outcome"] for m in inside]),
        "reach": furthest(m["reach"] for m in inside),
        "max_severity": severity,
        "band": severity_band(severity),
    }


def with_groups(
    rows: list[dict[str, Any]], found: list[dict[str, Any]], now: datetime
) -> list[dict[str, Any]]:
    """Episode rows with each group of neighbours (ADR 0070, point 4) as one row, at the
    place of its newest episode; its episodes open inside it, none hidden."""
    by_episode = {ep_id: g for g in found for ep_id in g["episodes"]}
    members: dict[str, list[dict[str, Any]]] = {}
    for r in rows:
        g = by_episode.get(r["id"])
        if g is not None:
            members.setdefault(g["id"], []).append(r)
    out: list[dict[str, Any]] = []
    placed: set[str] = set()
    for r in rows:
        g = by_episode.get(r["id"])
        if g is None or len(members.get(g["id"], [])) < 2:
            out.append(r)
            continue
        if g["id"] in placed:
            continue
        placed.add(g["id"])
        inside = members[g["id"]]
        first = min(datetime.fromisoformat(m["first_seen_at"]) for m in inside).astimezone(UTC)
        last = max(datetime.fromisoformat(m["last_seen_at"]) for m in inside).astimezone(UTC)
        lf, ll = localtime.local(first), localtime.local(last)
        span = f"{lf:%H:%M}" if f"{lf:%H:%M}" == f"{ll:%H:%M}" else f"{lf:%H:%M}\u2013{ll:%H:%M}"
        out.append(
            {
                **g,
                "group": True,
                "day": r["day"],
                "span": span,
                "utc": localtime.utc_stamp(first),
                "addresses": len({m["actor"] for m in inside}),
                "members": inside,
                "band": severity_band(int(g["max_severity"])),
                "shown_types": (plain := plain_types(g["types"], g.get("request_types") or []))[:3],
                "more_types": max(0, len(plain) - 3),
                "shown_targets": _places(
                    g["targets"], [p for m in inside for p in m.get("machines") or []]
                )[:3],
            }
        )
    return out


def _skipped_phrase(reason: str, n: int) -> str:
    phrases = {
        "domain": ngettext("{n} domain", "{n} domains", n),
        "url": ngettext("{n} URL", "{n} URLs", n),
        "hash": ngettext("{n} file hash", "{n} file hashes", n),
        "other_type": ngettext("{n} of another type", "{n} of other types", n),
        "private": ngettext(
            "{n} private or reserved address", "{n} private or reserved addresses", n
        ),
        "too_wide": ngettext("{n} network too wide", "{n} networks too wide", n),
        "unreadable": ngettext("{n} unreadable", "{n} unreadable", n),
        "not_for_detection": ngettext(
            "{n} not marked for detection", "{n} not marked for detection", n
        ),
        "revoked_or_expired": ngettext("{n} revoked or expired", "{n} revoked or expired", n),
    }
    return phrases.get(reason, ngettext("{n} other", "{n} others", n)).format(n=n)


def indicator_counts(saved: dict[str, Any] | None) -> dict[str, str] | None:
    """What an indicator feed kept and skipped, as sentences for its source page."""
    if not saved:
        return None
    n, c2 = int(saved.get("addresses", 0)), int(saved.get("c2", 0))
    if not c2:
        kept = ngettext("{n} address kept.", "{n} addresses kept.", n).format(n=n)
    elif n == 1:
        kept = _("1 address kept: a command-and-control server.")
    else:
        kept = ngettext(
            "{n} addresses kept, {c2} of them a command-and-control server.",
            "{n} addresses kept, {c2} of them command-and-control servers.",
            c2,
        ).format(n=n, c2=c2)
    skipped = dict(saved.get("skipped") or {})
    reasons = ", ".join(_skipped_phrase(r, int(k)) for r, k in skipped.items())
    looked = dict(saved.get("looked_back") or {})
    marked, reached, over = (int(looked.get(k, 0)) for k in ("marked", "reached", "over"))
    back = ""
    if looked:
        back = ngettext(
            "The last read marked {n} earlier event as listed.",
            "The last read marked {n} earlier events as listed.",
            marked,
        ).format(n=marked)
        back += " " + ngettext(
            "{n} internal host had reached a listed address.",
            "{n} internal hosts had reached a listed address.",
            reached,
        ).format(n=reached)
        if over:
            back += " " + ngettext(
                "{n} more event was left unmarked: too many for one read.",
                "{n} more events were left unmarked: too many for one read.",
                over,
            ).format(n=over)
    return {
        "kept": kept,
        "skipped": _("Skipped: {reasons}.").format(reasons=reasons) if reasons else "",
        "looked_back": back,
    }
