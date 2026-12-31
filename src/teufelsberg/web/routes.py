# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""HTML pages (HTMX, server-rendered). Each page reads the same data as its API.

Values from ingested events are attacker-controlled: Jinja autoescaping is on,
raw bodies are only ever shown inside ``<pre>``, and nothing from an event is
marked safe.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request
from fastapi.responses import RedirectResponse, Response
from sqlalchemy import select

from teufelsberg import api, events_api, guides_api, neighbours, scoped_exceptions_api
from teufelsberg.ai.episode_source import episode_head
from teufelsberg.api import HumanDecision
from teufelsberg.assessment import on_lists
from teufelsberg.auth import access
from teufelsberg.auth.scopes import Principal, require_scope
from teufelsberg.auth.sites import (
    chosen_site,
    ensure_site,
    site_id_for,
    visible_site_ids,
    visible_sites,
)
from teufelsberg.campaign_book import places_of
from teufelsberg.db.models import AiTriage, EngineInput, Event, SiteState, Source
from teufelsberg.explain import CONTACT_TYPE, REPUTATION_TYPE, explain
from teufelsberg.explain_facts import cve_facts
from teufelsberg.geoip import Organisation
from teufelsberg.guides import guide_view
from teufelsberg.i18n import _, ngettext
from teufelsberg.network_context import NONE, organisation_of, proxy_of, scanner_of
from teufelsberg.runtime import Runtime, get_runtime
from teufelsberg.self_signals import CATEGORY as SELF_CATEGORY
from teufelsberg.web import localtime, views
from teufelsberg.web.glyphs import DIGITS
from teufelsberg.web.level_words import made_of, way_down
from teufelsberg.web.templating import render

router = APIRouter()
ReadP = Annotated[Principal, Depends(require_scope("read"))]
AdminP = Annotated[Principal, Depends(require_scope("admin"))]
OperateP = Annotated[Principal, Depends(require_scope("operate"))]
IdentityP = Annotated[Principal, Depends(require_scope("identity"))]

RECENT_EVENTS = 5  # rows on the Overview: a campaign is one
RECENT_EPISODES = 60  # read to fill them


def _site(
    runtime: Runtime, principal: Principal, requested: str | None
) -> tuple[str, str, list[str]]:
    """The site a page shows and the person's sites to choose from (ADR 0062)."""
    if not runtime.site_ids:
        raise HTTPException(503, "no site is configured")
    name, site_id = chosen_site(runtime, principal, requested or None)
    return name, site_id, list(visible_sites(runtime, principal))


async def _badge(runtime: Runtime, site: str, site_id: str) -> dict[str, Any]:
    async with runtime.sessionmaker() as s:
        st = await s.get(SiteState, site_id)
    return {
        "site": site,
        "level": st.level if st else None,
        "confidence": st.confidence if st else "unknown",
    }


def _ctx(
    principal: Principal, section: str, site_id: str | None = None, **kw: Any
) -> dict[str, Any]:
    """A page's context; with ``site_id``, what the person may do on that site."""
    return {
        "csrf_token": principal.csrf_secret,
        "section": section,
        "digits": DIGITS,
        "is_admin": "admin" in principal.scopes,
        "instance_admin": principal.instance_admin,
        "can_operate": principal.can("operate", site_id)
        if site_id is not None
        else "operate" in principal.scopes,
        **kw,
    }


async def with_ai(runtime: Runtime, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Episode rows with what AI made of them: the hypothesis of the latest successful
    triage, and whether an investigation reported. Looked up by first event, as the
    episode page does; nothing is sent anywhere."""
    from teufelsberg.web.episodes import hypothesis_label  # episodes imports this module

    firsts = {str(r["first_event_id"]) for r in rows if r.get("first_event_id")}
    if not firsts:
        return rows
    found: dict[str, dict[str, Any]] = {}
    async with runtime.sessionmaker() as s:
        result = await s.execute(
            select(AiTriage.first_event_id, AiTriage.role, AiTriage.answer)
            .where(
                AiTriage.first_event_id.in_(sorted(firsts)),
                AiTriage.status == "ok",
                AiTriage.role.in_(("triage", "investigation")),
            )
            .order_by(AiTriage.created_at)
        )
        for first, role, answer in result.all():
            mark = found.setdefault(str(first), {})
            if role == "investigation":
                mark["investigated"] = True
            elif isinstance(answer, dict) and answer.get("hypothesis"):
                mark["hypothesis"] = hypothesis_label(str(answer["hypothesis"]))
    return [{**r, "ai": found.get(str(r.get("first_event_id")))} for r in rows]


def _with_guide(runtime: Runtime, ep: dict[str, Any]) -> dict[str, Any]:
    """An episode row with the guide of its first correlation, when there is one."""
    for c in ep.get("correlations") or []:
        guide = runtime.guides.for_rule(c.get("rule", ""))
        if guide:
            return {**ep, "guide": {"id": guide.id, "title": guide_title(guide)}}
    return ep


def guide_title(guide: Any) -> str:
    return _(guide.title) if guide.shipped else str(guide.title)


def when(iso: str) -> str:
    return views.stamp(datetime.fromisoformat(iso))


def _event_row(e: dict[str, Any], now: datetime) -> dict[str, Any]:
    return views.event_row(e, now)


@router.get("/")
async def overview(request: Request, principal: ReadP, site: str | None = None) -> Response:
    runtime = get_runtime(request)
    name, site_id, names = _site(runtime, principal, site)
    now = datetime.now(UTC)
    async with runtime.sessionmaker() as s:
        st = await s.get(SiteState, site_id)
        levels, confidences = await views.changes(s, runtime, site_id, now - timedelta(hours=24))
        attention = await views.attention(s, runtime, site_id, st, now)
        if principal.instance_admin:  # AI connections are for every site (problem 38)
            attention.extend(views.ai_location_attention(runtime))
        if principal.instance_admin:  # emergency sign-ins (ADR 0063, point 4)
            for u in await access.unreviewed(s):
                attention.insert(
                    0,
                    {
                        "kind": "break_glass",
                        "user_id": u.id,
                        "text": _(
                            "{login} signed in with an emergency account on {when}. Check "
                            "that it was expected, then mark it reviewed."
                        ).format(
                            login=u.login,
                            when=localtime.stamp(u.break_glass_used_at or now),
                        ),
                    },
                )
    latest_level = levels[-1] if levels else None
    latest_conf = confidences[-1] if confidences else None
    cells = views.hourly(levels, confidences, now)
    window = now - timedelta(hours=24)
    recent = sorted(
        (c for c in levels + confidences if c.at >= window and c.old is not None),
        key=lambda c: c.seq,
        reverse=True,
    )[:8]
    # the events of the tools: those about seetact are under Needs attention (ADR 0065)
    episodes = await events_api.list_episodes(
        request,
        principal,
        name,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        RECENT_EPISODES,
        about="tools",
    )
    confidence = st.confidence if st else "unknown"
    if latest_conf is not None and latest_conf.new == confidence:
        confidence_sentence = latest_conf.sentence
    elif confidence == "ok":
        confidence_sentence = _("All sources reported within their expected time.")
    else:
        confidence_sentence = _("No source has reported recently, so the level cannot be trusted.")
    known = [c.level for c in cells if c.level is not None]
    strip_label = (
        _("Level by hour for the last 24 hours, highest {top}.").format(top=max(known))
        if known
        else _("No reliable level in the last 24 hours.")
    )
    return render(
        request,
        "overview.html",
        _ctx(
            principal,
            "overview",
            site_id,
            badge=await _badge(runtime, name, site_id),
            site=name,
            sites=names,
            level=st.level if st else None,
            confidence=confidence,
            confidence_sentence=confidence_sentence,
            calibrating=bool(st and st.calibrating),
            headline=views.headline(st),
            latest=latest_level,
            latest_clock=views.clock(latest_level.at, now) if latest_level else None,
            attention=attention,
            is_admin="admin" in principal.scopes,
            cells=cells,
            strip_label=strip_label,
            recent=[{**c.__dict__, "clock": views.clock(c.at, now)} for c in recent],
            episodes=views.with_campaigns(
                await with_ai(
                    runtime,
                    [_with_guide(runtime, views.episode_row(ep, now)) for ep in episodes["items"]],
                ),
                now,
            )[:RECENT_EVENTS],
            episodes_truncated=episodes["truncated"],
            level_guide=_level_guide(runtime, st.level if st else None, confidence),
        ),
    )


def _level_guide(runtime: Runtime, level: int | None, confidence: str) -> dict[str, str] | None:
    """The guide the level card links to: missing data first (silence is not safety), then
    the level's own from 2 up."""
    guide = runtime.guides.missing_data() if confidence != "ok" else None
    guide = guide or (runtime.guides.pick(level=level) if level is not None else None)
    if guide is None:
        return None
    return {"id": guide.id, "title": guide_title(guide)}


@router.post("/sites/{site}/acknowledge")
async def acknowledge(
    request: Request,
    principal: OperateP,
    site: str,
    reason: Annotated[str, Form(min_length=3, max_length=500)],
) -> Response:
    """The form behind the Overview's "Acknowledge level 5" (same rules as the API)."""
    await api._decision(
        request, site, principal, HumanDecision(reason=reason), "level.acknowledged"
    )
    return RedirectResponse(f"/?{urlencode({'site': site})}", status_code=303)


EXPLAIN_AT_MOST = 200


@router.post("/sites/{site}/self-changes/explain")
async def explain_self_changes(
    request: Request,
    principal: AdminP,
    site: str,
    type: Annotated[str, Form(max_length=120)],
    reason: Annotated[str, Form(min_length=3, max_length=500)],
) -> Response:
    """The Overview's "Mark as explained" on a change to seetact itself (ADR 0065): every
    undismissed event of that type on the site in the last 7 days is dismissed as
    authorised activity, each through the same path as its event page, so each is
    audited with the person and the reason. A new change raises the line again."""
    runtime = get_runtime(request)
    site_id = runtime.site_ids.get(site)
    if site_id is None:
        raise HTTPException(404, "site not found")
    ensure_site(principal, site_id, "admin", "site not found")
    if type not in views.SELF_TEXT:
        raise HTTPException(422, "not a change to seetact")
    since = datetime.now(UTC) - views.SELF_RECENT
    async with runtime.sessionmaker() as s:
        ids = (
            await s.scalars(
                select(Event.id)
                .where(
                    Event.site_id == site_id,
                    Event.category == SELF_CATEGORY,
                    Event.type == type,
                    Event.last_seen_at >= since,
                    Event.dismissed_at.is_(None),
                )
                .order_by(Event.received_at)
                .limit(EXPLAIN_AT_MOST)
            )
        ).all()
    body = events_api.DismissRequest(category="authorized_activity", reason=reason)
    for event_id in ids:
        await events_api.dismiss_event(request, principal, event_id, body)
    return RedirectResponse(f"/?{urlencode({'site': site})}#attention", status_code=303)


def _contributions(
    rows: list[dict[str, Any]], events: dict[str, datetime | None]
) -> list[dict[str, Any]]:
    out = []
    for c in rows:
        score = int(c.get("decayed", 0)) / 1000
        dismissed = events.get(c.get("signal") or "")
        role = views.entity_role(c)
        out.append(
            {
                **c,
                "entity_role": role,
                "from": c.get("entity") if role == "actor" else None,
                "on": c.get("entity") if role == "target" else None,
                "counted": f"{int(c['weight']) / 1000:.1f}" if "weight" in c else None,
                "score": f"{score:.1f}",
                "bar": round(min(score, 100) / 100 * 8),  # 0..8 steps: CSS classes, no inline style
                "link": c.get("signal") in events,
                # A dismissal acts from its time on (ADR 0030): past explanations keep the
                # event, marked so nobody wonders why it is still there.
                "dismissed": views.stamp(dismissed) if dismissed else None,
            }
        )
    return out


def _causes(
    triggers: list[dict[str, Any]],
    contributions: list[dict[str, Any]],
    events: dict[str, datetime | None],
    *,
    level: int | None = None,
    trigger_ids: list[str] | None = None,
) -> list[dict[str, Any]]:
    """What a trigger rise rests on: each trigger at or above ``level`` with its event.

    Rows from before explanations kept the triggers only by id: their contributions
    of the trigger's class are shown as the probable cause."""
    by_signal = {c.get("signal"): c for c in contributions}
    out = []
    for t in triggers:
        if level is not None and int(t.get("effective") or t.get("min_level") or 0) < level:
            continue
        ref = t.get("ref") or ""
        out.append(
            {
                "trigger": t["id"],
                "ref": ref,
                "event": ref in events,
                "contribution": by_signal.get(ref),
                "probable": False,
            }
        )
    if not triggers and trigger_ids:
        for tid in trigger_ids:
            klass = tid.split(".", 1)[0]
            for c in contributions:
                if c.get("class") == klass:
                    out.append(
                        {
                            "trigger": tid,
                            "ref": c.get("signal") or "",
                            "event": c.get("link", False),
                            "contribution": c,
                            "probable": True,
                        }
                    )
    return out


async def _cause_events(runtime: Runtime, ids: set[str]) -> dict[str, dict[str, Any]]:
    """The events behind triggers, while kept: who did what, on what."""
    if not ids:
        return {}
    async with runtime.sessionmaker() as s:
        names = {r.id: r.config_ref for r in (await s.scalars(select(Source))).all()}
        rows = (await s.scalars(select(Event).where(Event.id.in_(ids)))).all()
    return {
        e.id: {
            "source": names.get(e.source_id, e.source_id),
            "type": e.type,
            "actor": e.actor,
            "target": e.target,
        }
        for e in rows
    }


async def _cause_hits(runtime: Runtime, ids: set[str]) -> dict[str, dict[str, Any]]:
    """The correlation hits behind triggers: a hit lives in the engine's input log, never
    in the event table (ADR 0019), so it is named by its pattern and its guide."""
    if not ids:
        return {}
    titles = {
        r.id: r.title for r in (runtime.engine_service.rules if runtime.engine_service else [])
    }
    async with runtime.sessionmaker() as s:
        rows = (
            await s.scalars(
                select(EngineInput)
                .where(EngineInput.kind == "event")
                .order_by(EngineInput.at.desc())
                .limit(events_api.MAX_CORRELATION_SCAN)
            )
        ).all()
        hits = {
            str(r.payload.get("event_id")): r.payload
            for r in rows
            if r.payload.get("event_id") in ids and events_api._is_hit(r)
        }
        members = {m for p in hits.values() for m in (p.get("members") or [])}
        kept = (
            set((await s.scalars(select(Event.id).where(Event.id.in_(members)))).all())
            if members
            else set()
        )
    out: dict[str, dict[str, Any]] = {}
    for ref, p in hits.items():
        rule = str(p.get("type") or "")
        guide = runtime.guides.for_rule(rule)
        member_ids = [m for m in p.get("members") or [] if m in kept]
        out[ref] = {
            "rule": rule,
            "title": titles.get(rule, rule),
            "events": len(p.get("members") or []),
            "guide": guide.id if guide is not None else None,
            "member": member_ids[0] if member_ids else None,
        }
    return out


def _with_details(
    causes: list[dict[str, Any]],
    details: dict[str, dict[str, Any]],
    hits: dict[str, dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    return [
        {**x, "detail": details.get(x["ref"]), "hit": (hits or {}).get(x["ref"])} for x in causes
    ]


async def _existing(runtime: Runtime, ids: list[str]) -> dict[str, datetime | None]:
    """Event IDs still stored, with the time each was dismissed (None if it was not)."""
    if not ids:
        return {}
    async with runtime.sessionmaker() as s:
        rows = await s.execute(select(Event.id, Event.dismissed_at).where(Event.id.in_(ids)))
        return {i: at for i, at in rows.all()}


def _change_view(
    c: views.Change,
    exists: dict[str, datetime | None],
    details: dict[str, dict[str, Any]],
    now: datetime,
    hits: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    contributions = _contributions(c.contributions, exists)
    causes = (
        _with_details(
            _causes(c.triggers, contributions, exists, level=c.new, trigger_ids=c.trigger_ids),
            details,
            hits,
        )
        if c.template == "level.rise.trigger"
        else []
    )
    shown = {x["ref"] for x in causes if x["contribution"] is not None}
    return {
        **c.__dict__,
        "clock": views.clock(c.at, now),
        "causes": causes,
        # the context: what else counted, without the causes shown above it
        "contributions": [x for x in contributions if x.get("signal") not in shown],
    }


@router.get("/history")
async def history(request: Request, principal: ReadP, site: str | None = None) -> Response:
    runtime = get_runtime(request)
    name, site_id, names = _site(runtime, principal, site)
    now = datetime.now(UTC)
    async with runtime.sessionmaker() as s:
        st = await s.get(SiteState, site_id)
        levels, confidences = await views.changes(s, runtime, site_id, None, limit=100)
    service = runtime.engine_service
    explanation = None
    if service is not None and site_id in service.sites and st is not None:
        explanation = service.explain(site_id, now)
    signal_ids = [c["signal"] for c in (explanation or {}).get("contributions", [])]
    signal_ids += [c.get("signal", "") for lc in levels for c in lc.contributions]
    signal_ids += [t.get("ref", "") for t in (explanation or {}).get("triggers", [])]
    signal_ids += [t.get("ref", "") for lc in levels for t in lc.triggers]
    exists = await _existing(runtime, [i for i in signal_ids if i])
    trigger_refs = {t.get("ref", "") for t in (explanation or {}).get("triggers", [])} | {
        t.get("ref", "") for lc in levels for t in lc.triggers
    }
    details = await _cause_events(runtime, trigger_refs)
    hits = await _cause_hits(runtime, {r for r in trigger_refs if r and r not in details})
    if explanation is not None:
        explanation = {
            **explanation,
            "risk": f"{explanation['risk'] / 1000:.1f}",
            "evidence": f"{explanation['evidence'] / 1000:.1f}",
            "way_down": way_down(explanation.get("way_down"), now),
            "made_of": made_of(explanation.get("parts") or [], explanation.get("knocks") or 0),
            "cell_text": _("evidence {e}, risk {r}").format(
                e=explanation["cell"][0], r=explanation["cell"][1]
            ),
            "contributions": _contributions(explanation["contributions"], exists),
            "causes": _with_details(
                _causes(
                    explanation["triggers"],
                    _contributions(explanation["contributions"], exists),
                    exists,
                ),
                details,
                hits,
            ),
            "triggers": [
                {
                    **t,
                    "event": t.get("ref") in exists,
                    "dismissed": views.stamp(d) if (d := exists.get(t.get("ref") or "")) else None,
                    "until_text": views.stamp(datetime.fromisoformat(t["until"]))
                    if t.get("until")
                    else None,
                }
                for t in explanation["triggers"]
            ],
        }
    changes = sorted(levels + confidences, key=lambda c: c.seq, reverse=True)
    return render(
        request,
        "history.html",
        _ctx(
            principal,
            "history",
            site_id,
            badge=await _badge(runtime, name, site_id),
            site=name,
            sites=names,
            level=st.level if st else None,
            explanation=explanation,
            changes=[_change_view(c, exists, details, now, hits) for c in changes],
        ),
    )


@router.get("/events")
async def events(
    request: Request,
    principal: ReadP,
    site: str | None = None,
    source: str | None = None,
    category: str | None = None,
    actor: str | None = None,
    target: str | None = None,
    min_severity: str | None = None,
    before: str | None = None,
    view: str | None = None,
    until: str | None = None,
    kind: Annotated[str | None, Query(alias="type")] = None,
    about: str | None = None,
) -> Response:
    runtime = get_runtime(request)
    now = datetime.now(UTC)
    by_episode = view != "all"  # episodes by default (ADR 0037)
    # the events of your tools, those about seetact itself, or both (ADR 0065)
    shown: events_api.About = (
        "tools" if about == "tools" else "seetact" if about == "seetact" else "all"
    )
    clean: dict[str, Any] = {
        "site": site or None,
        "source": source or None,
        "category": (category or "").strip()[:40] or None,
        "actor": (actor or "").strip()[:255] or None,
        "target": (target or "").strip()[:255] or None,
        "type": (kind or "").strip()[:80] or None,
        "min_severity": None,
        "before": before or None,
        "about": None if shown == "all" else shown,
    }
    if clean["type"] and not re.fullmatch(events_api.EVENT_TYPE, clean["type"]):
        clean["type"] = None
    if min_severity:
        try:
            clean["min_severity"] = max(0, min(100, int(min_severity)))
        except ValueError:
            clean["min_severity"] = None
    if clean["site"] is not None:
        site_id_for(runtime, principal, clean["site"])  # another site's: 404 (ADR 0062)
    episodes: dict[str, Any] | None = None
    older: dict[str, Any] | None = None  # the latest match before the window
    page: dict[str, Any] = {"items": [], "next": None}
    try:
        if by_episode:
            episodes = await events_api.list_episodes(
                request,
                principal,
                clean["site"],
                clean["source"],
                clean["category"],
                clean["actor"],
                clean["target"],
                clean["min_severity"],
                None,
                until or None,
                100,
                kind=clean["type"],
                about=shown,
            )
            # an episode list reads 24 hours: whether anything matches before them decides
            # if there is an "Older" page, and what an empty list says
            earlier = await events_api.list_events(
                request,
                principal,
                clean["site"],
                clean["source"],
                clean["category"],
                clean["actor"],
                clean["target"],
                clean["min_severity"],
                None,
                episodes["older"],
                None,
                1,
                kind=clean["type"],
                about=shown,
            )
            older = earlier["items"][0] if earlier["items"] else None
        else:
            page = await events_api.list_events(
                request,
                principal,
                clean["site"],
                clean["source"],
                clean["category"],
                clean["actor"],
                clean["target"],
                clean["min_severity"],
                None,
                None,
                clean["before"],
                50,
                kind=clean["type"],
                about=shown,
            )
    except HTTPException as exc:
        if exc.status_code not in (404, 422):
            raise
    async with runtime.sessionmaker() as s:
        sources = sorted(
            r.config_ref
            for r in (
                await s.scalars(
                    select(Source).where(Source.site_id.in_(visible_site_ids(runtime, principal)))
                )
            ).all()
            if r.status != "retired"
        )
    mine = visible_sites(runtime, principal)
    names = list(mine)
    first_site, first_id, _names = _site(
        runtime, principal, clean["site"] if clean["site"] in mine else None
    )
    query = {k: v for k, v in clean.items() if v not in (None, "") and k != "before"}
    if not by_episode:
        query["view"] = "all"
    next_url = f"/events?{urlencode({**query, 'before': page['next']})}" if page["next"] else None
    if episodes is not None and older is not None:
        next_url = f"/events?{urlencode({**query, 'until': episodes['older']})}"
    return render(
        request,
        "events.html",
        _ctx(
            principal,
            "events",
            badge=await _badge(runtime, first_site, first_id),
            sites=names,
            sources=sources,
            f=clean,
            events=[_event_row(e, now) for e in page["items"]],
            episodes=views.with_groups(
                views.with_campaigns(
                    await with_ai(
                        runtime,
                        [
                            _with_guide(runtime, views.episode_row(ep, now))
                            for ep in episodes["items"]
                        ],
                    ),
                    now,
                ),
                _neighbours(runtime, episodes["items"]),
                now,
            )
            if episodes
            else [],
            by_episode=by_episode,
            read_as=_read_as(episodes["items"]) if episodes else "",
            window=episodes,
            older_at=localtime.stamp_iso(older["received_at"]) if older else None,
            paged=bool(clean["before"] or until),
            next_url=next_url,
            first_url=f"/events?{urlencode(query)}",
            all_url=f"/events?{urlencode({**query, 'view': 'all'})}",
            episodes_url=f"/events?{urlencode({k: v for k, v in query.items() if k != 'view'})}",
            events_days=runtime.settings_store.retention().events_days,
        ),
    )


def _read_as(episodes: list[dict[str, Any]]) -> str:
    """How many events the list stands for, and in how few things it says them."""
    events = sum(int(e["events"]) for e in episodes)
    campaigns = Counter(e["campaign"]["id"] for e in episodes if e.get("campaign"))
    n = sum(1 for held in campaigns.values() if held > 1)
    text = ngettext("{n} event", "{n} events", events).format(n=events)
    text += ", " + ngettext("{n} episode", "{n} episodes", len(episodes)).format(n=len(episodes))
    if n:
        text += ", " + ngettext("{n} campaign", "{n} campaigns", n).format(n=n)
    return text


def _neighbours(runtime: Runtime, episodes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Groups of neighbouring actors (ADR 0070, point 4), worked out when read. The site's
    own addresses, CDN and proxy addresses are never grouped."""
    names = {name: sid for name, sid in runtime.site_ids.items()}
    usable = []
    for ep in episodes:
        site_id = names.get(str(ep.get("site") or ""))
        actor = ep.get("actor")
        if site_id is None or not actor:
            continue
        if runtime.ingest.indicators.is_own(site_id, actor) or proxy_of(runtime, actor):
            continue
        usable.append(ep)
    by_site: dict[str, list[dict[str, Any]]] = {}
    for ep in usable:
        by_site.setdefault(str(ep["site"]), []).append(ep)
    found: list[dict[str, Any]] = []
    for site, eps in by_site.items():
        site_id = names[site]

        def org(ip: str, site_id: str = site_id) -> Organisation | None:
            return organisation_of(runtime, site_id, ip)

        found += neighbours.groups(eps, org)
    return found


def dismiss_labels() -> dict[str, str]:
    return {
        "test": _("a test"),
        "false_positive": _("a false positive"),
        "authorized_activity": _("authorized activity"),
    }


async def _repeated_dismissals(runtime: Runtime, row: Event) -> int:
    if row.dismissed_at is None or not row.actor:
        return 0
    async with runtime.sessionmaker() as s:
        rows = await s.scalars(
            select(Event.id).where(
                Event.source_id == row.source_id,
                Event.actor == row.actor,
                Event.dismissed_at.is_not(None),
                Event.received_at >= row.received_at - timedelta(days=30),
            )
        )
        return len(rows.all())


@router.post("/events/{event_id}/dismiss")
async def dismiss(
    request: Request,
    principal: OperateP,
    event_id: str,
    category: Annotated[str, Form()],
    reason: Annotated[str, Form(min_length=3, max_length=500)],
    related: Annotated[str | None, Form()] = None,
) -> Response:
    """The event page's "This was a test or a false positive" (ADR 0030)."""
    try:
        body = events_api.DismissRequest(
            category=category,  # type: ignore[arg-type]
            reason=reason,
            related=related is not None,
        )
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    await events_api.dismiss_event(request, principal, event_id, body)
    return RedirectResponse(f"/events/{event_id}", status_code=303)


@router.post("/events/{event_id}/expect")
async def expect(
    request: Request,
    principal: OperateP,
    event_id: str,
    reason: Annotated[str, Form(min_length=3, max_length=500)],
    days: Annotated[int, Form(ge=1, le=180)],
    only_target: Annotated[str | None, Form()] = None,
    dismiss_too: Annotated[str | None, Form()] = None,
) -> Response:
    """The event page's "Expect this from this address" (ADR 0038). An exception acts
    from now on; with ``dismiss_too`` (ticked by default) the event that prompted it is
    also dismissed as a false positive (ADR 0030), so the level drops now: two entries
    in the history, one click."""
    runtime = get_runtime(request)
    async with runtime.sessionmaker() as s:
        row = await s.get(Event, event_id)
        source = await s.get(Source, row.source_id) if row else None
    if row is None or source is None:
        raise HTTPException(404, "event not found")
    ensure_site(principal, row.site_id, "operate", "event not found")
    if not row.actor:
        raise HTTPException(422, "this event has no address to expect")
    site = next((n for n, i in runtime.site_ids.items() if i == row.site_id), row.site_id)
    body = scoped_exceptions_api.ExceptionRequest(
        source=source.config_ref,
        actor=row.actor,
        types=[row.type],
        target=row.target if only_target is not None else None,
        reason=reason,
        days=days,
    )
    await scoped_exceptions_api.add_exception(runtime, principal, site, body)
    if dismiss_too is not None and row.dismissed_at is None:
        await events_api.dismiss_event(
            request,
            principal,
            event_id,
            events_api.DismissRequest(category="false_positive", reason=reason),
        )
    return RedirectResponse("/settings/exceptions?saved=1", status_code=303)


@router.get("/guides/{guide_id}")
async def guide_page(
    request: Request, principal: ReadP, guide_id: str, site: str | None = None
) -> Response:
    """A response guide with the site's contacts (ADR 0043)."""
    runtime = get_runtime(request)
    found = await guides_api.get_guide(request, principal, guide_id, site)
    name = found["site"]
    return render(
        request,
        "guide.html",
        _ctx(
            principal,
            "overview",
            badge=await _badge(runtime, name, runtime.site_ids[name]),
            g=found,
            site=name,
            sites=list(visible_sites(runtime, principal)),
        ),
    )


@router.get("/events/{event_id}/identities")
async def event_identities(request: Request, principal: IdentityP, event_id: str) -> Response:
    """The accounts of one event, as an HTMX fragment; audited by the API call."""
    found = await events_api.get_identities(request, principal, event_id)
    return render(
        request,
        "_identities.html",
        {"identities": sorted(found["identities"].items())},
    )


def readable_raw(content: str) -> str:
    """JSON as the source sent it, indented to read; anything else unchanged."""
    if len(content) > 1024 * 1024:
        return content
    try:
        parsed = json.loads(content)
    except ValueError:
        return content
    if not isinstance(parsed, dict | list):
        return content
    return json.dumps(parsed, indent=2, ensure_ascii=False)


@router.get("/events/{event_id}/ban")
async def active_ban(request: Request, principal: ReadP, event_id: str) -> Response:
    """The "CrowdSec" line of the event's page, loaded after the page: CrowdSec may be
    slow to answer, or not answer."""
    found = await events_api.get_ban(request, principal, event_id)
    now = datetime.now(UTC)
    until = datetime.fromisoformat(found["until"]) if found["until"] else None
    origins = {
        "community": _("the community blocklist"),
        "list": _("a blocklist CrowdSec subscribes to"),
        "own": _("your own CrowdSec's detections"),
        "person": _("a person, or seetact"),
        "console": _("the CrowdSec console"),
    }
    return render(
        request,
        "_ban.html",
        {
            "ban": found,
            "origin": origins.get(found["origin"] or ""),
            "until": views.clock(until, now) if until else None,
            "left": views.ago(until - now) if until else None,
        },
    )


@router.get("/events/{event_id}/seen-before")
async def seen_before(request: Request, principal: ReadP, event_id: str) -> Response:
    """The "Seen before" panel of the event's page, loaded after the page."""
    p = await events_api.get_precedents(request, principal, event_id)
    detail = await events_api.get_event(request, principal, event_id)
    days = p["window_days"]
    lines: list[str] = []
    if p["actor_events"]:
        first = int(p["actor_first_seen_days_ago"] or 0)
        since = ngettext("the first {n} day ago", "the first {n} days ago", first).format(n=first)
        lines.append(
            _("This address sent {n} earlier events in the last {days} days, {since}.").format(
                n=p["actor_events"], days=days, since=since if first else _("the first today")
            )
        )
    if p["other_addresses"]:
        lines.append(
            _("{n} other addresses sent the same kind of event in the 24 hours before.").format(
                n=p["other_addresses"]
            )
        )
    dismissed = {k: n for k, n in p["dismissed"].items() if n}
    if dismissed:
        labels = dismiss_labels()
        reasons = ", ".join(
            _("{n} as {reason}").format(n=n, reason=labels.get(k, k or _("no reason")))
            for k, n in sorted(dismissed.items(), key=lambda kv: -kv[1])
        )
        lines.append(
            _("Events of this kind were dismissed in the last {days} days: {reasons}.").format(
                days=days, reasons=reasons
            )
        )
    if p["expected"]:
        lines.append(
            _("{n} events of this kind were expected by an exception.").format(n=p["expected"])
        )
    if p["last_seen_at"] and not p["actor_events"]:
        lines.append(
            _("This kind of event was last seen on {when}.").format(
                when=localtime.stamp_iso(p["last_seen_at"])
            )
        )
    young = p["source_days"] is not None and p["source_days"] < days
    show = bool(lines) and detail.get("type")
    query = {"view": "all", "type": detail["type"], "site": detail.get("site") or ""}
    return render(
        request,
        "_seen_before.html",
        {
            "p": p,
            "lines": lines,
            "young": young,
            "show_url": f"/events?{urlencode(query)}" if show else None,
        },
    )


async def _own_lists(runtime: Runtime, row: Event) -> str | None:
    """What the site's own indicator lists say now of the address an address-list rule
    matched: the rule's list may be older, or another one (ADR 0022)."""
    address = {REPUTATION_TYPE: row.actor, CONTACT_TYPE: row.peer}.get(row.type)
    if address is None or runtime.ingest.indicators.is_own(row.site_id, address):
        return None
    found = await on_lists(runtime, row.site_id, [address], datetime.now(UTC))
    if (row.attributes or {}).get("ioc_match") is True and not found["listed"]:
        return _("No longer: none of your lists names the address now.")
    if found["listed"]:
        names = ", ".join(entry["feed"] for entry in found["listed"])
        return _("The address is listed now by {names}.").format(names=names)
    checked, late = len(found["checked"]), len(found["not_current"])
    if not checked:
        return _("Not known: no indicator list is connected.")
    text = ngettext(
        "Your {n} list does not name the address.",
        "None of your {n} lists names the address.",
        checked,
    ).format(n=checked)
    if late:
        return text + " " + _("But {n} of your lists cannot be read now.").format(n=late)
    return text + " " + _("The rule's own list may be out of date, or name too much.")


@router.get("/events/{event_id}")
async def event(request: Request, principal: ReadP, event_id: str) -> Response:
    runtime = get_runtime(request)
    detail = await events_api.get_event(request, principal, event_id)
    raw_text: str | None = None
    if detail["raw"]:
        raw_text = readable_raw((await events_api.get_raw(request, principal, event_id))["content"])
    async with runtime.sessionmaker() as s:
        row = await s.get(Event, event_id)
    assert row is not None
    name = detail["site"]
    site_id = runtime.site_ids.get(name, row.site_id)
    signal = detail["influence"]["signal"]
    signed = bool((detail["attributes"] or {}).get("signature"))
    attributes = sorted(
        (str(k), views.attribute_label(str(k)), views.attribute_text(v))
        for k, v in (detail["attributes"] or {}).items()
        if not str(k).endswith("_ref")  # accounts: shown on request only (ADR 0034)
        and not views.attribute_is_empty(v)
        and k
        not in ("requested_host", "target_unverified", "ioc_context")  # shown as the requested host
        # an indicator match is one sentence, not three raw keys (ADR 0040)
        and not (k in views.INTEL_KEYS and views.intel(detail["attributes"] or {}))
    )[:30]
    rule_details = [a for a in attributes if a[0] in views.RULE_KEYS] if signed else []
    attributes = [a for a in attributes if a not in rule_details]
    intel_context = views.ioc_context((detail["attributes"] or {}).get("ioc_context"))
    accounts = sorted(
        str(k).removesuffix("_ref") for k in (detail["attributes"] or {}) if str(k).endswith("_ref")
    )
    # research scanner (ADR 0070): worked out now, never stored
    proxy = None if row.actor_internal else proxy_of(runtime, row.actor)
    found = (
        NONE
        if row.actor_internal or proxy is not None
        else await scanner_of(runtime, row.site_id, row.actor)
    )
    head = None
    if row.category != SELF_CATEGORY:  # what is about seetact itself has no episode to judge
        head = await episode_head(runtime, event_id)
    episode: dict[str, Any] | None = None
    if head is not None:
        async with runtime.sessionmaker() as s:
            placed, _near = await places_of(s, [head.first_event_id])
        episode = {
            "id": head.first_event_id,
            "events": len(head.events),
            "campaign": placed.get(head.first_event_id),
        }
    return render(
        request,
        "event.html",
        _ctx(
            principal,
            "events",
            site_id,
            badge=await _badge(runtime, name, site_id),
            e={
                **views.event_row(detail, datetime.now(UTC)),
                "received_text": when(detail["received_at"]),
                "observed_text": when(detail["observed_at"]),
                "last_seen_text": when(detail["last_seen_at"]),
                "raw_expected": row.raw_ref is not None,
            },
            episode=episode,
            attributes=attributes,
            rule_details=rule_details,
            intel=views.intel(detail["attributes"] or {}),
            intel_context=intel_context,
            accounts=accounts,
            can_resolve=principal.can("identity", row.site_id),
            influence={
                **detail["influence"],
                "level_changes": [
                    {**lc, "at_text": when(lc["at"])} for lc in detail["influence"]["level_changes"]
                ],
                "correlations": [
                    {**c, "at_text": when(c["at"])} for c in detail["influence"]["correlations"]
                ],
            },
            signal_score=f"{int(signal['decayed']) / 1000:.1f}" if signal else None,
            organisation=organisation_of(runtime, row.site_id, row.actor)
            if not row.actor_internal
            else None,
            peer_organisation=organisation_of(runtime, row.site_id, row.peer),
            own_lists=await _own_lists(runtime, row),
            scanner=found.scanner,
            proxy=proxy,
            ask_ban=runtime.bans.applies(row),
            scanner_name=found.name,
            actor_url="/events?"
            + urlencode({"view": "all", "site": name, "actor": detail["actor"] or ""}),
            target_url="/events?"
            + urlencode({"view": "all", "site": name, "target": detail["target"] or ""}),
            raw=raw_text,
            is_admin="admin" in principal.scopes,
            dismissed_at=when(detail["dismissed"]["at"]) if detail["dismissed"] else None,
            dismissed_category=dismiss_labels().get(
                (detail["dismissed"] or {}).get("category") or "", ""
            ),
            exception_hint=await _repeated_dismissals(runtime, row) >= 2,
            can_expect=principal.can("operate", row.site_id)
            and bool(row.actor)
            and row.expected_by is None
            and (row.attributes or {}).get("decoy_credential") is not True,
            raw_until=when(detail["retention"]["raw_until"]),
            event_until=when(detail["retention"]["event_until"]),
            guide=_event_guide(
                runtime, name, detail, await guides_api.facts_of(runtime, name, row)
            ),
            explanation=await _explanation(runtime, site_id, detail),
        ),
    )


async def _explanation(runtime: Runtime, site_id: str, detail: dict[str, Any]) -> dict[str, Any]:
    """What the event means (ADR 0055), with the names whose words it quotes."""
    attributes = detail["attributes"] or {}
    scenario = runtime.scenarios.lookup(attributes.get("scenario")) if runtime.scenarios else None
    cve = attributes.get("cve") or (scenario.cves[0] if scenario and scenario.cves else None)
    found = explain(detail, await cve_facts(runtime, site_id, cve), scenario)
    names: list[str] = []
    for part in found["what"]:
        if part["by"] and part["by"] not in names:
            names.append(part["by"])
    return {**found, "by": names}


def _event_guide(
    runtime: Runtime, site: str, detail: dict[str, Any], facts: frozenset[str] = frozenset()
) -> dict[str, Any] | None:
    """The most specific guide for an event: its correlation's, else its category's, with
    the conditional steps the event's facts meet."""
    rules = [c["rule"] for c in detail["influence"]["correlations"]]
    guide = None
    for rule in rules:
        guide = runtime.guides.for_rule(rule)
        if guide:
            break
    guide = guide or runtime.guides.pick(category=detail.get("category"))
    if guide is None:
        return None
    return {"id": guide.id, **guide_view(guide, guides_api.site_contacts(runtime, site), facts)}
