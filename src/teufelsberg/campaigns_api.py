# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Campaigns (ADR 0077): the API.

Reading needs ``read``. Joining two episodes, saying that they are not related and taking
an episode out of a campaign need ``operate`` on the site, and are audited. Another site's
campaign or episode answers 404 (ADR 0062).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select

from teufelsberg.ai.episode_source import episode_head
from teufelsberg.auth.scopes import Principal, require_scope
from teufelsberg.auth.sites import ensure_site, site_id_for, visible_site_ids
from teufelsberg.campaign_book import CampaignError, told
from teufelsberg.db.models import Campaign, CampaignEpisode, Event
from teufelsberg.episodes import GAP, MAX_LATE, group
from teufelsberg.events_api import _public, _source_names
from teufelsberg.machines import machines_of, mark
from teufelsberg.neighbours import outcome_across
from teufelsberg.reach import furthest, requests_across
from teufelsberg.runtime import Runtime, get_runtime

router = APIRouter(prefix="/api/v1")
ReadP = Annotated[Principal, Depends(require_scope("read"))]
OperateP = Annotated[Principal, Depends(require_scope("operate"))]

MAX_LISTED = 100
MAX_EVENTS = 5_000
MAX_NAMED = 20
NOT_FOUND = "campaign not found"


def _distinct(values: Any) -> list[Any]:
    return [v for v in dict.fromkeys(values) if v is not None]


def summary(row: Campaign, site: str, episodes: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """A campaign from its episodes, newest first."""
    machines = {m["id"]: m["name"] for e in episodes for m in e["machines"]}
    first = min((e["first_seen_at"] for e in episodes), default=row.first_seen_at.isoformat())
    last = max((e["last_seen_at"] for e in episodes), default=row.last_seen_at.isoformat())
    return {
        "id": row.id,
        "site": site,
        "first_seen_at": first,
        "last_seen_at": last,
        "episodes": len(episodes),
        "events": sum(int(e["events"]) for e in episodes),
        "actors": _distinct(e["actor"] for e in episodes)[:MAX_NAMED],
        "actor_count": len({e["actor"] for e in episodes}),
        "targets": _distinct(t for e in episodes for t in e["targets"])[:MAX_NAMED],
        "machines": [{"id": i, "name": n} for i, n in machines.items()],
        "types": _distinct(t for e in episodes for t in e["types"])[:MAX_NAMED],
        "request_types": requests_across(episodes)[:MAX_NAMED],
        "sources": _distinct(s for e in episodes for s in e["sources"])[:MAX_NAMED],
        "max_severity": max((int(e["max_severity"]) for e in episodes), default=0),
        "outcome": outcome_across([e["outcome"] for e in episodes]),
        # as far as the furthest of its episodes: how many there are adds nothing (ADR 0076)
        "reach": furthest(e["reach"] for e in episodes),
    }


async def _episodes(
    runtime: Runtime, row: Campaign, refs: Sequence[str]
) -> tuple[list[dict[str, Any]], bool]:
    """The campaign's episodes, newest first, and whether some were left out."""
    # each in its own session, before the one below: SQLite takes one at a time
    names = await _source_names(runtime, {row.site_id})
    blocking = await runtime.blocking.of(runtime.sessionmaker, [row.site_id])
    async with runtime.sessionmaker() as s:
        heads = {
            i: (actor, at)
            for i, actor, at in (
                await s.execute(
                    select(Event.id, Event.actor, Event.received_at).where(
                        Event.id.in_(list(refs)[:500])
                    )
                )
            ).all()
        }
        if not heads:
            return [], False
        since = min(at for _a, at in heads.values())
        rows = list(
            await s.scalars(
                select(Event)
                .where(
                    Event.site_id == row.site_id,
                    Event.actor.in_({a for a, _at in heads.values()}),
                    Event.received_at >= since,
                    Event.received_at <= row.last_seen_at + MAX_LATE,
                )
                .order_by(Event.received_at.desc(), Event.id.desc())
                .limit(MAX_EVENTS + 1)
            )
        )
        events = [_public(runtime, e, names, blocking) for e in rows[:MAX_EVENTS]]
        found = group(
            events, since=since - GAP, until=row.last_seen_at + MAX_LATE + timedelta(days=1)
        )
        episodes = [e for e in found if e["first_event_id"] in heads]
        machines = await machines_of(s, row.site_id, [t for e in episodes for t in e["targets"]])
    site = str(events[0]["site"]) if events else ""
    mark(episodes, {site: machines})
    return episodes, len(rows) > MAX_EVENTS or len(refs) > 500


def _site_name(runtime: Runtime, site_id: str) -> str:
    return next((n for n, i in runtime.site_ids.items() if i == site_id), site_id)


async def _refs(runtime: Runtime, ids: Sequence[str]) -> dict[str, list[CampaignEpisode]]:
    out: dict[str, list[CampaignEpisode]] = {i: [] for i in ids}
    async with runtime.sessionmaker() as s:
        for e in await s.scalars(
            select(CampaignEpisode).where(CampaignEpisode.campaign_id.in_(list(ids)))
        ):
            out[e.campaign_id].append(e)
    return out


@router.get("/campaigns")
async def list_campaigns(
    request: Request,
    p: ReadP,
    site: str | None = None,
    since: datetime | None = None,
    limit: int = Query(default=50, ge=1, le=MAX_LISTED),
) -> dict[str, Any]:
    """Campaigns, the most recently active first: episodes tied by declared reasons."""
    runtime = get_runtime(request)
    site_ids = {site_id_for(runtime, p, site)} if site else visible_site_ids(runtime, p)
    q = select(Campaign).where(Campaign.site_id.in_(site_ids), Campaign.merged_into.is_(None))
    if since is not None:
        q = q.where(Campaign.last_seen_at >= since)
    async with runtime.sessionmaker() as s:
        rows = list(
            await s.scalars(q.order_by(Campaign.last_seen_at.desc(), Campaign.id).limit(limit + 1))
        )
    refs = await _refs(runtime, [r.id for r in rows[:limit]])
    items = []
    for row in rows[:limit]:
        episodes, _cut = await _episodes(runtime, row, [e.ref for e in refs[row.id]])
        items.append(summary(row, _site_name(runtime, row.site_id), episodes))
    return {"items": items, "truncated": len(rows) > limit}


async def _campaign(
    runtime: Runtime, p: Principal, campaign_id: str, scope: str = "read"
) -> Campaign:
    async with runtime.sessionmaker() as s:
        row = await s.get(Campaign, campaign_id)
        if row is not None and row.merged_into is not None:  # a person joined it to another
            row = await s.get(Campaign, row.merged_into)
    if row is None:
        raise HTTPException(404, NOT_FOUND)
    ensure_site(p, row.site_id, scope, NOT_FOUND)
    return row


@router.get("/campaigns/{campaign_id}")
async def get_campaign(request: Request, p: ReadP, campaign_id: str) -> dict[str, Any]:
    """One campaign: its episodes, and why each of them is there."""
    runtime = get_runtime(request)
    row = await _campaign(runtime, p, campaign_id)
    held = {e.ref: e for e in (await _refs(runtime, [row.id]))[row.id]}
    episodes, cut = await _episodes(runtime, row, list(held))
    out = summary(row, _site_name(runtime, row.site_id), episodes)
    out["members"] = [
        {
            **{k: v for k, v in e.items() if k != "items"},
            "founder": e["first_event_id"] == row.founder,
            "why": told(held[e["first_event_id"]].reasons or []),
            "added_by": "person" if held[e["first_event_id"]].added_by else "rules",
        }
        for e in episodes
    ]
    out["truncated"] = cut
    return out


class RelationIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # an event of the other episode; ``same``: one story, or nothing to do with each other
    other: str = Field(min_length=1, max_length=36)
    same: bool


async def _head(runtime: Runtime, p: Principal, event_id: str) -> tuple[str, str]:
    head = await episode_head(runtime, event_id)
    if head is None:
        raise HTTPException(404, "event not found")
    ensure_site(p, head.site_id, "operate", "event not found")
    return head.site_id, head.first_event_id


@router.post("/episodes/{event_id}/relations")
async def post_relation(
    request: Request, p: OperateP, event_id: str, body: RelationIn
) -> dict[str, Any]:
    """What a person says of two episodes: one story, or not related. It stands over the
    rules. Audited."""
    runtime = get_runtime(request)
    site_id, mine = await _head(runtime, p, event_id)
    other_site, other = await _head(runtime, p, body.other)
    if site_id != other_site:
        raise HTTPException(404, "event not found")
    if mine == other:
        raise HTTPException(422, "both events are of one episode")
    campaign = None
    try:
        if body.same:
            campaign = await runtime.campaigns.same(site_id, mine, other, p.user_id)
        else:
            await runtime.campaigns.not_related(site_id, mine, other, p.user_id)
    except CampaignError as exc:
        raise HTTPException(exc.status, exc.message) from None
    await runtime.writer.append_audit(
        chain_id=site_id,
        site_id=site_id,
        actor_type="user",
        actor_id=p.user_id,
        action="campaign.joined" if body.same else "campaign.not_related",
        subject=f"campaign:{campaign}" if campaign else f"event:{mine}",
        details={"episodes": [mine, other]},
    )
    return {"campaign": campaign}


@router.delete("/campaigns/{campaign_id}/episodes/{event_id}")
async def delete_episode(
    request: Request, p: OperateP, campaign_id: str, event_id: str
) -> dict[str, Any]:
    """An episode does not belong to a campaign: it leaves, and the rules do not put it
    back. A campaign left with one episode is gone. Audited."""
    runtime = get_runtime(request)
    row = await _campaign(runtime, p, campaign_id, "operate")
    site_id, episode = await _head(runtime, p, event_id)
    try:
        left = await runtime.campaigns.take_out(row.id, episode, p.user_id)
    except CampaignError as exc:
        raise HTTPException(exc.status, exc.message) from None
    await runtime.writer.append_audit(
        chain_id=site_id,
        site_id=site_id,
        actor_type="user",
        actor_id=p.user_id,
        action="campaign.episode_removed",
        subject=f"campaign:{row.id}",
        details={"episode": episode, "campaign_left": left},
    )
    return {"campaign": row.id if left else None}
