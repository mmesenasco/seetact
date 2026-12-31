# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The page of a campaign (ADR 0077), and what a person decides about what belongs
together. Every form goes through the API's own code: same scopes, same audit."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any
from urllib.parse import quote

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse, Response

from teufelsberg import campaigns_api, cases, cases_api
from teufelsberg.auth.scopes import Principal, require_scope
from teufelsberg.i18n import _, ngettext
from teufelsberg.network_context import organisation_of
from teufelsberg.plain import plain_types
from teufelsberg.reach import ORDER
from teufelsberg.runtime import get_runtime
from teufelsberg.web import localtime, views
from teufelsberg.web.routes import with_ai
from teufelsberg.web.sources import page_ctx
from teufelsberg.web.templating import render

router = APIRouter()
ReadP = Annotated[Principal, Depends(require_scope("read"))]
OperateP = Annotated[Principal, Depends(require_scope("operate"))]

BARS = 48


def timeline(
    episodes: Sequence[Mapping[str, Any]], first: datetime, last: datetime
) -> list[dict[str, int]]:
    """The visits over the campaign's life, as bars: where they fall and how many events."""
    span = max((last - first).total_seconds(), 1.0)
    counts = [0] * BARS
    for e in episodes:
        at = (datetime.fromisoformat(e["first_seen_at"]) - first).total_seconds()
        counts[min(BARS - 1, int(at / span * (BARS - 1)))] += int(e["events"])
    top = max(counts) or 1
    return [
        {"x": i * 10, "h": max(6, round(n / top * 36)), "y": 40 - max(6, round(n / top * 36))}
        for i, n in enumerate(counts)
        if n
    ]


def title_of(
    types: Sequence[str], actors: Sequence[str], count: int, requests: Sequence[str] = ()
) -> str:
    kinds = ", ".join(plain_types(types, requests)[:3]) or _("Activity")
    if count == 1 and actors:
        return _("{kinds} from {actor}").format(kinds=kinds, actor=actors[0])[:200]
    return ngettext("{kinds} from {n} address", "{kinds} from {n} addresses", count).format(
        kinds=kinds, n=count
    )[:200]


def start_with(visits: Sequence[Mapping[str, Any]]) -> Mapping[str, Any] | None:
    """The episode to judge first: the one that got furthest, then the most severe, then
    the newest. None when a person dismissed them all."""
    left = [v for v in visits if int(v["dismissed"]) < int(v["events"])]
    return max(
        left,
        key=lambda v: (
            ORDER.index(v["reach"]) if v["reach"] in ORDER else -1,
            int(v["max_severity"]),
            str(v["last_seen_at"]),
        ),
        default=None,
    )


@router.get("/campaigns/{campaign_id}")
async def campaign_page(request: Request, principal: ReadP, campaign_id: str) -> Response:
    runtime = get_runtime(request)
    c = await campaigns_api.get_campaign(request, principal, campaign_id)
    if c["id"] != campaign_id:  # a person joined it to another
        return RedirectResponse(f"/campaigns/{c['id']}", status_code=303)
    now = datetime.now(UTC)
    site_id = runtime.site_ids[c["site"]]
    first = datetime.fromisoformat(c["first_seen_at"])
    last = datetime.fromisoformat(c["last_seen_at"])
    places = views._places(c["targets"], [p for m in c["members"] for p in m["machines"]])
    visits = []
    for m in c["members"]:
        row = views.episode_row({**m, "items": []}, now)
        # the address says the network and the machine too
        same = any(w["kind"] == "address" for w in m["why"])
        why = [
            w["text"]
            for w in m["why"]
            if not (same and w["kind"] in ("network", "organisation", "machine"))
        ]
        visits.append(
            {
                **row,
                "open": f"/episodes/{m['first_event_id']}",
                "why_short": why[0] if why else "",
                "why_more": len(why) - 1,
                "why_all": "; ".join(why) if len(why) > 1 else "",
                # said once above when the whole campaign is one address on one machine
                "line": c["actor_count"] > 1 or len(places) > 1,
            }
        )
    visits = await with_ai(runtime, visits)
    refs = [str(v["first_event_id"]) for v in visits]
    async with runtime.sessionmaker() as s:
        in_cases = await cases.active_cases_of(s, site_id, refs)
    who = []
    for actor in c["actors"]:
        org = organisation_of(runtime, site_id, actor)
        who.append({"address": actor, "organisation": org.label if org is not None else None})
    seen_by: dict[tuple[str, str | None], int] = {}
    for m in c["members"]:
        for t in m["seen_by"]:
            key = (t["source"], t["outcome"])
            seen_by[key] = seen_by.get(key, 0) + int(t["events"])
    can_operate = principal.can("operate", site_id)
    ctx = await page_ctx(request, principal, section="events")
    return render(
        request,
        "campaign.html",
        {
            **ctx,
            "c": c,
            "title": title_of(c["types"], c["actors"], c["actor_count"], c["request_types"]),
            "band": views.severity_band(int(c["max_severity"])),
            "lasted": views.lasted(first, last),
            "first_at": views.clock(first, now),
            "last_at": views.clock(last, now),
            "utc_first": localtime.utc_stamp(first.astimezone(UTC)),
            "utc_last": localtime.utc_stamp(last.astimezone(UTC)),
            "going_on": now - last < timedelta(hours=1),
            "visits": visits,
            "start_with": start_with(visits),
            "ai": runtime.triager.configured() or any(v["ai"] for v in visits),
            "triaged": sum(1 for v in visits if v["ai"]),
            "in_cases": in_cases,
            "free": len(visits) > sum(x["episodes"] for x in in_cases),
            "who": who,
            "more_who": max(0, c["actor_count"] - len(who)),
            "places": places,
            "served_by": {
                (x["site"], b["name"]): (x["site"], b["name"])
                for m in c["members"]
                for x in m["served_by"]
                for b in x["by"]
            }.values(),
            "tools": [
                {"name": name, "outcome": said, "events": n}
                for (name, said), n in sorted(seen_by.items(), key=lambda kv: -kv[1])
            ],
            "bars": timeline(c["members"], first, last),
            "can_operate": can_operate,
            "at_most": cases.MAX_LINKS,
            "error": {
                "case": _(
                    "No case was started: the site holds as many as it can, or these episodes "
                    "are already in a case that is not closed."
                ),
                "gone": _("That episode is no longer in this campaign."),
            }.get(request.query_params.get("error") or ""),
        },
    )


@router.post("/campaigns/{campaign_id}/episodes/{event_id}/remove")
async def take_out(
    request: Request, principal: OperateP, campaign_id: str, event_id: str
) -> Response:
    """A visit does not belong: out, and the rules do not put it back."""
    try:
        done = await campaigns_api.delete_episode(request, principal, campaign_id, event_id)
    except HTTPException as exc:
        if exc.status_code != 404:
            raise
        await campaigns_api.get_campaign(request, principal, campaign_id)  # 404 when not theirs
        return RedirectResponse(f"/campaigns/{quote(campaign_id)}?error=gone", status_code=303)
    if done["campaign"] is None:  # one visit alone is not a campaign
        return RedirectResponse(f"/episodes/{quote(event_id)}", status_code=303)
    return RedirectResponse(f"/campaigns/{done['campaign']}", status_code=303)


@router.post("/campaigns/{campaign_id}/case")
async def start_case(
    request: Request,
    principal: OperateP,
    campaign_id: str,
    title: Annotated[str, Form(max_length=cases.MAX_TITLE)],
) -> Response:
    """One case with the visits of the campaign: a draft, as from an episode's page. A
    visit already in another case stays there."""
    runtime = get_runtime(request)
    c = await campaigns_api.get_campaign(request, principal, campaign_id)
    made: dict[str, Any] | None = None
    for m in c["members"][: cases.MAX_LINKS]:
        event_id = m["first_event_id"]
        try:
            if made is None:
                made = await cases_api.open_case(
                    runtime,
                    principal,
                    cases_api.NewCase(site=c["site"], title=title, state="draft", episode=event_id),
                )
            else:
                await cases_api.add_episode(runtime, principal, made["id"], event_id)
        except HTTPException as exc:
            if exc.status_code != 409:
                raise
    if made is None:
        return RedirectResponse(f"/campaigns/{c['id']}?error=case", status_code=303)
    return RedirectResponse(f"/cases/{made['id']}", status_code=303)


@router.post("/episodes/{event_id}/relations")
async def relate(
    request: Request,
    principal: OperateP,
    event_id: str,
    other: Annotated[str, Form(max_length=36)],
    answer: Annotated[str, Form(max_length=10)],
) -> Response:
    """*Same story* or *Not related*, on an episode's page."""
    back = f"/episodes/{quote(event_id)}"
    try:
        done = await campaigns_api.post_relation(
            request,
            principal,
            event_id,
            campaigns_api.RelationIn(other=other, same=answer == "same"),
        )
    except HTTPException as exc:
        if exc.status_code not in (404, 409, 422):
            raise
        # another site's episode answers 404 here too: the page itself then does
        return RedirectResponse(f"{back}?story_error=1#story", status_code=303)
    if done["campaign"]:
        return RedirectResponse(f"/campaigns/{done['campaign']}", status_code=303)
    return RedirectResponse(back, status_code=303)
