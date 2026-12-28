# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The page that compares the level with the one the new count gives (ADR 0076). The new
count decides nothing until a person has read this comparison."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response
from sqlalchemy import select

from teufelsberg.auth.scopes import Principal, require_scope
from teufelsberg.auth.sites import chosen_site
from teufelsberg.db.models import LevelChange
from teufelsberg.engine.reasons import trigger_reason
from teufelsberg.i18n import _, ngettext
from teufelsberg.level_shadow import comparison
from teufelsberg.runtime import get_runtime
from teufelsberg.web import localtime, views
from teufelsberg.web.sources import page_ctx
from teufelsberg.web.templating import render

router = APIRouter()
ReadP = Annotated[Principal, Depends(require_scope("read"))]

DAYS = 14
SHOWN = 50
WIDTH, STEP = 960, 20  # the chart: its width, and the height of one level


def _names(tools: Sequence[str]) -> str:
    return ", ".join(tools[:5])


def _part(part: Mapping[str, Any]) -> str:
    """One thing the new count weighs, in words."""
    tools = _names(part["tools"])
    kinds = {
        "traffic:attempt": _("attempts that have to do with this site, seen by {tools}"),
        "traffic:sign": _("signs of someone inside, or that cannot be told apart, from {tools}"),
        "traffic:advance": _("someone who moves or does damage, seen by {tools}"),
    }
    if part["tools"] == ["correlation"]:
        return _("a pattern across events")
    return kinds.get(part["part"], _("what {tools} reported")).format(tools=tools)


def new_says(proposed: int, new: Mapping[str, Any]) -> list[str]:
    knocks = int(new.get("knocks") or 0)
    parts, triggers = new.get("parts") or [], new.get("triggers") or []
    said = [
        _("At least level {level} because {why}.").format(
            level=proposed, why="; ".join(trigger_reason(t) for t in triggers[:3])
        )
    ] * bool(triggers and proposed > 1)
    if parts:
        listed = "; ".join(_part(p) for p in parts[:4])
        said.append(_("It weighs {parts}.").format(parts=listed))
    elif not said:
        said.append(_("No sign that anyone got in."))
    if knocks:
        said.append(
            ngettext(
                "{n} report of an attempt from outside in the day before: knocking, not scored.",
                "{n} reports of attempts from outside in the day before: knocking, not scored.",
                knocks,
            ).format(n=f"{knocks:,}")
        )
    return said


def present_says(current: int, present: Mapping[str, Any]) -> str:
    triggers, tools = present.get("triggers") or [], present.get("tools") or []
    if triggers and current > 1:
        why = "; ".join(trigger_reason(t) for t in triggers[:3])
        return _("Because {why}.").format(why=why)
    if tools:
        return _("It adds up what each tool reported: {tools}.").format(tools=_names(tools))
    return _("Nothing it counts was in force.")


def _y(level: int) -> int:
    return (5 - level) * STEP + STEP // 2


def path(steps: Sequence[tuple[datetime, int]], since: datetime, until: datetime) -> str:
    """A line of steps, as an SVG path; ``steps`` in order, the first at or before since."""
    span = max((until - since).total_seconds(), 1.0)
    out = ""
    for at, level in steps:
        x = round(min(1.0, max(0.0, (at - since).total_seconds() / span)) * WIDTH, 1)
        out = f"M{x:g} {_y(level)}" if not out or x == 0 else f"{out}H{x:g}V{_y(level)}"
    return f"{out}H{WIDTH}" if out else ""


def new_steps(
    present: Sequence[tuple[datetime, int]], differences: Sequence[Mapping[str, Any]]
) -> list[tuple[datetime, int]]:
    """The new count's levels over time: the present ones, except where they differed."""
    periods = [
        (
            datetime.fromisoformat(d["started_at"]),
            datetime.fromisoformat(d["ended_at"]) if d["ended_at"] else None,
            int(d["proposed"]),
        )
        for d in differences
    ]
    moments = {at for at, _level in present} | {a for a, _b, _c in periods}
    moments |= {b for _a, b, _c in periods if b is not None}

    def level_at(at: datetime) -> int:
        for start, stop, proposed in periods:
            if start <= at and (stop is None or at < stop):
                return proposed
        return next((v for when, v in reversed(present) if when <= at), present[0][1])

    return [(at, level_at(at)) for at in sorted(moments)] if present else []


@router.get("/history/new-count")
async def new_count_page(request: Request, principal: ReadP, site: str | None = None) -> Response:
    runtime = get_runtime(request)
    name, site_id = chosen_site(runtime, principal, site or None)
    now = datetime.now(UTC)
    async with runtime.sessionmaker() as s:
        found = await comparison(s, site_id, now, DAYS)
        rows = (
            await s.execute(
                select(LevelChange.at, LevelChange.to_level)
                .where(LevelChange.site_id == site_id)
                .order_by(LevelChange.seq.desc())
                .limit(2000)
            )
        ).all()
    ctx = await page_ctx(request, principal, section="history")
    if found is None or not found["ready"]:
        since = datetime.fromisoformat(found["since"]) if found else None
        return render(
            request,
            "new_count.html",
            {**ctx, "site": name, "c": None, "starts": views.clock(since, now) if since else None},
        )
    since, until = datetime.fromisoformat(found["since"]), datetime.fromisoformat(found["until"])
    present = [
        (at if at.tzinfo else at.replace(tzinfo=UTC), int(level)) for at, level in rows[::-1]
    ]
    before = [p for p in present if p[0] <= since][-1:]
    present = [(since, before[0][1] if before else 1)] + [
        p for p in present if since < p[0] <= until
    ]
    differences = []
    for d in found["differences"][:SHOWN]:
        start = datetime.fromisoformat(d["started_at"])
        stop = datetime.fromisoformat(d["ended_at"]) if d["ended_at"] else None
        reason = d["reason"]
        differences.append(
            {
                **d,
                "from": views.clock(start, now),
                "utc": localtime.utc_stamp(start.astimezone(UTC)),
                "lasted": views.lasted(start, stop or until),
                "going_on": stop is None,
                "present_says": present_says(d["current"], reason.get("present") or {}),
                "new_says": new_says(d["proposed"], reason.get("new") or {}),
            }
        )
    share = {k: _percent(v) for k, v in found["share"].items()}
    return render(
        request,
        "new_count.html",
        {
            **ctx,
            "site": name,
            "c": found,
            "share": share,
            "differences": differences,
            "more": max(0, len(found["differences"]) - SHOWN),
            "since": views.clock(since, now),
            "until": views.clock(until, now),
            "utc_since": localtime.utc_stamp(since),
            "utc_until": localtime.utc_stamp(until),
            "width": WIDTH,
            "height": STEP * 5,
            "grid": [{"level": n, "y": _y(n)} for n in range(5, 0, -1)],
            "present_path": path(present, since, until),
            "new_path": path(new_steps(present, found["differences"]), since, until),
        },
    )


def _percent(share: float | None) -> str:
    """Never rounded to 0 or 100 when it is not."""
    value = (share or 0.0) * 100
    if 0 < value < 1:
        return "<1%"
    if 99 < value < 100:
        return ">99%"
    return f"{value:.0f}%"
