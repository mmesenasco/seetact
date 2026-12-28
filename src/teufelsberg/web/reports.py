# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The printable report (ADR 0044): the period summary as a page made for paper.

``GET /reports/{site}?from=&to=`` (read) shows it without personal data. An admin asks
for addresses with ``POST`` (CSRF-protected like every state change): the request is
audited, without the values, and every printed page says that it holds personal data.
The browser makes the PDF; seetact adds no PDF library."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, date, datetime, time, timedelta, tzinfo
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request
from fastapi.responses import Response

from teufelsberg import branding
from teufelsberg.auth.scopes import Principal, require_scope
from teufelsberg.auth.sites import site_id_for
from teufelsberg.i18n import _
from teufelsberg.runtime import Runtime, get_runtime
from teufelsberg.summary import MAX_PERIOD, period_summary, site_timezone, span
from teufelsberg.web import views
from teufelsberg.web.templating import render

router = APIRouter()
ReadP = Annotated[Principal, Depends(require_scope("read"))]
AdminP = Annotated[Principal, Depends(require_scope("admin"))]

DEFAULT_DAYS = 7
CHART_WIDTH = 640  # SVG units; days share it, so a week and a quarter fill the page
CHART_HEIGHT = 100


def _date(value: str | None, name: str) -> date | None:
    if value is None or value == "":
        return None
    try:
        return date.fromisoformat(value)
    except ValueError:
        raise HTTPException(422, f"{name} must be a date (YYYY-MM-DD)") from None


def report_period(
    tz: tzinfo, start: str | None, end: str | None, now: datetime
) -> tuple[date, date, datetime, datetime]:
    """Whole local days, ``from`` and ``to`` included; the last seven by default. The
    end stops at now: a day still running is summarised up to this moment."""
    today = now.astimezone(tz).date()
    last = _date(end, "to") or today
    first = _date(start, "from") or last - timedelta(days=DEFAULT_DAYS - 1)
    if first > last:
        raise HTTPException(422, "from must not be after to")
    if (last - first).days + 1 > MAX_PERIOD.days:
        raise HTTPException(422, f"a report covers at most {MAX_PERIOD.days} days")
    since = datetime.combine(first, time(), tzinfo=tz).astimezone(UTC)
    until = min(datetime.combine(last + timedelta(days=1), time(), tzinfo=tz).astimezone(UTC), now)
    if since >= until:
        raise HTTPException(422, "the period has not started yet")
    return first, last, since, until


def _chart(days: list[dict[str, Any]]) -> dict[str, Any]:
    """Bars for the highest level of each day; a day with no level is drawn hatched at
    full height, so it never looks like a calm day."""
    every = 1 if len(days) <= 16 else 7
    day = CHART_WIDTH / max(1, len(days))
    gap = min(6.0, day * 0.2)
    bars = []
    for i, d in enumerate(days):
        level = d["max"]
        height = CHART_HEIGHT if level is None else round(CHART_HEIGHT * level / 5)
        bars.append(
            {
                "x": round(i * day + gap / 2, 2),
                "y": CHART_HEIGHT - height,
                "height": height,
                "level": level,
                "label": d["day"][5:] if i % every == 0 else "",
                "title": (
                    _("{day}: no level known").format(day=d["day"])
                    if level is None
                    else _("{day}: highest level {level}").format(day=d["day"], level=level)
                ),
            }
        )
    return {
        "width": CHART_WIDTH,
        "height": CHART_HEIGHT,
        "bar": round(day - gap, 2),
        "bars": bars,
    }


def _trend_rows(summary: dict[str, Any]) -> list[dict[str, Any]]:
    t = summary["trend"]

    def level(v: int | None) -> str:
        return _("unknown") if v is None else str(v)

    words = {
        "up": _("higher"),
        "down": _("lower"),
        "same": _("unchanged"),
        "unknown": _("cannot compare"),
    }
    rows: list[tuple[str, dict[str, Any], Callable[[Any], str]]] = [
        (_("Findings"), t["events"], str),
        (_("High-severity findings"), t["high"], str),
        (_("Highest level"), t["max_level"], level),
        (
            _("Time at level 3 or more"),
            t["seconds_at_3_or_more"],
            lambda s: span(int(s or 0)) if s else "-",
        ),
    ]
    return [
        {
            "label": label,
            "now": fmt(v["now"]),
            "before": fmt(v["before"]),
            "direction": v["direction"],
            "word": words[v["direction"]],
        }
        for label, v, fmt in rows
    ]


def _view(
    runtime: Runtime, site: str, summary: dict[str, Any], first: date, last: date
) -> dict[str, Any]:
    profile = runtime.settings_store.profile(site)
    silent = summary["silence"]
    return {
        "site": site,
        "site_label": profile.display_name or site,
        "first": first.isoformat(),
        "last": last.isoformat(),
        "summary": summary,
        "level_max": summary["level"]["max"],
        "chart": _chart(summary["level"]["days"]),
        "silence_text": span(silent["seconds"]) if silent["seconds"] else None,
        "silent_sources": [{**x, "for": span(x["seconds"])} for x in silent["sources"]],
        "raised_for": span(summary["level"]["seconds_at_3_or_more"])
        if summary["level"]["seconds_at_3_or_more"]
        else None,
        "unknown_for": span(summary["level"]["seconds_unknown"])
        if summary["level"]["seconds_unknown"]
        else None,
        "trend": _trend_rows(summary),
        "generated": views.stamp(datetime.fromisoformat(summary["generated_at"])),
        "presets": _presets(
            datetime.fromisoformat(summary["generated_at"]), site_timezone(runtime, site)
        ),
    }


def _presets(now: datetime, tz: tzinfo) -> list[dict[str, str]]:
    today = now.astimezone(tz).date()
    first_of_month = today.replace(day=1)
    previous_end = first_of_month - timedelta(days=1)
    return [
        {
            "label": _("Last 7 days"),
            "from": (today - timedelta(days=6)).isoformat(),
            "to": today.isoformat(),
        },
        {
            "label": _("Last 30 days"),
            "from": (today - timedelta(days=29)).isoformat(),
            "to": today.isoformat(),
        },
        {
            "label": _("Last month"),
            "from": previous_end.replace(day=1).isoformat(),
            "to": previous_end.isoformat(),
        },
    ]


async def _page(
    request: Request,
    principal: Principal,
    site: str,
    start: str | None,
    end: str | None,
    *,
    personal: bool,
) -> Response:
    runtime = get_runtime(request)
    site_id_for(runtime, principal, site)
    now = datetime.now(UTC).replace(microsecond=0)
    first, last, since, until = report_period(site_timezone(runtime, site), start, end, now)
    if personal:
        site_id = runtime.site_ids[site]
        await runtime.writer.append_audit(
            chain_id=site_id,
            site_id=site_id,
            actor_type="user",
            actor_id=principal.user_id,
            action="report.personal_data",
            subject=f"report:{site}",
            details={"site": site, "from": since.isoformat(), "to": until.isoformat()},
        )
    summary = await period_summary(runtime, site, since, until, personal=personal, now=now)
    brand = await branding.for_report(runtime, site)
    return render(
        request,
        "report.html",
        {
            "csrf_token": principal.csrf_secret,
            "is_admin": principal.instance_admin,  # addresses in a report (ADR 0062)
            "instance_admin": principal.instance_admin,
            "personal": personal,
            "nav": False,
            "brand": brand,
            **_view(runtime, site, summary, first, last),
        },
    )


@router.get("/reports/{site}")
async def report(
    request: Request,
    principal: ReadP,
    site: str,
    start: str | None = Query(default=None, alias="from", max_length=10),
    end: str | None = Query(default=None, alias="to", max_length=10),
) -> Response:
    return await _page(request, principal, site, start, end, personal=False)


@router.post("/reports/{site}")
async def report_with_personal_data(
    request: Request,
    principal: AdminP,
    site: str,
    start: Annotated[str | None, Form(alias="from", max_length=10)] = None,
    end: Annotated[str | None, Form(alias="to", max_length=10)] = None,
) -> Response:
    return await _page(request, principal, site, start, end, personal=True)
