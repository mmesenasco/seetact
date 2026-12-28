# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""``GET /api/v1/sites/{site}/summary``: the summary of a period (ADR 0044)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from teufelsberg.auth.scopes import Principal, require_scope
from teufelsberg.auth.sites import site_id_for
from teufelsberg.runtime import get_runtime
from teufelsberg.summary import DEFAULT_PERIOD, MAX_PERIOD, period_summary

router = APIRouter(prefix="/api/v1")
ReadP = Annotated[Principal, Depends(require_scope("read"))]


def _time(value: str | None, name: str) -> datetime | None:
    if value is None:
        return None
    try:
        at = datetime.fromisoformat(value)
    except ValueError:
        raise HTTPException(422, f"{name} must be an ISO 8601 time") from None
    return at.replace(tzinfo=UTC) if at.tzinfo is None else at.astimezone(UTC)


def period(start: str | None, end: str | None) -> tuple[datetime, datetime]:
    """[from, to): the last seven days by default, at most 92 days."""
    until = _time(end, "to") or datetime.now(UTC).replace(microsecond=0)
    since = _time(start, "from") or until - DEFAULT_PERIOD
    if since >= until:
        raise HTTPException(422, "from must be before to")
    if until - since > MAX_PERIOD:
        raise HTTPException(422, f"a period is at most {MAX_PERIOD.days} days")
    return since, until


@router.get("/sites/{site}/summary")
async def site_summary(
    request: Request,
    site: str,
    p: ReadP,
    start: str | None = Query(default=None, alias="from", max_length=40),
    end: str | None = Query(default=None, alias="to", max_length=40),
) -> dict[str, Any]:
    """Level, silence, events, correlations, coverage and what to do, over a period;
    with the previous period of the same length for the trend. No personal data."""
    runtime = get_runtime(request)
    site_id_for(runtime, p, site)
    since, until = period(start, end)
    return await period_summary(runtime, site, since, until)
