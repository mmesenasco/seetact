# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""``GET /api/v1/episodes/{event_id}/assessment``: what seetact holds about an episode."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request

from teufelsberg.ai.episode_source import load_episode
from teufelsberg.assessment import assess
from teufelsberg.auth.scopes import Principal, require_scope
from teufelsberg.auth.sites import ensure_site
from teufelsberg.runtime import get_runtime

router = APIRouter(prefix="/api/v1")
ReadP = Annotated[Principal, Depends(require_scope("read"))]


async def assessment_of(
    request: Request, principal: Principal, event_id: str
) -> tuple[dict[str, Any], str]:
    """The answers and the site's name; another site's episode is not found (ADR 0062)."""
    runtime = get_runtime(request)
    episode = await load_episode(runtime, event_id)
    if episode is None:
        raise HTTPException(404, "no such event")
    ensure_site(principal, episode.site_id, missing="no such event")
    found = await assess(runtime, episode, datetime.now(UTC))
    return found, str(episode.events[0].get("site") or "")


@router.get("/episodes/{event_id}/assessment")
async def episode_assessment(request: Request, p: ReadP, event_id: str) -> dict[str, Any]:
    """The questions a triage asks, answered by code from what seetact holds: seen
    before, on indicator lists, alone or in a group, whether it concerns the site. No
    model is asked and nothing leaves seetact."""
    found, _site = await assessment_of(request, p, event_id)
    return found
