# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The campaign an episode is in, as facts for the AI roles and the case report
(ADR 0077, amendment of 2026-12-28). Read only: a model never makes, changes or names a
campaign."""

from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING, Any

from sqlalchemy import func, or_, select

from teufelsberg.db.models import Campaign, CampaignEpisode, EpisodeRelation

if TYPE_CHECKING:
    from teufelsberg.runtime import Runtime


async def campaigns_of(runtime: Runtime, site_id: str, refs: Sequence[str]) -> list[dict[str, Any]]:
    """The campaigns that hold these episodes (by first event), the oldest first: the
    summary of ``GET /api/v1/campaigns``, with ``members`` and the ``kinds`` of reasons
    that tie them."""
    from teufelsberg import campaigns_api

    async with runtime.sessionmaker() as s:
        rows = list(
            await s.scalars(
                select(Campaign)
                .where(
                    Campaign.site_id == site_id,
                    Campaign.id.in_(
                        select(CampaignEpisode.campaign_id).where(
                            CampaignEpisode.site_id == site_id,
                            CampaignEpisode.ref.in_(list(refs)),
                        )
                    ),
                )
                .order_by(Campaign.first_seen_at, Campaign.id)
            )
        )
        ties: dict[str, list[CampaignEpisode]] = {r.id: [] for r in rows}
        for tie in await s.scalars(
            select(CampaignEpisode).where(CampaignEpisode.campaign_id.in_(list(ties)))
        ):
            ties[tie.campaign_id].append(tie)
    out = []
    for row in rows:
        episodes, cut = await campaigns_api._episodes(runtime, row, [t.ref for t in ties[row.id]])
        if len(episodes) < 2:  # its other events are no longer kept
            continue
        kinds = {str(r.get("kind")) for t in ties[row.id] for r in t.reasons or []}
        out.append(
            {
                **campaigns_api.summary(row, "", episodes),
                "members": episodes,
                "kinds": sorted(kinds),
                "by_person": any(t.added_by for t in ties[row.id]),
                "truncated": cut,
            }
        )
    return out


async def suspected(runtime: Runtime, site_id: str, ref: str) -> int:
    """How many episodes this one may be related to, joined to none of them."""
    async with runtime.sessionmaker() as s:
        return int(
            await s.scalar(
                select(func.count())
                .select_from(EpisodeRelation)
                .where(
                    EpisodeRelation.site_id == site_id,
                    EpisodeRelation.state == "suspected",
                    or_(EpisodeRelation.ref == ref, EpisodeRelation.other == ref),
                )
            )
            or 0
        )
