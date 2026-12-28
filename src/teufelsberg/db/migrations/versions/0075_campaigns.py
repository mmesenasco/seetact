# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Campaigns, their episodes, and the relations between episodes (ADR 0077)

Revision ID: 0075
Revises: 0074
Create Date: 2026-12-26
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0075"
down_revision: str | None = "0074"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

ID = sa.String(length=36)
WHEN = sa.DateTime(timezone=True)


def _indexes(table: str, *columns: str) -> None:
    for column in columns:
        op.create_index(op.f(f"ix_{table}_{column}"), table, [column])


def upgrade() -> None:
    op.create_table(
        "campaign",
        sa.Column("id", ID, nullable=False),
        sa.Column("site_id", ID, nullable=False),
        sa.Column("founder", ID, nullable=False),
        sa.Column("first_seen_at", WHEN, nullable=False),
        sa.Column("last_seen_at", WHEN, nullable=False),
        sa.Column("created_at", WHEN, nullable=False),
        sa.Column("created_by", ID, nullable=True),
        sa.Column("merged_into", ID, nullable=True),
        sa.ForeignKeyConstraint(["site_id"], ["site.id"], name=op.f("fk_campaign_site_id_site")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_campaign")),
    )
    _indexes("campaign", "site_id", "last_seen_at")
    op.create_table(
        "campaign_episode",
        sa.Column("ref", ID, nullable=False),
        sa.Column("campaign_id", ID, nullable=False),
        sa.Column("site_id", ID, nullable=False),
        sa.Column("reasons", sa.JSON(), nullable=False),
        sa.Column("added_at", WHEN, nullable=False),
        sa.Column("added_by", ID, nullable=True),
        sa.ForeignKeyConstraint(
            ["campaign_id"], ["campaign.id"], name=op.f("fk_campaign_episode_campaign_id_campaign")
        ),
        sa.ForeignKeyConstraint(
            ["site_id"], ["site.id"], name=op.f("fk_campaign_episode_site_id_site")
        ),
        sa.PrimaryKeyConstraint("ref", name=op.f("pk_campaign_episode")),
    )
    _indexes("campaign_episode", "campaign_id", "site_id")
    op.create_table(
        "episode_relation",
        sa.Column("id", ID, nullable=False),
        sa.Column("site_id", ID, nullable=False),
        sa.Column("ref", ID, nullable=False),
        sa.Column("other", ID, nullable=False),
        sa.Column("state", sa.String(length=10), nullable=False),
        sa.Column("reasons", sa.JSON(), nullable=False),
        sa.Column("created_at", WHEN, nullable=False),
        sa.Column("decided_by", ID, nullable=True),
        sa.ForeignKeyConstraint(
            ["site_id"], ["site.id"], name=op.f("fk_episode_relation_site_id_site")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_episode_relation")),
        sa.UniqueConstraint("ref", "other", name=op.f("uq_episode_relation_ref")),
    )
    _indexes("episode_relation", "site_id", "ref", "other")


def downgrade() -> None:
    op.drop_table("episode_relation")
    op.drop_table("campaign_episode")
    op.drop_table("campaign")
