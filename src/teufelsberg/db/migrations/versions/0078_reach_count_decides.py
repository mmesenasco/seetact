# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The count of ADR 0076 decides the level: the comparison beside it goes

Revision ID: 0078
Revises: 0077
Create Date: 2026-12-30
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0078"
down_revision: str | None = "0077"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

ID = sa.String(length=36)
WHEN = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.drop_index(op.f("ix_level_comparison_site_id"), table_name="level_comparison")
    op.drop_table("level_comparison")
    op.drop_table("level_shadow")


def downgrade() -> None:
    op.create_table(
        "level_shadow",
        sa.Column("site_id", ID, nullable=False),
        sa.Column("version", sa.String(length=64), nullable=False),
        sa.Column("since", WHEN, nullable=False),
        sa.Column("input_seq", sa.Integer(), nullable=False),
        sa.Column("at", WHEN, nullable=False),
        sa.Column("current", sa.Integer(), nullable=False),
        sa.Column("proposed", sa.Integer(), nullable=False),
        sa.Column("says", sa.JSON(), nullable=False),
        sa.Column("state", sa.JSON(), nullable=False),
        sa.ForeignKeyConstraint(
            ["site_id"], ["site.id"], name=op.f("fk_level_shadow_site_id_site")
        ),
        sa.PrimaryKeyConstraint("site_id", name=op.f("pk_level_shadow")),
    )
    op.create_table(
        "level_comparison",
        sa.Column("id", ID, nullable=False),
        sa.Column("site_id", ID, nullable=False),
        sa.Column("started_at", WHEN, nullable=False),
        sa.Column("ended_at", WHEN, nullable=True),
        sa.Column("current", sa.Integer(), nullable=False),
        sa.Column("proposed", sa.Integer(), nullable=False),
        sa.Column("reason", sa.JSON(), nullable=False),
        sa.ForeignKeyConstraint(
            ["site_id"], ["site.id"], name=op.f("fk_level_comparison_site_id_site")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_level_comparison")),
    )
    op.create_index(op.f("ix_level_comparison_site_id"), "level_comparison", ["site_id"])
