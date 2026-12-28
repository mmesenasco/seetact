# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""EPSS scores of the CVEs that matter to inventory items

Revision ID: 0017
Revises: 0016
Create Date: 2026-11-25
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0017"
down_revision: str | None = "0016"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "epss_score",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("site_id", sa.String(length=36), nullable=False),
        sa.Column("inventory_item_id", sa.String(length=36), nullable=False),
        sa.Column("cve_id", sa.String(length=30), nullable=False),
        sa.Column("epss", sa.Float(), nullable=False),
        sa.Column("percentile", sa.Float(), nullable=False),
        sa.Column("above", sa.Boolean(), nullable=False),
        sa.Column("score_date", sa.String(length=40), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["inventory_item_id"],
            ["inventory_item.id"],
            name=op.f("fk_epss_score_inventory_item_id_inventory_item"),
        ),
        sa.ForeignKeyConstraint(["site_id"], ["site.id"], name=op.f("fk_epss_score_site_id_site")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_epss_score")),
        sa.UniqueConstraint(
            "inventory_item_id", "cve_id", name=op.f("uq_epss_score_inventory_item_id")
        ),
    )
    with op.batch_alter_table("epss_score", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_epss_score_site_id"), ["site_id"], unique=False)

    with op.batch_alter_table("csaf_advisory", schema=None) as batch_op:
        batch_op.alter_column(
            "cvss", existing_type=sa.FLOAT(), type_=sa.Float(), existing_nullable=True
        )


def downgrade() -> None:
    with op.batch_alter_table("csaf_advisory", schema=None) as batch_op:
        batch_op.alter_column(
            "cvss", existing_type=sa.Float(), type_=sa.FLOAT(), existing_nullable=True
        )

    with op.batch_alter_table("epss_score", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_epss_score_site_id"))

    op.drop_table("epss_score")
