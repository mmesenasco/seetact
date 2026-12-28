# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Product identifiers (ADR 0051): CPEs on products, the basis of a KEV match, NVD answers

Revision ID: 0037
Revises: 0036
Create Date: 2026-12-06
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0037"
down_revision: str | None = "0036"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("inventory_item", schema=None) as batch_op:
        batch_op.add_column(sa.Column("cpes", sa.JSON(), server_default="[]", nullable=False))
    with op.batch_alter_table("kev_match", schema=None) as batch_op:
        batch_op.add_column(
            sa.Column("basis", sa.String(length=10), server_default="name", nullable=False)
        )
    op.create_table(
        "nvd_cpe_cache",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("site_id", sa.String(length=36), nullable=False),
        sa.Column("cpe", sa.String(length=300), nullable=False),
        sa.Column("fetched_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("cves", sa.JSON(), nullable=False),
        sa.ForeignKeyConstraint(
            ["site_id"], ["site.id"], name=op.f("fk_nvd_cpe_cache_site_id_site")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_nvd_cpe_cache")),
        sa.UniqueConstraint("site_id", "cpe", name=op.f("uq_nvd_cpe_cache_site_id")),
    )


def downgrade() -> None:
    op.drop_table("nvd_cpe_cache")
    with op.batch_alter_table("kev_match", schema=None) as batch_op:
        batch_op.drop_column("basis")
    with op.batch_alter_table("inventory_item", schema=None) as batch_op:
        batch_op.drop_column("cpes")
