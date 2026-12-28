# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The other names of a device, the sites it serves, and the pairs a person refused
(ADR 0053, amended)

Revision ID: 0074
Revises: 0073
Create Date: 2026-12-26
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0074"
down_revision: str | None = "0073"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("asset") as batch_op:
        for name in ("other_names", "serves"):
            batch_op.add_column(
                sa.Column(name, sa.JSON(), nullable=False, server_default=sa.text("'[]'"))
            )
    op.create_table(
        "name_pair_refused",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("site_id", sa.String(length=36), nullable=False),
        sa.Column("name", sa.String(length=253), nullable=False),
        sa.Column("other", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["site_id"], ["site.id"], name=op.f("fk_name_pair_refused_site_id_site")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_name_pair_refused")),
        sa.UniqueConstraint("site_id", "name", "other", name=op.f("uq_name_pair_refused_site_id")),
    )


def downgrade() -> None:
    op.drop_table("name_pair_refused")
    with op.batch_alter_table("asset") as batch_op:
        batch_op.drop_column("serves")
        batch_op.drop_column("other_names")
