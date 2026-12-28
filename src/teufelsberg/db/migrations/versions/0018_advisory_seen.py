# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""RSS/Atom advisories already read by the advisories feed

Revision ID: 0018
Revises: 0017
Create Date: 2026-11-25
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0018"
down_revision: str | None = "0017"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "advisory_seen",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("site_id", sa.String(length=36), nullable=False),
        sa.Column("source_id", sa.String(length=36), nullable=False),
        sa.Column("entry_hash", sa.String(length=64), nullable=False),
        sa.Column("seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["site_id"], ["site.id"], name=op.f("fk_advisory_seen_site_id_site")
        ),
        sa.ForeignKeyConstraint(
            ["source_id"], ["source.id"], name=op.f("fk_advisory_seen_source_id_source")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_advisory_seen")),
        sa.UniqueConstraint("source_id", "entry_hash", name=op.f("uq_advisory_seen_source_id")),
    )
    with op.batch_alter_table("advisory_seen", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_advisory_seen_site_id"), ["site_id"], unique=False)

    with op.batch_alter_table("csaf_advisory", schema=None) as batch_op:
        batch_op.alter_column(
            "cvss", existing_type=sa.FLOAT(), type_=sa.Double(), existing_nullable=True
        )

    with op.batch_alter_table("epss_score", schema=None) as batch_op:
        batch_op.alter_column(
            "epss", existing_type=sa.FLOAT(), type_=sa.Double(), existing_nullable=False
        )
        batch_op.alter_column(
            "percentile", existing_type=sa.FLOAT(), type_=sa.Double(), existing_nullable=False
        )


def downgrade() -> None:
    with op.batch_alter_table("epss_score", schema=None) as batch_op:
        batch_op.alter_column(
            "percentile", existing_type=sa.Double(), type_=sa.FLOAT(), existing_nullable=False
        )
        batch_op.alter_column(
            "epss", existing_type=sa.Double(), type_=sa.FLOAT(), existing_nullable=False
        )

    with op.batch_alter_table("csaf_advisory", schema=None) as batch_op:
        batch_op.alter_column(
            "cvss", existing_type=sa.Double(), type_=sa.FLOAT(), existing_nullable=True
        )

    with op.batch_alter_table("advisory_seen", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_advisory_seen_site_id"))

    op.drop_table("advisory_seen")
