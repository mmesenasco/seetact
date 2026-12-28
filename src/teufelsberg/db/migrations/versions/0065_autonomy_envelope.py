# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Autonomy envelopes and the autonomy of each proposal (ADR 0048, 0072)

Revision ID: 0065
Revises: 0064
Create Date: 2026-12-14
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0065"
down_revision: str | None = "0064"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "autonomy_envelope",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("site_id", sa.String(length=36), nullable=False),
        sa.Column("action", sa.String(length=32), nullable=False),
        sa.Column("mode", sa.String(length=8), nullable=False),
        sa.Column("observe", sa.Boolean(), nullable=False),
        sa.Column("delay_s", sa.Integer(), nullable=False),
        sa.Column("min_level", sa.Integer(), nullable=False),
        sa.Column("duration_s", sa.Integer(), nullable=False),
        sa.Column("max_per_hour", sa.Integer(), nullable=False),
        sa.Column("max_targets_per_day", sa.Integer(), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("set_by", sa.String(length=36), nullable=False),
        sa.Column("set_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["site_id"], ["site.id"], name=op.f("fk_autonomy_envelope_site_id_site")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_autonomy_envelope")),
        sa.UniqueConstraint("site_id", "action", name=op.f("uq_autonomy_envelope_site_id")),
    )
    with op.batch_alter_table("autonomy_envelope", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_autonomy_envelope_site_id"), ["site_id"], unique=False)

    with op.batch_alter_table("action_proposal", schema=None) as batch_op:
        batch_op.add_column(sa.Column("autonomy", sa.String(length=10), nullable=True))
        batch_op.add_column(sa.Column("autonomy_reason", sa.String(length=24), nullable=True))
        batch_op.add_column(sa.Column("auto_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column("envelope_revision", sa.Integer(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("action_proposal", schema=None) as batch_op:
        batch_op.drop_column("envelope_revision")
        batch_op.drop_column("auto_at")
        batch_op.drop_column("autonomy_reason")
        batch_op.drop_column("autonomy")

    with op.batch_alter_table("autonomy_envelope", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_autonomy_envelope_site_id"))

    op.drop_table("autonomy_envelope")
