# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""AI investigation (ADR 0060): the role widens, the triage it is based on, its checks

Revision ID: 0045
Revises: 0044
Create Date: 2026-12-10
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0045"
down_revision: str | None = "0044"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("ai_triage", schema=None) as batch_op:
        batch_op.alter_column(
            "role",
            existing_type=sa.String(length=10),
            type_=sa.String(length=16),
            existing_nullable=False,
            existing_server_default="triage",
        )
        batch_op.add_column(sa.Column("based_on_id", sa.String(length=36), nullable=True))
        batch_op.create_index("ix_ai_triage_based_on_id", ["based_on_id"], unique=False)
    op.create_table(
        "ai_check",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("site_id", sa.String(length=36), nullable=False),
        sa.Column("investigation_id", sa.String(length=36), nullable=False),
        sa.Column("round", sa.Integer(), nullable=False),
        sa.Column("ref", sa.String(length=8), nullable=False),
        sa.Column("name", sa.String(length=40), nullable=False),
        sa.Column("params", sa.JSON(), nullable=False),
        sa.Column("result", sa.JSON(), nullable=False),
        sa.Column("latency_ms", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["investigation_id"],
            ["ai_triage.id"],
            name=op.f("fk_ai_check_investigation_id_ai_triage"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(["site_id"], ["site.id"], name=op.f("fk_ai_check_site_id_site")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_ai_check")),
    )
    op.create_index("ix_ai_check_investigation", "ai_check", ["investigation_id", "ref"])


def downgrade() -> None:
    op.drop_index("ix_ai_check_investigation", table_name="ai_check")
    op.drop_table("ai_check")
    with op.batch_alter_table("ai_triage", schema=None) as batch_op:
        batch_op.drop_index("ix_ai_triage_based_on_id")
        batch_op.drop_column("based_on_id")
        batch_op.alter_column(
            "role",
            existing_type=sa.String(length=16),
            type_=sa.String(length=10),
            existing_nullable=False,
            existing_server_default="triage",
        )
