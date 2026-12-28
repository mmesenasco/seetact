# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""AI triage records (ADR 0047)

Revision ID: 0034
Revises: 0033
Create Date: 2026-12-05
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0034"
down_revision: str | None = "0033"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "ai_triage",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("site_id", sa.String(length=36), nullable=False),
        sa.Column("first_event_id", sa.String(length=36), nullable=False),
        sa.Column("event_ids", sa.JSON(), nullable=False),
        sa.Column("trigger", sa.String(length=10), nullable=False),
        sa.Column("requested_by", sa.String(length=36), nullable=True),
        sa.Column("status", sa.String(length=12), nullable=False),
        sa.Column("reason", sa.String(length=40), nullable=True),
        sa.Column("connection", sa.String(length=63), nullable=True),
        sa.Column("model", sa.String(length=100), nullable=True),
        sa.Column("location_requested", sa.String(length=10), nullable=True),
        sa.Column("location_reported", sa.String(length=20), nullable=True),
        sa.Column("location_check", sa.String(length=12), nullable=True),
        sa.Column("input", sa.JSON(), nullable=True),
        sa.Column("input_sha256", sa.String(length=64), nullable=True),
        sa.Column("answer", sa.JSON(), nullable=True),
        sa.Column("answer_sha256", sa.String(length=64), nullable=True),
        sa.Column("fingerprint", sa.JSON(), nullable=False),
        sa.Column("input_tokens", sa.BigInteger(), nullable=False),
        sa.Column("output_tokens", sa.BigInteger(), nullable=False),
        sa.Column("cost_micros", sa.BigInteger(), nullable=True),
        sa.Column("latency_ms", sa.Integer(), nullable=True),
        sa.Column("request_id", sa.String(length=200), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["site_id"], ["site.id"], name=op.f("fk_ai_triage_site_id_site")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_ai_triage")),
    )
    with op.batch_alter_table("ai_triage", schema=None) as batch_op:
        batch_op.create_index("ix_ai_triage_episode", ["site_id", "first_event_id"], unique=False)
        batch_op.create_index("ix_ai_triage_site_created", ["site_id", "created_at"], unique=False)


def downgrade() -> None:
    with op.batch_alter_table("ai_triage", schema=None) as batch_op:
        batch_op.drop_index("ix_ai_triage_site_created")
        batch_op.drop_index("ix_ai_triage_episode")

    op.drop_table("ai_triage")
