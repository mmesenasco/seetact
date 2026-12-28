# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""AI validator: a blind second opinion on each triage (ADR 0048)

Revision ID: 0035
Revises: 0034
Create Date: 2026-12-05
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0035"
down_revision: str | None = "0034"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("ai_triage", schema=None) as batch_op:
        batch_op.add_column(
            sa.Column("role", sa.String(length=10), server_default="triage", nullable=False)
        )
        batch_op.add_column(sa.Column("validates_id", sa.String(length=36), nullable=True))
        batch_op.add_column(sa.Column("verdict", sa.String(length=10), nullable=True))
        batch_op.create_index(
            batch_op.f("ix_ai_triage_validates_id"), ["validates_id"], unique=False
        )


def downgrade() -> None:
    with op.batch_alter_table("ai_triage", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_ai_triage_validates_id"))
        batch_op.drop_column("verdict")
        batch_op.drop_column("validates_id")
        batch_op.drop_column("role")
