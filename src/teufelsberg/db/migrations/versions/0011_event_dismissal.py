# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""event dismissal (ADR 0030)

Revision ID: 0011
Revises: 0010
Create Date: 2026-11-24
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0011"
down_revision: str | None = "0010"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("event", schema=None) as batch_op:
        batch_op.add_column(sa.Column("dismissed_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column("dismissed_by", sa.String(length=36), nullable=True))
        batch_op.add_column(sa.Column("dismissed_category", sa.String(length=30), nullable=True))
        batch_op.add_column(sa.Column("dismissed_reason", sa.String(length=500), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("event", schema=None) as batch_op:
        batch_op.drop_column("dismissed_reason")
        batch_op.drop_column("dismissed_category")
        batch_op.drop_column("dismissed_by")
        batch_op.drop_column("dismissed_at")
