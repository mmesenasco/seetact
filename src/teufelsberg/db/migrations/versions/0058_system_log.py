# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""seetact's own system log (ADR 0067).

Revision ID: 0058
Revises: 0057
Create Date: 2026-12-13
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0058"
down_revision: str | None = "0057"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "system_log",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("site_id", sa.String(length=36), nullable=True),
        sa.Column("first_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("level", sa.String(length=10), nullable=False),
        sa.Column("logger", sa.String(length=100), nullable=False),
        sa.Column("event", sa.String(length=200), nullable=False),
        sa.Column("count", sa.Integer(), nullable=False),
        sa.Column("fields", sa.JSON(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    with op.batch_alter_table("system_log", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_system_log_site_id"), ["site_id"], unique=False)
        batch_op.create_index(batch_op.f("ix_system_log_last_at"), ["last_at"], unique=False)


def downgrade() -> None:
    with op.batch_alter_table("system_log", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_system_log_last_at"))
        batch_op.drop_index(batch_op.f("ix_system_log_site_id"))
    op.drop_table("system_log")
