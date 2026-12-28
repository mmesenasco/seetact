# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The AI draft of a case report (role reporting)

Revision ID: 0069
Revises: 0068
Create Date: 2026-12-16
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0069"
down_revision: str | None = "0068"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("case_report", schema=None) as batch_op:
        batch_op.add_column(sa.Column("ai_id", sa.String(length=36), nullable=True))
        batch_op.add_column(sa.Column("ai_sections", sa.JSON(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("case_report", schema=None) as batch_op:
        batch_op.drop_column("ai_sections")
        batch_op.drop_column("ai_id")
