# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The AI summary of a verification (ADR 0071, point 5)

Revision ID: 0067
Revises: 0066
Create Date: 2026-12-15
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0067"
down_revision: str | None = "0066"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("case_verification", schema=None) as batch_op:
        batch_op.add_column(sa.Column("ai_id", sa.String(length=36), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("case_verification", schema=None) as batch_op:
        batch_op.drop_column("ai_id")
