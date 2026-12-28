# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""What a discarded triage answer cited that the episode does not hold.

Revision ID: 0053
Revises: 0052
Create Date: 2026-12-11
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0053"
down_revision: str | None = "0052"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("ai_triage", schema=None) as batch_op:
        batch_op.add_column(sa.Column("reason_detail", sa.JSON(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("ai_triage", schema=None) as batch_op:
        batch_op.drop_column("reason_detail")
