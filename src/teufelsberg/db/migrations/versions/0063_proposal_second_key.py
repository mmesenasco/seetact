# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The second key of an action proposal (ADR 0072, point 6)

Revision ID: 0063
Revises: 0062
Create Date: 2026-12-14
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0063"
down_revision: str | None = "0062"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("action_proposal", schema=None) as batch_op:
        batch_op.add_column(sa.Column("second_key", sa.String(length=12), nullable=True))
        batch_op.add_column(sa.Column("validator_id", sa.String(length=36), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("action_proposal", schema=None) as batch_op:
        batch_op.drop_column("validator_id")
        batch_op.drop_column("second_key")
