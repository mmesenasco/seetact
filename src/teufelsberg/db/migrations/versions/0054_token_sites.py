# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""API tokens limited to some of their owner's sites (ADR 0062, point 6).

Revision ID: 0054
Revises: 0053
Create Date: 2026-12-12
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0054"
down_revision: str | None = "0053"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("api_token", schema=None) as batch_op:
        batch_op.add_column(sa.Column("site_ids", sa.JSON(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("api_token", schema=None) as batch_op:
        batch_op.drop_column("site_ids")
