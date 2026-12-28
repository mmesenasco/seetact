# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""What a paired screen shows: the world map or the polar picture (ADR 0041, amended)

Revision ID: 0043
Revises: 0042
Create Date: 2026-12-09
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0043"
down_revision: str | None = "0042"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("display", schema=None) as batch_op:
        batch_op.add_column(
            sa.Column("picture", sa.String(length=16), nullable=False, server_default="map")
        )


def downgrade() -> None:
    with op.batch_alter_table("display", schema=None) as batch_op:
        batch_op.drop_column("picture")
