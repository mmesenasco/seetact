# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Product identifiers, part 2 (ADR 0051): PURLs on products, the basis of a CSAF match

Revision ID: 0038
Revises: 0037
Create Date: 2026-12-07
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0038"
down_revision: str | None = "0037"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("inventory_item", schema=None) as batch_op:
        batch_op.add_column(sa.Column("purls", sa.JSON(), server_default="[]", nullable=False))
    with op.batch_alter_table("csaf_match", schema=None) as batch_op:
        batch_op.add_column(
            sa.Column("basis", sa.String(length=10), server_default="name", nullable=False)
        )


def downgrade() -> None:
    with op.batch_alter_table("csaf_match", schema=None) as batch_op:
        batch_op.drop_column("basis")
    with op.batch_alter_table("inventory_item", schema=None) as batch_op:
        batch_op.drop_column("purls")
