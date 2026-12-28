# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Who declared a device: the configuration file or a person (ADR 0053)

Revision ID: 0042
Revises: 0041
Create Date: 2026-12-08
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0042"
down_revision: str | None = "0041"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("asset", schema=None) as batch_op:
        batch_op.add_column(sa.Column("declared_by", sa.String(length=10), nullable=True))
    # devices declared before this revision were all declared by a person
    op.execute("UPDATE asset SET declared_by = 'person' WHERE declared_at IS NOT NULL")


def downgrade() -> None:
    with op.batch_alter_table("asset", schema=None) as batch_op:
        batch_op.drop_column("declared_by")
