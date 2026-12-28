# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""How a case ended, from a closed list (ADR 0075)

A case that ended before has no outcome: its reason, in words, stays as it was.

Revision ID: 0072
Revises: 0071
Create Date: 2026-12-23
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0072"
down_revision: str | None = "0071"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("incident_case") as batch_op:
        batch_op.add_column(sa.Column("outcome", sa.String(length=24), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("incident_case") as batch_op:
        batch_op.drop_column("outcome")
