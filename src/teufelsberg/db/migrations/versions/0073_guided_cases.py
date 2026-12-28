# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""What the guided case page records (ADR 0075), and an index for a case's history

Revision ID: 0073
Revises: 0072
Create Date: 2026-12-23
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0073"
down_revision: str | None = "0072"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("incident_case") as batch_op:
        batch_op.add_column(sa.Column("containment", sa.String(length=8), nullable=True))
        batch_op.add_column(sa.Column("expected", sa.String(length=8), nullable=True))
        batch_op.add_column(sa.Column("assessed", sa.JSON(), nullable=True))
    # an index alone: the table is append-only and is never rewritten
    op.create_index(op.f("ix_audit_entry_subject"), "audit_entry", ["subject"])


def downgrade() -> None:
    op.drop_index(op.f("ix_audit_entry_subject"), table_name="audit_entry")
    with op.batch_alter_table("incident_case") as batch_op:
        batch_op.drop_column("assessed")
        batch_op.drop_column("expected")
        batch_op.drop_column("containment")
