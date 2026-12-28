# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Verifications of a case: is the problem still there (ADR 0071, point 5)

Revision ID: 0066
Revises: 0065
Create Date: 2026-12-14
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0066"
down_revision: str | None = "0065"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "case_verification",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("case_id", sa.String(length=36), nullable=False),
        sa.Column("site_id", sa.String(length=36), nullable=False),
        sa.Column("kind", sa.String(length=10), nullable=False),
        sa.Column("execution_id", sa.String(length=36), nullable=True),
        sa.Column("target_ref", sa.String(length=80), nullable=True),
        sa.Column("fix_kind", sa.String(length=24), nullable=True),
        sa.Column("note_id", sa.String(length=36), nullable=True),
        sa.Column("window_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("due_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("state", sa.String(length=10), nullable=False),
        sa.Column("verdict", sa.String(length=16), nullable=True),
        sa.Column("verdict_by", sa.String(length=8), nullable=True),
        sa.Column("checks", sa.JSON(), nullable=False),
        sa.Column("response_task_id", sa.String(length=36), nullable=True),
        sa.Column("created_by", sa.String(length=36), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("done_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["case_id"],
            ["incident_case.id"],
            name=op.f("fk_case_verification_case_id_incident_case"),
        ),
        sa.ForeignKeyConstraint(
            ["site_id"], ["site.id"], name=op.f("fk_case_verification_site_id_site")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_case_verification")),
    )
    with op.batch_alter_table("case_verification", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_case_verification_case_id"), ["case_id"], unique=False)
        batch_op.create_index(batch_op.f("ix_case_verification_site_id"), ["site_id"], unique=False)
        batch_op.create_index("ix_case_verification_state_due", ["state", "due_at"], unique=False)


def downgrade() -> None:
    with op.batch_alter_table("case_verification", schema=None) as batch_op:
        batch_op.drop_index("ix_case_verification_state_due")
        batch_op.drop_index(batch_op.f("ix_case_verification_site_id"))
        batch_op.drop_index(batch_op.f("ix_case_verification_case_id"))

    op.drop_table("case_verification")
