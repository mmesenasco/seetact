# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Action proposals of the AI role response (ADR 0072)

Revision ID: 0062
Revises: 0061
Create Date: 2026-12-14
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0062"
down_revision: str | None = "0061"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "action_proposal",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("case_id", sa.String(length=36), nullable=False),
        sa.Column("site_id", sa.String(length=36), nullable=False),
        sa.Column("response_id", sa.String(length=36), nullable=False),
        sa.Column("episode", sa.String(length=64), nullable=False),
        sa.Column("action", sa.String(length=32), nullable=False),
        sa.Column("target_alias", sa.String(length=32), nullable=True),
        sa.Column("target_ref", sa.String(length=80), nullable=True),
        sa.Column("reason", sa.String(length=400), nullable=False),
        sa.Column("guide_step", sa.String(length=400), nullable=True),
        sa.Column("state", sa.String(length=12), nullable=False),
        sa.Column("refused", sa.String(length=32), nullable=True),
        sa.Column("executable", sa.Boolean(), nullable=False),
        sa.Column("decided_by", sa.String(length=36), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("decision_reason", sa.String(length=500), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["case_id"], ["incident_case.id"], name=op.f("fk_action_proposal_case_id_incident_case")
        ),
        sa.ForeignKeyConstraint(
            ["site_id"], ["site.id"], name=op.f("fk_action_proposal_site_id_site")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_action_proposal")),
    )
    with op.batch_alter_table("action_proposal", schema=None) as batch_op:
        batch_op.create_index("ix_action_proposal_case", ["case_id", "created_at"], unique=False)
        batch_op.create_index(batch_op.f("ix_action_proposal_site_id"), ["site_id"], unique=False)
        batch_op.create_index(batch_op.f("ix_action_proposal_state"), ["state"], unique=False)


def downgrade() -> None:
    with op.batch_alter_table("action_proposal", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_action_proposal_state"))
        batch_op.drop_index(batch_op.f("ix_action_proposal_site_id"))
        batch_op.drop_index("ix_action_proposal_case")

    op.drop_table("action_proposal")
