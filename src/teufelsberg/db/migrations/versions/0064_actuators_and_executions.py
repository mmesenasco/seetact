# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Actuators, their write credentials and the executions of actions (ADR 0072)

Revision ID: 0064
Revises: 0063
Create Date: 2026-12-14
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0064"
down_revision: str | None = "0063"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "actuator",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("site_id", sa.String(length=36), nullable=False),
        sa.Column("name", sa.String(length=63), nullable=False),
        sa.Column("plugin", sa.String(length=100), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("dry_run", sa.Boolean(), nullable=False),
        sa.Column("options", sa.JSON(), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("created_by", sa.String(length=64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["site_id"], ["site.id"], name=op.f("fk_actuator_site_id_site")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_actuator")),
        sa.UniqueConstraint("name", name=op.f("uq_actuator_name")),
    )
    with op.batch_alter_table("actuator", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_actuator_site_id"), ["site_id"], unique=False)

    op.create_table(
        "actuator_credential",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("actuator_id", sa.String(length=36), nullable=False),
        sa.Column("option", sa.String(length=64), nullable=False),
        sa.Column("nonce", sa.LargeBinary(length=12), nullable=False),
        sa.Column("ciphertext", sa.LargeBinary(), nullable=False),
        sa.Column("changed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("changed_by", sa.String(length=100), nullable=False),
        sa.ForeignKeyConstraint(
            ["actuator_id"],
            ["actuator.id"],
            name=op.f("fk_actuator_credential_actuator_id_actuator"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_actuator_credential")),
        sa.UniqueConstraint(
            "actuator_id", "option", name=op.f("uq_actuator_credential_actuator_id")
        ),
    )
    with op.batch_alter_table("actuator_credential", schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f("ix_actuator_credential_actuator_id"), ["actuator_id"], unique=False
        )

    op.create_table(
        "action_execution",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("site_id", sa.String(length=36), nullable=False),
        sa.Column("case_id", sa.String(length=36), nullable=False),
        sa.Column("proposal_id", sa.String(length=36), nullable=False),
        sa.Column("action", sa.String(length=32), nullable=False),
        sa.Column("scope", sa.String(length=8), nullable=False),
        sa.Column("actuator", sa.String(length=63), nullable=False),
        sa.Column("target_ref", sa.String(length=80), nullable=True),
        sa.Column("duration_s", sa.Integer(), nullable=False),
        sa.Column("dry_run", sa.Boolean(), nullable=False),
        sa.Column("state", sa.String(length=12), nullable=False),
        sa.Column("reason", sa.String(length=40), nullable=True),
        sa.Column("external_ref", sa.String(length=200), nullable=True),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("undo_attempts", sa.Integer(), nullable=False),
        sa.Column("requested_by", sa.String(length=36), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("undo_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("reverted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("reverted_by", sa.String(length=36), nullable=True),
        sa.ForeignKeyConstraint(
            ["case_id"],
            ["incident_case.id"],
            name=op.f("fk_action_execution_case_id_incident_case"),
        ),
        sa.ForeignKeyConstraint(
            ["proposal_id"],
            ["action_proposal.id"],
            name=op.f("fk_action_execution_proposal_id_action_proposal"),
        ),
        sa.ForeignKeyConstraint(
            ["site_id"], ["site.id"], name=op.f("fk_action_execution_site_id_site")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_action_execution")),
        sa.UniqueConstraint("proposal_id", name=op.f("uq_action_execution_proposal_id")),
    )
    with op.batch_alter_table("action_execution", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_action_execution_case_id"), ["case_id"], unique=False)
        batch_op.create_index(batch_op.f("ix_action_execution_site_id"), ["site_id"], unique=False)
        batch_op.create_index("ix_action_execution_state", ["state", "undo_at"], unique=False)


def downgrade() -> None:
    with op.batch_alter_table("action_execution", schema=None) as batch_op:
        batch_op.drop_index("ix_action_execution_state")
        batch_op.drop_index(batch_op.f("ix_action_execution_site_id"))
        batch_op.drop_index(batch_op.f("ix_action_execution_case_id"))

    op.drop_table("action_execution")
    with op.batch_alter_table("actuator_credential", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_actuator_credential_actuator_id"))

    op.drop_table("actuator_credential")
    with op.batch_alter_table("actuator", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_actuator_site_id"))

    op.drop_table("actuator")
