# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The regulatory workflow's tables (module compliance, ADR 0073)

Revision ID: 0071
Revises: 0070
Create Date: 2026-12-16
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0071"
down_revision: str | None = "0070"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "compliance_case",
        sa.Column("case_id", sa.String(length=36), nullable=False),
        sa.Column("site_id", sa.String(length=36), nullable=False),
        sa.Column("significant", sa.Boolean(), nullable=False),
        sa.Column("clock_from", sa.DateTime(timezone=True), nullable=True),
        sa.Column("clock_basis", sa.String(length=16), nullable=True),
        sa.Column("marked_by", sa.String(length=36), nullable=True),
        sa.Column("marked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.ForeignKeyConstraint(
            ["site_id"], ["site.id"], name=op.f("fk_compliance_case_site_id_site")
        ),
        sa.PrimaryKeyConstraint("case_id", name=op.f("pk_compliance_case")),
    )
    with op.batch_alter_table("compliance_case", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_compliance_case_site_id"), ["site_id"], unique=False)

    op.create_table(
        "compliance_draft",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("case_id", sa.String(length=36), nullable=False),
        sa.Column("site_id", sa.String(length=36), nullable=False),
        sa.Column("kind", sa.String(length=20), nullable=False),
        sa.Column("fields", sa.JSON(), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("updated_by", sa.String(length=36), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("submitted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("submitted_by", sa.String(length=36), nullable=True),
        sa.ForeignKeyConstraint(
            ["site_id"], ["site.id"], name=op.f("fk_compliance_draft_site_id_site")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_compliance_draft")),
        sa.UniqueConstraint("case_id", "kind", name=op.f("uq_compliance_draft_case_id")),
    )
    with op.batch_alter_table("compliance_draft", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_compliance_draft_case_id"), ["case_id"], unique=False)
        batch_op.create_index(batch_op.f("ix_compliance_draft_site_id"), ["site_id"], unique=False)

    op.create_table(
        "compliance_reminder",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("case_id", sa.String(length=36), nullable=False),
        sa.Column("site_id", sa.String(length=36), nullable=False),
        sa.Column("key", sa.String(length=40), nullable=False),
        sa.Column("sent_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["site_id"], ["site.id"], name=op.f("fk_compliance_reminder_site_id_site")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_compliance_reminder")),
        sa.UniqueConstraint("case_id", "key", name=op.f("uq_compliance_reminder_case_id")),
    )
    with op.batch_alter_table("compliance_reminder", schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f("ix_compliance_reminder_case_id"), ["case_id"], unique=False
        )
        batch_op.create_index(
            batch_op.f("ix_compliance_reminder_site_id"), ["site_id"], unique=False
        )

    op.create_table(
        "compliance_site",
        sa.Column("site_id", sa.String(length=36), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("country", sa.String(length=2), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_by", sa.String(length=36), nullable=False),
        sa.ForeignKeyConstraint(
            ["site_id"], ["site.id"], name=op.f("fk_compliance_site_site_id_site")
        ),
        sa.PrimaryKeyConstraint("site_id", name=op.f("pk_compliance_site")),
    )


def downgrade() -> None:
    op.drop_table("compliance_site")
    with op.batch_alter_table("compliance_reminder", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_compliance_reminder_site_id"))
        batch_op.drop_index(batch_op.f("ix_compliance_reminder_case_id"))

    op.drop_table("compliance_reminder")
    with op.batch_alter_table("compliance_draft", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_compliance_draft_site_id"))
        batch_op.drop_index(batch_op.f("ix_compliance_draft_case_id"))

    op.drop_table("compliance_draft")
    with op.batch_alter_table("compliance_case", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_compliance_case_site_id"))

    op.drop_table("compliance_case")
