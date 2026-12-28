# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Scoped exceptions for known actors (ADR 0038)

Revision ID: 0023
Revises: 0022
Create Date: 2026-11-26
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0023"
down_revision: str | None = "0022"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "scoped_exception",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("site_id", sa.String(length=36), nullable=False),
        sa.Column("source_id", sa.String(length=36), nullable=False),
        sa.Column("actor", sa.String(length=64), nullable=False),
        sa.Column("types", sa.JSON(), nullable=False),
        sa.Column("target", sa.String(length=255), nullable=True),
        sa.Column("reason", sa.String(length=500), nullable=False),
        sa.Column("created_by", sa.String(length=36), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("renewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("match_count", sa.Integer(), nullable=False),
        sa.Column("last_matched_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["site_id"], ["site.id"], name=op.f("fk_scoped_exception_site_id_site")
        ),
        sa.ForeignKeyConstraint(
            ["source_id"], ["source.id"], name=op.f("fk_scoped_exception_source_id_source")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_scoped_exception")),
    )
    with op.batch_alter_table("scoped_exception", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_scoped_exception_site_id"), ["site_id"], unique=False)
        batch_op.create_index(
            batch_op.f("ix_scoped_exception_expires_at"), ["expires_at"], unique=False
        )
    with op.batch_alter_table("event", schema=None) as batch_op:
        batch_op.add_column(sa.Column("expected_by", sa.String(length=36), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("event", schema=None) as batch_op:
        batch_op.drop_column("expected_by")
    with op.batch_alter_table("scoped_exception", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_scoped_exception_expires_at"))
        batch_op.drop_index(batch_op.f("ix_scoped_exception_site_id"))
    op.drop_table("scoped_exception")
