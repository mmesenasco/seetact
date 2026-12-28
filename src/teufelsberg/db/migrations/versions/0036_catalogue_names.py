# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Inventory in the GUI: the names catalogues use, and a revision per product

Revision ID: 0036
Revises: 0035
Create Date: 2026-12-06
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0036"
down_revision: str | None = "0035"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "catalogue_name",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("site_id", sa.String(length=36), nullable=False),
        sa.Column("source_id", sa.String(length=36), nullable=False),
        sa.Column("catalogue", sa.String(length=10), nullable=False),
        sa.Column("vendor", sa.String(length=200), nullable=False),
        sa.Column("product", sa.String(length=200), nullable=False),
        sa.Column("entries", sa.Integer(), nullable=False),
        sa.Column("seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["site_id"], ["site.id"], name=op.f("fk_catalogue_name_site_id_site")
        ),
        sa.ForeignKeyConstraint(
            ["source_id"], ["source.id"], name=op.f("fk_catalogue_name_source_id_source")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_catalogue_name")),
        sa.UniqueConstraint(
            "source_id", "vendor", "product", name=op.f("uq_catalogue_name_source_id")
        ),
    )
    with op.batch_alter_table("catalogue_name", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_catalogue_name_site_id"), ["site_id"], unique=False)
    with op.batch_alter_table("inventory_item", schema=None) as batch_op:
        batch_op.add_column(sa.Column("revision", sa.Integer(), server_default="1", nullable=False))


def downgrade() -> None:
    with op.batch_alter_table("inventory_item", schema=None) as batch_op:
        batch_op.drop_column("revision")
    with op.batch_alter_table("catalogue_name", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_catalogue_name_site_id"))
    op.drop_table("catalogue_name")
