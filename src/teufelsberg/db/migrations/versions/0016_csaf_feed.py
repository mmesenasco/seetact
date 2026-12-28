# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""CSAF feed: advisories, read cursors, matches, inventory baseline

Revision ID: 0016
Revises: 0015
Create Date: 2026-11-25
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0016"
down_revision: str | None = "0015"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "csaf_advisory",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("site_id", sa.String(length=36), nullable=False),
        sa.Column("source_id", sa.String(length=36), nullable=False),
        sa.Column("provider", sa.String(length=100), nullable=False),
        sa.Column("tracking_id", sa.String(length=200), nullable=False),
        sa.Column("revision", sa.String(length=100), nullable=False),
        sa.Column("title", sa.String(length=300), nullable=False),
        sa.Column("url", sa.String(length=2048), nullable=False),
        sa.Column("cvss", sa.Float(), nullable=True),
        sa.Column("cves", sa.JSON(), nullable=False),
        sa.Column("products", sa.JSON(), nullable=False),
        sa.Column("ot", sa.Boolean(), nullable=False),
        sa.Column("released_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("fetched_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["site_id"], ["site.id"], name=op.f("fk_csaf_advisory_site_id_site")
        ),
        sa.ForeignKeyConstraint(
            ["source_id"], ["source.id"], name=op.f("fk_csaf_advisory_source_id_source")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_csaf_advisory")),
        sa.UniqueConstraint("source_id", "tracking_id", name=op.f("uq_csaf_advisory_source_id")),
    )
    with op.batch_alter_table("csaf_advisory", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_csaf_advisory_site_id"), ["site_id"], unique=False)

    op.create_table(
        "csaf_cursor",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("site_id", sa.String(length=36), nullable=False),
        sa.Column("source_id", sa.String(length=36), nullable=False),
        sa.Column("provider", sa.String(length=100), nullable=False),
        sa.Column("last_change", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["site_id"], ["site.id"], name=op.f("fk_csaf_cursor_site_id_site")),
        sa.ForeignKeyConstraint(
            ["source_id"], ["source.id"], name=op.f("fk_csaf_cursor_source_id_source")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_csaf_cursor")),
        sa.UniqueConstraint("source_id", "provider", name=op.f("uq_csaf_cursor_source_id")),
    )
    op.create_table(
        "csaf_match",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("site_id", sa.String(length=36), nullable=False),
        sa.Column("inventory_item_id", sa.String(length=36), nullable=False),
        sa.Column("tracking_id", sa.String(length=200), nullable=False),
        sa.Column("revision", sa.String(length=100), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("baseline", sa.Boolean(), nullable=False),
        sa.Column("version_certain", sa.Boolean(), nullable=False),
        sa.ForeignKeyConstraint(
            ["inventory_item_id"],
            ["inventory_item.id"],
            name=op.f("fk_csaf_match_inventory_item_id_inventory_item"),
        ),
        sa.ForeignKeyConstraint(["site_id"], ["site.id"], name=op.f("fk_csaf_match_site_id_site")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_csaf_match")),
        sa.UniqueConstraint(
            "inventory_item_id", "tracking_id", name=op.f("uq_csaf_match_inventory_item_id")
        ),
    )
    with op.batch_alter_table("inventory_item", schema=None) as batch_op:
        batch_op.add_column(
            sa.Column("csaf_evaluated_at", sa.DateTime(timezone=True), nullable=True)
        )


def downgrade() -> None:
    with op.batch_alter_table("inventory_item", schema=None) as batch_op:
        batch_op.drop_column("csaf_evaluated_at")

    op.drop_table("csaf_match")
    op.drop_table("csaf_cursor")
    with op.batch_alter_table("csaf_advisory", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_csaf_advisory_site_id"))

    op.drop_table("csaf_advisory")
