# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""CSAF OpenPGP signatures: pinned provider keys and the verified flag (ADR 0036)

Revision ID: 0021
Revises: 0020
Create Date: 2026-11-26
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0021"
down_revision: str | None = "0020"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "csaf_provider_key",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("site_id", sa.String(length=36), nullable=False),
        sa.Column("source_id", sa.String(length=36), nullable=False),
        sa.Column("provider", sa.String(length=100), nullable=False),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["site_id"], ["site.id"], name=op.f("fk_csaf_provider_key_site_id_site")
        ),
        sa.ForeignKeyConstraint(
            ["source_id"], ["source.id"], name=op.f("fk_csaf_provider_key_source_id_source")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_csaf_provider_key")),
        sa.UniqueConstraint(
            "source_id", "provider", "fingerprint", name=op.f("uq_csaf_provider_key_source_id")
        ),
    )
    with op.batch_alter_table("csaf_advisory", schema=None) as batch_op:
        batch_op.add_column(
            sa.Column("signature_verified", sa.Boolean(), nullable=False, server_default=sa.false())
        )


def downgrade() -> None:
    with op.batch_alter_table("csaf_advisory", schema=None) as batch_op:
        batch_op.drop_column("signature_verified")
    op.drop_table("csaf_provider_key")
