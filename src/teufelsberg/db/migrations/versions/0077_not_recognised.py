# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""ingest_window.not_recognised, and the programs those syslog lines came from

Revision ID: 0077
Revises: 0076
Create Date: 2026-12-28
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0077"
down_revision: str | None = "0076"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

ID = sa.String(length=36)
WHEN = sa.DateTime(timezone=True)


def upgrade() -> None:
    with op.batch_alter_table("ingest_window") as batch:
        batch.add_column(
            sa.Column("not_recognised", sa.Integer(), nullable=False, server_default="0")
        )
    op.create_table(
        "unread_program",
        sa.Column("source_id", ID, nullable=False),
        sa.Column("window_start", WHEN, nullable=False),
        sa.Column("program", sa.String(length=40), nullable=False),
        sa.Column("lines", sa.Integer(), nullable=False),
        sa.ForeignKeyConstraint(
            ["source_id"], ["source.id"], name=op.f("fk_unread_program_source_id_source")
        ),
        sa.PrimaryKeyConstraint(
            "source_id", "window_start", "program", name=op.f("pk_unread_program")
        ),
    )


def downgrade() -> None:
    op.drop_table("unread_program")
    with op.batch_alter_table("ingest_window") as batch:
        batch.drop_column("not_recognised")
