# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""CSAF provider keys: pinned or proposed (a new key waiting for a person)

Revision ID: 0022
Revises: 0021
Create Date: 2026-11-26
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0022"
down_revision: str | None = "0021"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("csaf_provider_key", schema=None) as batch_op:
        batch_op.add_column(
            sa.Column("status", sa.String(length=10), nullable=False, server_default="pinned")
        )


def downgrade() -> None:
    op.execute("DELETE FROM csaf_provider_key WHERE status <> 'pinned'")
    with op.batch_alter_table("csaf_provider_key", schema=None) as batch_op:
        batch_op.drop_column("status")
