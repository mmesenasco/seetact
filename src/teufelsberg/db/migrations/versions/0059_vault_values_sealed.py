# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Vault values sealed at rest (ADR 0068): which rows hold a sealed value.

Values written in clear before are sealed by seetact at its next start, with the key in
use (``vault.seal_clear_values``); a migration has no key.

Revision ID: 0059
Revises: 0058
Create Date: 2026-12-13
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0059"
down_revision: str | None = "0058"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("personal_data", schema=None) as batch_op:
        batch_op.add_column(
            sa.Column("sealed", sa.Boolean(), server_default=sa.false(), nullable=False)
        )


def downgrade() -> None:
    with op.batch_alter_table("personal_data", schema=None) as batch_op:
        batch_op.drop_column("sealed")
