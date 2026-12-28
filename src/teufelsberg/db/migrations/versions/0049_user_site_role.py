# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Roles per site (ADR 0062)

A person has a role on all sites (``user.role``, now nullable) and may have one role per
named site (``user_site_role``). Existing people keep their role on all sites.

Revision ID: 0049
Revises: 0048
Create Date: 2026-12-10
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0049"
down_revision: str | None = "0048"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "user_site_role",
        sa.Column("user_id", sa.String(length=36), nullable=False),
        sa.Column("site_id", sa.String(length=36), nullable=False),
        sa.Column("role", sa.String(length=20), nullable=False),
        sa.ForeignKeyConstraint(["site_id"], ["site.id"]),
        sa.ForeignKeyConstraint(["user_id"], ["user.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("user_id", "site_id"),
    )
    with op.batch_alter_table("user", schema=None) as batch_op:
        batch_op.alter_column("role", existing_type=sa.String(length=20), nullable=True)


def downgrade() -> None:
    # a person with roles on named sites only cannot be expressed before: they are disabled
    # rather than given a role on all sites
    bind = op.get_bind()
    user = sa.table("user", sa.column("role", sa.String()), sa.column("disabled", sa.Boolean()))
    bind.execute(sa.update(user).where(user.c.role.is_(None)).values(role="viewer", disabled=True))
    with op.batch_alter_table("user", schema=None) as batch_op:
        batch_op.alter_column("role", existing_type=sa.String(length=20), nullable=False)
    op.drop_table("user_site_role")
