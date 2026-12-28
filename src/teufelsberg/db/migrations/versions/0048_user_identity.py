# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Roles (ADR 0062): identity becomes a grant per person

Existing people could resolve personal data as admins: they keep it. Existing tokens
with ``admin`` held identity implicitly: they get it listed, so nothing they did before
is refused.

Revision ID: 0048
Revises: 0047
Create Date: 2026-12-10
"""

from __future__ import annotations

import json
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0048"
down_revision: str | None = "0047"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("user", schema=None) as batch_op:
        batch_op.add_column(
            sa.Column("identity", sa.Boolean(), nullable=False, server_default=sa.false())
        )
    bind = op.get_bind()
    user = sa.table("user", sa.column("identity", sa.Boolean()))
    bind.execute(sa.update(user).values(identity=True))
    token = sa.table("api_token", sa.column("id", sa.String()), sa.column("scopes", sa.JSON()))
    for token_id, scopes in bind.execute(sa.select(token.c.id, token.c.scopes)).all():
        listed = json.loads(scopes) if isinstance(scopes, str) else list(scopes or [])
        if "admin" in listed and "identity" not in listed:
            bind.execute(
                sa.update(token)
                .where(token.c.id == token_id)
                .values(scopes=sorted([*listed, "identity"]))
            )


def downgrade() -> None:
    with op.batch_alter_table("user", schema=None) as batch_op:
        batch_op.drop_column("identity")
