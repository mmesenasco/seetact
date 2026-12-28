# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Alembic environment.

The application runs migrations programmatically through
``teufelsberg.db.migrate.upgrade_to_head``, which passes an open connection
from the async engine (``connection.run_sync``). For autogenerate during
development, set ``SEETACT_DATABASE__URL`` (or the old ``TEUFELSBERG_``
name) and run alembic with
``-x dev=1``; the async runner below is used in that case.
"""

from __future__ import annotations

import asyncio
import os

from alembic import context
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import create_async_engine

from teufelsberg.db.models import Base
from teufelsberg.modules import import_models, load_modules

import_models(load_modules())  # a module's tables are in the one migration chain (ADR 0073)

target_metadata = Base.metadata


def _run(connection: Connection) -> None:
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        render_as_batch=connection.dialect.name == "sqlite",
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


async def _run_async() -> None:
    url = os.environ.get("SEETACT_DATABASE__URL") or os.environ["TEUFELSBERG_DATABASE__URL"]
    engine = create_async_engine(url)
    async with engine.connect() as conn:
        await conn.run_sync(_run)
        await conn.commit()
    await engine.dispose()


connection = context.config.attributes.get("connection")
if connection is not None:
    _run(connection)
else:
    asyncio.run(_run_async())
