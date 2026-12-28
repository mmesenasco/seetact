"""Migrations and bootstrap."""

from __future__ import annotations

from sqlalchemy import inspect
from sqlalchemy.ext.asyncio import AsyncEngine

from teufelsberg.db.migrate import is_at_head

EXPECTED_TABLES = {
    "site",
    "source",
    "event",
    "inventory_item",
    "kev_match",
    "signal",
    "level_change",
    "confidence_change",
    "site_state",
    "audit_entry",
    "chain_head",
    "personal_data",
    "user",
    "session",
    "api_token",
    "login_attempt",
}


async def test_migrations_create_all_v01_tables(engine: AsyncEngine) -> None:
    async with engine.connect() as conn:
        names = await conn.run_sync(lambda c: set(inspect(c).get_table_names()))
    assert names >= EXPECTED_TABLES
    assert await is_at_head(engine)


async def test_evidence_tables_have_chain_columns(engine: AsyncEngine) -> None:
    for table in ("audit_entry", "level_change", "confidence_change"):
        async with engine.connect() as conn:
            cols = await conn.run_sync(
                lambda c, t=table: {col["name"] for col in inspect(c).get_columns(t)}
            )
        assert {"chain_id", "seq", "prev_hash", "row_hash"} <= cols, table
