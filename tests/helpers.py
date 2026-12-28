from __future__ import annotations

import asyncio
from typing import Any

from sqlalchemy import Executable

from teufelsberg.config import Settings
from teufelsberg.db.engine import make_engine


def run_sql(
    settings: Settings, stmt: Executable, params: dict[str, Any] | None = None
) -> list[Any]:
    """Run a statement on a separate engine (an operator or attacker with DB access)."""

    async def _go() -> list[Any]:
        engine = make_engine(settings)
        try:
            async with engine.begin() as conn:
                result = await conn.execute(stmt, params or {})
                return list(result.fetchall()) if result.returns_rows else []
        finally:
            await engine.dispose()

    return asyncio.run(_go())
