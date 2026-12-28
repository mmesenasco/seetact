# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Single active instance (ADR 0004): file lock for SQLite, advisory lock for PostgreSQL."""

from __future__ import annotations

import fcntl
import os
from pathlib import Path

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

# Arbitrary, stable 63-bit key for pg_try_advisory_lock.
PG_LOCK_KEY = 0x7E0F_E15B_E26A_0001


class InstanceLock:
    def __init__(self, engine: AsyncEngine, data_dir: Path) -> None:
        self._engine = engine
        self._data_dir = data_dir
        self._fd: int | None = None
        self._conn: AsyncConnection | None = None
        self.held = False

    async def acquire(self) -> bool:
        if self._engine.dialect.name == "postgresql":
            conn = await self._engine.connect()
            got = bool(
                await conn.scalar(text("SELECT pg_try_advisory_lock(:k)"), {"k": PG_LOCK_KEY})
            )
            await conn.commit()  # session-level lock survives the transaction
            if got:
                self._conn = conn
            else:
                await conn.close()
            self.held = got
            return got
        self._data_dir.mkdir(parents=True, exist_ok=True)
        fd = os.open(self._data_dir / "teufelsberg.lock", os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            return False
        self._fd = fd
        self.held = True
        return True

    async def release(self) -> None:
        if self._conn is not None:
            await self._conn.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": PG_LOCK_KEY})
            await self._conn.commit()
            await self._conn.close()
            self._conn = None
        if self._fd is not None:
            fcntl.flock(self._fd, fcntl.LOCK_UN)
            os.close(self._fd)
            self._fd = None
        self.held = False
