# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""seetact's own warnings and errors, kept for Audit → System log (ADR 0067).

``SystemLogHandler`` sits on the root logger beside stdout and takes records at WARNING
and above. It renders them with the stdout JSON formatter (secrets already redacted),
redacts IP addresses, caps sizes and aggregates identical records; ``flush`` writes what
it holds every few seconds. It never writes to the database from the logging call itself,
and its own failures go to stdout only.
"""

from __future__ import annotations

import json
import logging
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from teufelsberg.db.models import SystemLogEntry
from teufelsberg.logging import json_formatter
from teufelsberg.plugins.api import redact_ips

LOGGER = "teufelsberg.system_log"
MAX_TEXT = 300
MAX_FIELDS = 20
MAX_KEY = 40
MAX_KEYS = 1000  # distinct records in one batch; beyond, they are counted
OVERFLOW = "system_log_overflow"
_STANDARD = {"event", "level", "logger", "timestamp", "exception", "site"}

_out = logging.getLogger(LOGGER)


def _text(value: Any, limit: int = MAX_TEXT) -> str:
    text = value if isinstance(value, str) else json.dumps(value, default=str)
    text = redact_ips(text)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _value(value: Any) -> Any:
    if isinstance(value, bool | int | float) or value is None:
        return value
    return _text(value)


def _exception(text: str) -> str:
    """Of a traceback only its last line: the type and the message."""
    lines = [line for line in text.strip().splitlines() if line.strip()]
    return _text(lines[-1] if lines else "")


@dataclass
class Pending:
    site: str | None
    level: str
    logger: str
    event: str
    first_at: datetime
    last_at: datetime
    fields: dict[str, Any]
    count: int = 1


class SystemLogHandler(logging.Handler):
    """Collects records between flushes; thread-safe, never blocks on the database."""

    def __init__(self) -> None:
        super().__init__(logging.WARNING)
        self.setFormatter(json_formatter())
        self._guard = threading.Lock()
        self.pending: dict[tuple[str | None, str, str, str], Pending] = {}
        self.overflow = 0
        self.overflow_since: datetime | None = None

    def emit(self, record: logging.LogRecord) -> None:
        if record.name == LOGGER:
            return  # never log about logging into the log
        try:
            entry = self.parse(self.format(record), record)
        except Exception:  # a record that cannot be read must not break the caller
            return
        key = (entry.site, entry.level, entry.logger, entry.event)
        with self._guard:
            held = self.pending.get(key)
            if held is not None:
                held.count += 1
                held.last_at = entry.last_at
                held.fields = entry.fields
            elif len(self.pending) < MAX_KEYS:
                self.pending[key] = entry
            else:
                self.overflow += 1
                self.overflow_since = self.overflow_since or entry.first_at

    @staticmethod
    def parse(text: str, record: logging.LogRecord) -> Pending:
        data: dict[str, Any] = json.loads(text)
        try:
            at = datetime.fromisoformat(str(data.get("timestamp")).replace("Z", "+00:00"))
        except ValueError:
            at = datetime.now(UTC)
        fields: dict[str, Any] = {}
        for key in sorted(k for k in data if k not in _STANDARD)[:MAX_FIELDS]:
            fields[key[:MAX_KEY]] = _value(data[key])
        if data.get("exception"):
            fields["exception"] = _exception(str(data["exception"]))
        site = data.get("site")
        return Pending(
            site=_text(site, 100) if isinstance(site, str) else None,
            level=str(data.get("level") or record.levelname).lower()[:10],
            logger=_text(data.get("logger") or record.name, 100),
            event=_text(data.get("event") or "", 200),
            first_at=at,
            last_at=at,
            fields=fields,
        )

    def take(self) -> tuple[list[Pending], int, datetime | None]:
        with self._guard:
            held, self.pending = list(self.pending.values()), {}
            dropped, since = self.overflow, self.overflow_since
            self.overflow, self.overflow_since = 0, None
        return held, dropped, since


@dataclass
class SystemLog:
    """The handler and the writer of its batches."""

    sessionmaker: async_sessionmaker[AsyncSession]
    site_ids: Callable[[], dict[str, str]]  # site name -> id, read at each flush
    handler: SystemLogHandler = field(default_factory=SystemLogHandler)

    def install(self) -> None:
        root = logging.getLogger()
        if self.handler not in root.handlers:
            root.addHandler(self.handler)

    def remove(self) -> None:
        logging.getLogger().removeHandler(self.handler)

    async def flush(self) -> int:
        """Write what the handler holds; the rows written."""
        held, dropped, since = self.handler.take()
        site_ids = self.site_ids()
        rows = [
            SystemLogEntry(
                site_id=site_ids.get(p.site) if p.site else None,
                first_at=p.first_at,
                last_at=p.last_at,
                level=p.level,
                logger=p.logger,
                event=p.event,
                count=p.count,
                # a site name seetact does not know stays readable in the fields
                fields=p.fields
                if p.site in site_ids or p.site is None
                else p.fields | {"site": p.site},
            )
            for p in held
        ]
        if dropped:
            now = datetime.now(UTC)
            rows.append(
                SystemLogEntry(
                    site_id=None,
                    first_at=since or now,
                    last_at=now,
                    level="warning",
                    logger=LOGGER,
                    event=OVERFLOW,
                    count=dropped,
                    fields={"distinct_records_kept": MAX_KEYS},
                )
            )
        if not rows:
            return 0
        try:
            async with self.sessionmaker.begin() as s:
                s.add_all(rows)
        except Exception as exc:  # stdout still has every record
            _out.error("system_log_not_written", extra={"error": type(exc).__name__})
            return 0
        return len(rows)
