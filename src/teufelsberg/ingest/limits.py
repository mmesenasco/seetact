# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Per-source sliding-window counters (single active instance, ADR 0004).

Kept in memory on purpose: a restart can at most let one extra burst through,
which then goes through dedup and aggregation anyway. Login rate limiting,
which is security-critical, is persisted instead (ADR 0011).
"""

from __future__ import annotations

from collections import deque
from datetime import datetime, timedelta

WINDOW = timedelta(seconds=60)


class SlidingWindow:
    def __init__(self, limit_per_min: int) -> None:
        self.limit = limit_per_min
        self._times: deque[datetime] = deque()

    def _trim(self, now: datetime) -> None:
        while self._times and now - self._times[0] >= WINDOW:
            self._times.popleft()

    def count(self, now: datetime) -> int:
        self._trim(now)
        return len(self._times)

    def hit(self, now: datetime) -> bool:
        """Record one occurrence; True if it is within the limit."""
        self._trim(now)
        self._times.append(now)
        return len(self._times) <= self.limit
