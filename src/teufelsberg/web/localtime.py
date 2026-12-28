# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Times as a person reads them: in the site's time zone.

Everything stored, every API answer, export, evidence entry and log stays UTC, and so does
the time base of the level and of correlation (``received_at``). Only what a page shows is
converted here. The zone is the one of the site the request is about, set once per request
(``app.guard``); without a site time zone it is UTC, and the pages say so.
"""

from __future__ import annotations

from contextvars import ContextVar, Token
from datetime import UTC, datetime, tzinfo
from typing import TYPE_CHECKING
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

if TYPE_CHECKING:
    from teufelsberg.runtime import Runtime

_ZONE: ContextVar[tzinfo] = ContextVar("seetact_site_zone", default=UTC)


def site_zone(runtime: Runtime, site: str | None) -> tzinfo:
    """The time zone of ``site`` (the first site when None or unknown); UTC without one."""
    names = sorted(runtime.site_ids)
    if not names:
        return UTC
    chosen = site if site in runtime.site_ids else names[0]
    name = runtime.settings_store.profile(chosen).timezone
    if not name:
        return UTC
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError):
        return UTC


def use(zone: tzinfo) -> Token[tzinfo]:
    return _ZONE.set(zone)


def reset(token: Token[tzinfo]) -> None:
    _ZONE.reset(token)


def zone() -> tzinfo:
    return _ZONE.get()


def local(at: datetime) -> datetime:
    """``at`` in the site's zone; a naive time is UTC, as everything stored is."""
    if at.tzinfo is None:
        at = at.replace(tzinfo=UTC)
    return at.astimezone(_ZONE.get())


def abbreviation(at: datetime | None = None) -> str:
    """The zone's short name at ``at`` (now by default): CET, CEST, UTC. A zone with no
    abbreviation shows its offset from UTC (UTC+03)."""
    name = local(at or datetime.now(UTC)).tzname() or "UTC"
    if name[:1] in "+-":
        return f"UTC{name}"
    return name


def stamp(at: datetime) -> str:
    """Date, time and zone: 2026-12-08 17:19 CET."""
    return f"{local(at):%Y-%m-%d %H:%M} {abbreviation(at)}"


def utc_stamp(at: datetime) -> str:
    """The same moment in UTC, for a tooltip: 2026-12-08 16:19 UTC."""
    if at.tzinfo is None:
        at = at.replace(tzinfo=UTC)
    return f"{at.astimezone(UTC):%Y-%m-%d %H:%M} UTC"


def stamp_iso(value: str | datetime | None) -> str:
    """``stamp`` for an ISO 8601 string as the API gives it (Jinja filter ``stamp``)."""
    if not value:
        return ""
    at = value if isinstance(value, datetime) else datetime.fromisoformat(str(value))
    return stamp(at)


def utc_iso(value: str | datetime | None) -> str:
    """``utc_stamp`` for an ISO 8601 string (Jinja filter ``utc``)."""
    if not value:
        return ""
    at = value if isinstance(value, datetime) else datetime.fromisoformat(str(value))
    return utc_stamp(at)
