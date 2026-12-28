"""seetact's own system log (ADR 0067): what is kept, how, who sees it, how long."""

from __future__ import annotations

import logging
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
import structlog
from sqlalchemy import func, select
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.bootstrap import create_user
from teufelsberg.config import Settings
from teufelsberg.db.models import SystemLogEntry
from teufelsberg.logging import configure_logging
from teufelsberg.retention import plan
from teufelsberg.system_log import LOGGER, MAX_KEYS, MAX_TEXT, OVERFLOW, SystemLogHandler

from .conftest import login
from .ingest_support import call, runtime_of

PASSWORD = "a long enough password 1"


@pytest.fixture
def h() -> Iterator[SystemLogHandler]:
    """The handler on the root logger, behind seetact's own logging set-up."""
    root = logging.getLogger()
    saved, level = root.handlers[:], root.level
    configure_logging("INFO")
    handler = SystemLogHandler()
    root.addHandler(handler)
    try:
        yield handler
    finally:
        root.handlers[:] = saved
        root.setLevel(level)


def _log(name: str = "teufelsberg.test") -> Any:
    return structlog.get_logger(name)


# --- the handler ---------------------------------------------------------------------------


def test_addresses_and_secrets_never_reach_the_log(h: SystemLogHandler) -> None:
    _log().warning(
        "source_unreachable",
        url="https://192.0.2.10:8443/api",
        peer="2001:db8::5",
        password="hunter2",
        api_key="abc",
        reason="x" * 1000,
    )
    (entry,), dropped, _since = h.take()
    assert dropped == 0
    text = str(entry.fields)
    assert "192.0.2.10" not in text
    assert "2001:db8::5" not in text
    assert entry.fields["url"] == "https://<ip>:8443/api"
    assert entry.fields["password"] == entry.fields["api_key"] == "[redacted]"
    assert "hunter2" not in text
    assert len(entry.fields["reason"]) == MAX_TEXT


def test_only_warnings_and_errors_are_kept(h: SystemLogHandler) -> None:
    _log().info("started")
    _log().warning("slow_database")
    logging.getLogger("uvicorn.error").warning("stdlib records too")
    logging.getLogger(LOGGER).error("system_log_not_written")  # never about itself
    held, _dropped, _since = h.take()
    assert [e.event for e in held] == ["slow_database", "stdlib records too"]
    assert held[0].level == "warning"
    assert held[1].logger == "uvicorn.error"


def test_an_exception_keeps_its_last_line_only(h: SystemLogHandler) -> None:
    try:
        raise ValueError("bad answer from 198.51.100.7")
    except ValueError:
        _log().exception("ai_triage_failed")
    (entry,), _d, _s = h.take()
    assert entry.fields["exception"] == "ValueError: bad answer from <ip>"
    assert entry.level == "error"


def test_identical_records_are_counted_and_a_flood_is_counted_not_lost(
    h: SystemLogHandler,
) -> None:
    for _ in range(5):
        _log().warning("source_unreachable", site="north")
    _log().warning("source_unreachable", site="south")
    held, dropped, _since = h.take()
    assert sorted((e.site, e.count) for e in held) == [("north", 5), ("south", 1)]
    assert dropped == 0
    for i in range(MAX_KEYS + 7):
        _log().warning(f"distinct_{i}")
    held, dropped, since = h.take()
    assert len(held) == MAX_KEYS
    assert dropped == 7
    assert since is not None
    assert h.take() == ([], 0, None)  # taken once


# --- in seetact ----------------------------------------------------------------------------


@pytest.fixture
def c(two_sites: Settings) -> Iterator[TestClient]:
    with TestClient(create_app(two_sites), client=("198.51.100.5", 1)) as client:
        yield client


def _flush(c: TestClient) -> int:
    log = runtime_of(c).system_log
    assert log is not None
    return call(c, log.flush)  # type: ignore[no-any-return]


def _warn(event: str, **kw: Any) -> None:
    structlog.get_logger("teufelsberg.test").warning(event, **kw)


def _person(c: TestClient, name: str, role: str, site: str | None) -> None:
    rt = runtime_of(c)
    call(c, lambda: create_user(rt.writer, name, PASSWORD, role, False, "test", site=site))


def test_seetact_keeps_its_warnings_and_shows_them_to_admins(c: TestClient) -> None:
    _flush(c)  # whatever start-up reported
    _warn("source_unreachable", site="north", url="https://192.0.2.10/")
    _warn("source_unreachable", site="north", url="https://192.0.2.10/")
    _warn("ai_triage_failed", site="south")
    _warn("instance_disk_low")
    _warn("site_unknown", site="nowhere")
    assert _flush(c) == 4
    assert login(c) == 303
    records = c.get("/api/v1/audit/system").json()["records"]
    north = next(r for r in records if r["event"] == "source_unreachable")
    assert north["site"] == "north"
    assert north["count"] == 2
    assert north["fields"]["url"] == "https://<ip>/"
    unknown = next(r for r in records if r["event"] == "site_unknown")
    assert unknown["site"] is None
    assert unknown["fields"]["site"] == "nowhere"
    only = c.get("/api/v1/audit/system?code=ai_&site=south").json()["records"]
    assert [r["event"] for r in only] == ["ai_triage_failed"]
    assert c.get("/api/v1/audit/system?level=bogus").status_code == 422
    page = c.get("/audit/system").text
    assert "source_unreachable" in page
    assert "2 times since" in page
    assert "192.0.2.10" not in page
    assert 'href="/audit/system"' in page


def test_an_admin_of_one_site_sees_that_site_only(c: TestClient) -> None:
    _flush(c)
    _warn("source_unreachable", site="north")
    _warn("ai_triage_failed", site="south")
    _warn("instance_disk_low")
    _flush(c)
    _person(c, "nora", "admin", "north")
    assert login(c, "nora", PASSWORD) == 303
    events = [r["event"] for r in c.get("/api/v1/audit/system").json()["records"]]
    assert "source_unreachable" in events
    assert "ai_triage_failed" not in events
    assert "instance_disk_low" not in events
    assert c.get("/api/v1/audit/system?site=south").status_code == 404


def test_analysts_do_not_see_it(c: TestClient) -> None:
    _person(c, "ana", "analyst", None)
    assert login(c, "ana", PASSWORD) == 303
    assert c.get("/api/v1/audit/system").status_code == 403
    assert c.get("/audit/system").status_code == 403
    assert 'href="/audit/system"' not in c.get("/audit/ai").text


def test_retention_deletes_old_records(c: TestClient) -> None:
    rt = runtime_of(c)
    now = datetime.now(UTC)

    async def seed() -> None:
        async with rt.sessionmaker.begin() as s:
            for days in (40, 1):
                at = now - timedelta(days=days)
                s.add(
                    SystemLogEntry(
                        first_at=at, last_at=at, level="warning", logger="t", event=f"e{days}"
                    )
                )

    call(c, seed)

    async def planned() -> int:
        async with rt.sessionmaker() as s:
            return (await plan(s, rt.settings_store.retention(), now)).system_log

    assert call(c, planned) >= 1
    report = call(c, lambda: rt.retention.run_once(now))
    assert report.system_log >= 1

    async def left() -> list[str]:
        async with rt.sessionmaker() as s:
            return list((await s.scalars(select(SystemLogEntry.event))).all())

    events = call(c, left)
    assert "e1" in events
    assert "e40" not in events
    assert rt.settings_store.retention().system_log_days == 30


def test_the_overflow_row_says_how_many(c: TestClient) -> None:
    _flush(c)
    for i in range(MAX_KEYS + 3):
        _warn(f"distinct_{i}")
    assert _flush(c) == MAX_KEYS + 1

    async def overflow() -> int:
        async with runtime_of(c).sessionmaker() as s:
            return int(
                await s.scalar(
                    select(func.sum(SystemLogEntry.count)).where(SystemLogEntry.event == OVERFLOW)
                )
                or 0
            )

    assert call(c, overflow) == 3
