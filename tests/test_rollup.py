"""Ingest completeness in the evidence chain: hourly rollups (ADR 0012) and source lifecycle."""

from __future__ import annotations

import itertools
import json
from collections.abc import Callable
from datetime import timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import text
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.ingest.rollup import ROLLUP_GRACE, WINDOW

from .conftest import login
from .helpers import run_sql
from .ingest_support import T0, _process, call, ev, runtime_of

HOUR0 = T0.replace(minute=0, second=0, microsecond=0)


def _rollups(settings: Settings) -> list[dict[str, Any]]:
    rows = run_sql(
        settings,
        text("SELECT details FROM audit_entry WHERE action = 'ingest.rollup' ORDER BY seq"),
    )
    return [d if isinstance(d, dict) else json.loads(d) for (d,) in rows]


def _roll(client: TestClient, now: Any) -> None:
    rt = runtime_of(client)

    async def go() -> None:
        await rt.rollup.run_once(now)

    call(client, go)


def _verify(client: TestClient) -> dict[str, Any]:
    """Verify as of a day after the test's events: with the wall clock, they fall out of
    the event retention once T0 is more than ``events_days`` old."""
    rt = runtime_of(client)

    async def go() -> dict[str, Any]:
        return await rt.rollup.verify(now=HOUR0 + timedelta(days=1))

    result: dict[str, Any] = call(client, go)
    return result


def test_one_rollup_per_window_with_counts_and_digest(ingest_client: TestClient) -> None:
    rt = runtime_of(ingest_client)
    _process(
        ingest_client, [ev(actor="203.0.113.1"), ev(actor="203.0.113.1")], T0
    )  # 1 row, count 2
    _process(ingest_client, [ev(actor="203.0.113.2")], T0 + timedelta(minutes=5))
    _roll(ingest_client, HOUR0 + WINDOW + ROLLUP_GRACE + timedelta(seconds=1))
    rollups = _rollups(rt.settings)
    assert len(rollups) == 1
    (r,) = rollups
    assert r["window_start"].startswith(HOUR0.strftime("%Y-%m-%dT%H:00"))
    assert r["rows"] == 2
    assert len(r["rows_digest"]) == 64
    assert r["sources"]["echo"] == {
        "accepted": 2,
        "deduplicated": 1,
        "aggregated": 0,
        "rejected": 0,
    }
    assert _verify(ingest_client)["ok"] is True


def test_rollups_are_contiguous_and_cover_quiet_hours(ingest_client: TestClient) -> None:
    rt = runtime_of(ingest_client)
    _process(ingest_client, [ev()], T0)
    _roll(ingest_client, HOUR0 + 3 * WINDOW + ROLLUP_GRACE)
    rollups = _rollups(rt.settings)
    assert len(rollups) == 3  # the quiet hours are recorded too: silence is evidence
    for prev, nxt in itertools.pairwise(rollups):
        assert prev["window_end"] == nxt["window_start"]
    assert [r["rows"] for r in rollups] == [1, 0, 0]


def test_volume_is_constant_under_flood(ingest_client: TestClient) -> None:
    rt = runtime_of(ingest_client)
    _process(ingest_client, [ev(actor=f"203.0.113.{i % 250}") for i in range(500)], T0)
    _roll(ingest_client, HOUR0 + WINDOW + ROLLUP_GRACE)
    assert len(_rollups(rt.settings)) == 1


def test_open_window_is_not_rolled_up(ingest_client: TestClient) -> None:
    _process(ingest_client, [ev()], T0)
    _roll(ingest_client, HOUR0 + WINDOW + ROLLUP_GRACE - timedelta(seconds=1))
    assert _rollups(runtime_of(ingest_client).settings) == []


def test_deleted_event_row_is_detected(ingest_client: TestClient) -> None:
    rt = runtime_of(ingest_client)
    _process(ingest_client, [ev(actor="203.0.113.1"), ev(actor="203.0.113.2")], T0)
    _roll(ingest_client, HOUR0 + WINDOW + ROLLUP_GRACE)
    run_sql(rt.settings, text("DELETE FROM event WHERE actor = '203.0.113.2'"))
    result = _verify(ingest_client)
    assert result["ok"] is False
    assert result["sites"][0]["mismatched_windows"][0]["window_start"].startswith(
        HOUR0.strftime("%Y-%m-%dT%H")
    )


def test_forged_event_row_is_detected(ingest_client: TestClient) -> None:
    rt = runtime_of(ingest_client)
    _process(ingest_client, [ev(actor="203.0.113.1")], T0)
    _roll(ingest_client, HOUR0 + WINDOW + ROLLUP_GRACE)
    run_sql(
        rt.settings,
        text(
            "INSERT INTO event (id, site_id, source_id, observed_at, received_at, last_seen_at, "
            "count, aggregated, category, type, severity, actor, actor_internal, target, "
            "attributes, dedup_key, config_version) "
            "SELECT 'forged-0000', site_id, source_id, observed_at, received_at, last_seen_at, "
            "1, aggregated, category, type, severity, '203.0.113.99', actor_internal, target, "
            "attributes, 'x', config_version FROM event"
        ),
    )
    assert _verify(ingest_client)["ok"] is False


def test_tampered_count_is_detected_by_totals(ingest_client: TestClient) -> None:
    rt = runtime_of(ingest_client)
    _process(ingest_client, [ev(), ev()], T0)
    _roll(ingest_client, HOUR0 + WINDOW + ROLLUP_GRACE)
    run_sql(rt.settings, text("UPDATE event SET count = 1"))
    result = _verify(ingest_client)
    assert result["ok"] is False
    assert result["sites"][0]["totals_ok"] is False


def test_counters_survive_a_restart(ingest_settings: Callable[..., Settings]) -> None:
    settings = ingest_settings()
    with TestClient(create_app(settings)) as c:
        _process(c, [ev()], T0)
    with TestClient(create_app(settings)) as c2:  # same DB, new process
        _roll(c2, HOUR0 + WINDOW + ROLLUP_GRACE)
        (r,) = _rollups(settings)
        assert r["sources"]["echo"]["accepted"] == 1


# --- source lifecycle ----------------------------------------------------------------


def test_removed_source_is_retired_and_keeps_history(
    make_settings: Callable[..., Settings], secret_file: Path
) -> None:
    echo = {"name": "echo", "plugin": "echo", "secret_file": secret_file}
    other = {"name": "other", "plugin": "echo", "secret_file": secret_file}
    first = make_settings(sources=[echo, other])
    with TestClient(create_app(first)) as c:
        _process(c, [ev()], T0, source="other")
    second = make_settings(sources=[echo])  # "other" removed (or renamed)
    with TestClient(create_app(second)) as c2:
        statuses = dict(
            run_sql(second, text("SELECT config_ref, status FROM source WHERE origin <> 'core'"))
        )
        assert statuses == {"echo": "pending", "other": "retired"}  # ADR 0020
        assert len(run_sql(second, text("SELECT id FROM event"))) == 1  # history kept
        resp = c2.post("/ingest/other", content=b"{}", headers={"Authorization": "Bearer x" * 1})
        assert resp.status_code == 401  # a retired source accepts nothing
    actions = [r[0] for r in run_sql(second, text("SELECT action FROM audit_entry ORDER BY seq"))]
    assert actions.count("source.added") == 2
    assert "source.retired" in actions
    with TestClient(create_app(first)):  # back in the config: restored, same row
        statuses = dict(run_sql(first, text("SELECT config_ref, status FROM source")))
        assert statuses["other"] == "pending"
    actions = [r[0] for r in run_sql(first, text("SELECT action FROM audit_entry"))]
    assert "source.restored" in actions


def test_verify_endpoint_reports_ingest_tampering(ingest_client: TestClient) -> None:
    rt = runtime_of(ingest_client)
    _process(ingest_client, [ev()], T0)
    _roll(ingest_client, HOUR0 + WINDOW + ROLLUP_GRACE)
    login(ingest_client)
    body = ingest_client.get("/api/v1/evidence/verify").json()
    assert body["ok"] is True
    assert body["ingest"]["ok"] is True
    run_sql(rt.settings, text("DELETE FROM event"))
    body = ingest_client.get("/api/v1/evidence/verify").json()
    assert body["ok"] is False
    assert all(c["ok"] for c in body["chains"])  # the chain itself is intact
