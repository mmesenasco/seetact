"""The nightly retention run (ADR 0012): purge, erase, truncate; evidence stays valid."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import func, select, text
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import (
    AuditEntry,
    ChainHead,
    EngineInput,
    EngineSnapshot,
    Event,
    LevelChange,
    PersonalData,
)
from teufelsberg.evidence.verify import verify_all
from teufelsberg.ingest.raw import RawStore
from teufelsberg.ingest.rollup import verify_ingest
from teufelsberg.retention import Report, plan
from teufelsberg.self_signals import Signal

from .conftest import csrf_header, login
from .helpers import run_sql
from .ingest_support import _process, call, ev, runtime_of

NOW = datetime.now(UTC).replace(minute=30, second=0, microsecond=0)
OLD = NOW - timedelta(days=3)


@pytest.fixture
def client(ingest_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    with TestClient(create_app(ingest_settings()), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def _ingest(c: TestClient, at: datetime, actor: str, type_: str) -> None:
    _process(c, [ev(actor=actor, type_=type_)], at, raw=b'{"events": []}')


def _roll_up(c: TestClient, now: datetime) -> None:
    rollup = runtime_of(c).rollup
    while call(c, lambda: rollup.run_once(now)):
        pass


def _own(c: TestClient, at: datetime, dedup: str, count: int = 1) -> None:
    """An event seetact makes about itself (ADR 0065): it never comes in from a source."""
    rt = runtime_of(c)
    signal = Signal(
        type="seetact.autonomy.widened",
        at=at,
        site_ids=tuple(rt.site_ids.values()),
        dedup=dedup,
        count=count,
    )

    async def go() -> None:
        async with rt.sessionmaker.begin() as s:
            await rt.self_signals._record(s, signal)

    call(c, go)


def _count(c: TestClient, model: Any, *where: Any) -> int:
    async def go() -> int:
        async with runtime_of(c).sessionmaker() as s:
            return int(await s.scalar(select(func.count()).select_from(model).where(*where)) or 0)

    return int(call(c, go))


def _run(c: TestClient, now: datetime) -> Report:
    job = runtime_of(c).retention
    return call(c, lambda: job.run_once(now))  # type: ignore[no-any-return]


def _verified(c: TestClient, now: datetime, events_days: int) -> tuple[list[Any], dict[str, Any]]:
    sm = runtime_of(c).sessionmaker
    chains = call(c, lambda: verify_all(sm))
    ingest = call(c, lambda: verify_ingest(sm, events_days, now))
    return chains, ingest


def _set(c: TestClient, **values: int) -> None:
    r = c.patch("/api/v1/settings", json={f"retention.{k}": v for k, v in values.items()})
    assert r.status_code == 200, r.text


def _raw_files(c: TestClient) -> list[Path]:
    root = runtime_of(c).ingest.raw.root
    return [p for p in root.rglob("*.json")] if root.exists() else []


def test_old_events_go_recent_ones_stay_and_the_totals_still_add_up(client: TestClient) -> None:
    _ingest(client, OLD, "203.0.113.1", "old-a")
    _ingest(client, OLD + timedelta(minutes=5), "203.0.113.2", "old-b")
    _ingest(client, NOW - timedelta(hours=2), "203.0.113.3", "recent")
    _roll_up(client, NOW)
    assert len(_raw_files(client)) == 3
    _set(client, events_days=1)

    async def preview() -> dict[str, int]:
        rt = runtime_of(client)
        async with rt.sessionmaker() as s:
            return (await plan(s, rt.settings_store.retention(), NOW)).public()

    planned = call(client, preview)
    report = _run(client, NOW)
    assert report.events == planned["events"] == 2
    assert report.occurrences == 2
    assert _count(client, Event) == 1
    assert len(_raw_files(client)) == 1  # the bodies went with their rows
    (purged,) = [e.details for e in call(client, lambda: _audit_rows(client, "retention.purged"))]
    assert purged["events"] == 2
    assert purged["occurrences"] == 2
    chains, ingest = _verified(client, NOW, events_days=1)
    assert all(r.ok for r in chains), chains
    assert ingest["ok"], ingest
    # A longer window later does not make verify look for the purged rows.
    _set(client, events_days=30)
    assert _verified(client, NOW, events_days=30)[1]["ok"]


async def _audit_rows(c: TestClient, action: str) -> list[AuditEntry]:
    async with runtime_of(c).sessionmaker() as s:
        q = select(AuditEntry).where(AuditEntry.action == action).order_by(AuditEntry.seq)
        return list((await s.scalars(q)).all())


def test_the_events_about_seetact_itself_do_not_upset_the_totals(client: TestClient) -> None:
    _ingest(client, OLD, "203.0.113.1", "old")
    _own(client, OLD, "a", count=3)
    _ingest(client, NOW - timedelta(hours=2), "203.0.113.2", "recent")
    _own(client, NOW - timedelta(hours=2), "b")
    _own(client, NOW, "c")  # in the window still open
    _roll_up(client, NOW)
    ingest = _verified(client, NOW, events_days=30)[1]
    assert ingest["ok"], ingest
    (site,) = ingest["sites"]
    assert (site["expected_total"], site["actual_total"], site["own_events"]) == (2, 2, 5)

    # Purged, they are told apart from the others, so the totals still add up.
    _set(client, events_days=1)
    report = _run(client, NOW)
    assert (report.events, report.occurrences) == (2, 4)
    (purged,) = [e.details for e in call(client, lambda: _audit_rows(client, "retention.purged"))]
    assert (purged["occurrences"], purged["own_occurrences"]) == (1, 3)
    (site,) = _verified(client, NOW, events_days=1)[1]["sites"]
    assert site["ok"], site
    assert (site["actual_total"], site["own_events"]) == (1, 2)


def test_a_deleted_event_about_seetact_itself_is_still_detected(client: TestClient) -> None:
    _ingest(client, OLD, "203.0.113.1", "old")
    _own(client, OLD, "a")
    _roll_up(client, NOW)
    assert _verified(client, NOW, events_days=30)[1]["ok"]
    run_sql(runtime_of(client).settings, text("DELETE FROM event WHERE category = 'self'"))
    (site,) = _verified(client, NOW, events_days=30)[1]["sites"]
    assert site["ok"] is False
    assert len(site["mismatched_windows"]) == 1


def test_rows_in_windows_not_yet_rolled_up_are_kept(client: TestClient) -> None:
    _ingest(client, OLD, "203.0.113.1", "old")
    _set(client, events_days=1)
    # the rollup has not reached the window holding the row yet

    async def pin() -> None:
        from teufelsberg.db.models import RollupState

        async with runtime_of(client).sessionmaker.begin() as s:
            for site_id in runtime_of(client).site_ids.values():
                s.add(RollupState(site_id=site_id, next_window_start=OLD - timedelta(hours=1)))

    call(client, pin)
    assert _run(client, NOW).events == 0
    assert _count(client, Event) == 1


def test_raw_bodies_go_earlier_than_their_events(client: TestClient) -> None:
    _ingest(client, OLD, "203.0.113.1", "old")
    _roll_up(client, NOW)
    _set(client, raw_days=1)
    report = _run(client, NOW)
    assert report.raw == 1
    assert report.events == 0
    assert _raw_files(client) == []
    assert _count(client, Event, Event.raw_ref.is_(None)) == 1
    item = client.get("/api/v1/events").json()["items"][0]
    detail = client.get(f"/api/v1/events/{item['id']}").json()
    assert detail["raw"] is False


def test_vault_values_are_erased_and_the_evidence_still_verifies(client: TestClient) -> None:
    _ingest(client, OLD, "203.0.113.9", "old")
    # a failed sign-in puts a username in the vault, referenced from the evidence
    client.cookies.clear()
    login(client, "someone", "wrong password")
    assert _count(client, PersonalData, PersonalData.erased_at.is_(None)) >= 1
    later = NOW + timedelta(days=91)
    report = _run(client, later)
    assert report.personal_data >= 1
    assert _count(client, PersonalData, PersonalData.erased_at.is_(None)) == 0
    assert _count(client, PersonalData, PersonalData.value.is_not(None)) == 0
    assert all(r.ok for r in call(client, lambda: verify_all(runtime_of(client).sessionmaker)))


def test_evidence_is_truncated_as_a_prefix_and_stays_verifiable(client: TestClient) -> None:
    _ingest(client, OLD, "203.0.113.1", "a")
    _ingest(client, OLD + timedelta(hours=1), "203.0.113.2", "b")
    _roll_up(client, NOW)
    sm = runtime_of(client).sessionmaker
    site_id = next(iter(runtime_of(client).site_ids.values()))

    async def head(chain: str) -> int:
        async with sm() as s:
            row = await s.get(ChainHead, chain)
            assert row is not None
            return row.seq

    before = call(client, lambda: head(site_id))
    later = NOW + timedelta(days=800)  # everything is older than the 2-year default
    report = _run(client, later)
    assert report.truncated[site_id] == before
    assert report.evidence > 0
    marks = call(client, lambda: _audit_rows(client, "chain.truncated"))
    mark = next(m for m in marks if m.chain_id == site_id)
    assert mark.details["through_seq"] == before
    assert mark.details["carried"]["rollup_occurrences"] == 2
    results = call(client, lambda: verify_all(sm))
    assert all(r.ok for r in results), results
    site = next(r for r in results if r.chain_id == site_id)
    assert site.truncated_through == before
    ingest = call(client, lambda: verify_ingest(sm, 30, later))
    assert ingest["ok"], ingest
    # A second run later truncates again, past the first mark, and still verifies.
    _ingest(client, NOW, "203.0.113.3", "c")
    _roll_up(client, NOW + timedelta(hours=2))
    report2 = _run(client, later + timedelta(days=800))
    assert report2.truncated[site_id] > before
    assert all(r.ok for r in call(client, lambda: verify_all(sm)))
    assert call(client, lambda: verify_ingest(sm, 30, later + timedelta(days=800)))["ok"]


def test_a_deleted_entry_after_the_truncation_point_is_still_detected(client: TestClient) -> None:
    _ingest(client, OLD, "203.0.113.1", "a")
    _roll_up(client, NOW)
    later = NOW + timedelta(days=800)
    _run(client, later)
    _ingest(client, NOW, "203.0.113.2", "b")
    _roll_up(client, NOW + timedelta(hours=3))
    sm = runtime_of(client).sessionmaker
    site_id = next(iter(runtime_of(client).site_ids.values()))

    async def drop_one() -> None:
        from sqlalchemy import delete

        async with sm.begin() as s:
            seq = await s.scalar(
                select(func.max(AuditEntry.seq)).where(
                    AuditEntry.chain_id == site_id, AuditEntry.action == "ingest.rollup"
                )
            )
            await s.execute(
                delete(AuditEntry).where(AuditEntry.chain_id == site_id, AuditEntry.seq == seq - 1)
            )

    call(client, drop_one)
    site = next(r for r in call(client, lambda: verify_all(sm)) if r.chain_id == site_id)
    assert not site.ok


def test_engine_inputs_after_the_snapshot_are_kept(client: TestClient) -> None:
    """The engine restarts from its snapshot: inputs after it are never purged."""
    service = runtime_of(client).engine_service
    assert service is not None
    _ingest(client, NOW, "203.0.113.1", "a")
    call(client, lambda: service.step(datetime.now(UTC)))
    _ingest(client, NOW, "203.0.113.2", "b")  # consumed by no step yet: after the snapshot
    sm = runtime_of(client).sessionmaker

    async def snap_seq() -> int:
        async with sm() as s:
            snap = (await s.scalars(select(EngineSnapshot))).first()
            assert snap is not None
            return snap.input_seq

    seq = call(client, snap_seq)
    after_snapshot = _count(client, EngineInput, EngineInput.seq > seq)
    _set(client, events_days=1)
    report = _run(client, NOW + timedelta(days=3))
    assert report.engine_inputs == seq
    assert _count(client, EngineInput, EngineInput.seq <= seq) == 0
    assert _count(client, EngineInput, EngineInput.seq > seq) == after_snapshot
    assert _count(client, LevelChange) >= 1  # evidence is not touched by event retention


def test_due_once_a_day(client: TestClient) -> None:
    job = runtime_of(client).retention
    assert call(client, lambda: job.due(NOW))
    _run(client, NOW)
    real_now = datetime.now(UTC)
    assert not call(client, lambda: job.due(real_now + timedelta(hours=1)))
    assert call(client, lambda: job.due(real_now + timedelta(hours=24)))
    runs = call(client, lambda: _audit_rows(client, "retention.run"))
    assert runs[-1].details["windows"]["events_days"] == 30


def test_raw_day_folders_without_rows_are_removed(tmp_path: Path) -> None:
    store = RawStore(tmp_path / "raw")
    old = store.write(b"{}", datetime(2026, 1, 1, 10, tzinfo=UTC))
    new = store.write(b"{}", datetime(2026, 1, 5, 10, tzinfo=UTC))
    (tmp_path / "raw" / "not-a-day").mkdir()
    removed = store.purge_before(datetime(2026, 1, 3, tzinfo=UTC))
    assert removed == 1
    assert store.read(old) is None
    assert store.read(new) == b"{}"
    assert (tmp_path / "raw" / "not-a-day").is_dir()


def test_each_run_logs_the_chain_heads(client: TestClient) -> None:
    """The daily anchor (ADR 0012): heads in the log, so they can be copied elsewhere."""
    from structlog.testing import capture_logs

    with capture_logs() as logs:
        _run(client, NOW)
    (entry,) = [e for e in logs if e["event"] == "chain_heads"]
    site_id = next(iter(runtime_of(client).site_ids.values()))
    assert len(entry["heads"][site_id]["hash"]) == 64
