"""Push ingestion, single accounting point, limits, raw storage, freshness."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from sqlalchemy import select, text
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import Event

from .conftest import csrf_header, login
from .helpers import run_sql
from .ingest_support import (
    SECRET,
    T0,
    _process,
    call,
    ev,
    events_in_db,
    push,
    runtime_of,
)

FIXTURES = Path(__file__).parent / "fixtures" / "crowdsec"


# --- end to end ------------------------------------------------------------------


def test_crowdsec_push_end_to_end(
    ingest_client: TestClient, ingest_settings: Callable[..., Settings]
) -> None:
    resp = push(ingest_client, "crowdsec", (FIXTURES / "alerts_batch.json").read_bytes())
    assert resp.status_code == 202, resp.text
    assert resp.json() == {"accepted": 2, "deduplicated": 0, "aggregated": 0, "rejected": 0}
    rows = events_in_db(runtime_of(ingest_client).settings)
    assert sorted(r[0] for r in rows) == ["198.51.100.23", "203.0.113.7"]
    assert all(r[4] is False or r[4] == 0 for r in rows)  # external actors
    assert all(len(r[6]) == 64 for r in rows)
    assert login(ingest_client) == 303
    sources = {s["name"]: s for s in ingest_client.get("/api/v1/sources").json()}
    assert sources["crowdsec"]["status"] == "ok"
    assert sources["crowdsec"]["last_event_at"] is not None
    assert sources["echo"]["last_event_at"] is None


def test_sources_api_requires_read_scope(ingest_client: TestClient) -> None:
    assert ingest_client.get("/api/v1/sources").status_code == 401


# --- authentication and limits -------------------------------------------------


@pytest.mark.parametrize(("source", "secret"), [("echo", "wrong"), ("nope", SECRET)])
def test_bad_secret_or_unknown_source_is_401(
    ingest_client: TestClient, source: str, secret: str
) -> None:
    resp = push(ingest_client, source, {"events": [ev()]}, secret=secret)
    assert resp.status_code == 401
    assert events_in_db(runtime_of(ingest_client).settings) == []


def test_missing_auth_is_401(ingest_client: TestClient) -> None:
    resp = ingest_client.post("/ingest/echo", content=b"{}")
    assert resp.status_code == 401


def test_rejections_are_audited(ingest_client: TestClient) -> None:
    push(ingest_client, "echo", {"events": [ev()]}, secret="wrong")
    actions = {
        r[0]
        for r in run_sql(runtime_of(ingest_client).settings, text("SELECT action FROM audit_entry"))
    }
    assert "ingest.rejected" in actions


def test_ip_allowlist(ingest_settings: Callable[..., Settings]) -> None:
    settings = ingest_settings(allowed_ips=["192.0.2.0/24"])
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        assert push(c, "echo", {"events": [ev()]}).status_code == 403
    with TestClient(create_app(settings), client=("192.0.2.10", 1)) as c:
        assert push(c, "echo", {"events": [ev()]}).status_code == 202


def test_body_cap(ingest_settings: Callable[..., Settings]) -> None:
    with TestClient(create_app(ingest_settings(max_body_bytes=1024))) as c:
        resp = push(c, "echo", {"events": [ev()], "pad": "x" * 2000})
        assert resp.status_code == 413


def test_malformed_payload_is_422(ingest_client: TestClient) -> None:
    assert push(ingest_client, "echo", b"{not json").status_code == 422


def test_unknown_category_is_rejected_not_coerced(ingest_client: TestClient) -> None:
    resp = push(ingest_client, "echo", {"events": [ev(category="bogus"), ev()]})
    assert resp.status_code == 202
    assert resp.json()["rejected"] == 1
    assert len(events_in_db(runtime_of(ingest_client).settings)) == 1


def test_hard_limit(ingest_settings: Callable[..., Settings]) -> None:
    with TestClient(create_app(ingest_settings(hard_limit_per_min=2))) as c:
        assert push(c, "echo", {"events": [ev()]}).status_code == 202
        assert push(c, "echo", {"events": [ev()]}).status_code == 202
        assert push(c, "echo", {"events": [ev()]}).status_code == 429


def test_soft_limit_aggregates_instead_of_dropping(
    ingest_settings: Callable[..., Settings],
) -> None:
    with TestClient(create_app(ingest_settings(soft_limit_per_min=3))) as c:
        batch = [ev(actor=f"203.0.113.{i}") for i in range(10)]
        resp = push(c, "echo", {"events": batch})
        assert resp.json() == {"accepted": 3, "deduplicated": 0, "aggregated": 7, "rejected": 0}
        rows = events_in_db(runtime_of(c).settings)
        assert sum(r[2] for r in rows) == 10  # nothing lost
        aggregated = [r for r in rows if r[3]]
        assert len(aggregated) == 1
        assert aggregated[0][2] == 7


# --- dedup, raw, enrichment --------------------------------------------------------


def test_sliding_window_dedup_has_no_boundary_misses(ingest_client: TestClient) -> None:
    rt = runtime_of(ingest_client)
    for offset in (0, 299, 598):  # each within 300 s of the previous occurrence
        _process(ingest_client, [ev()], T0 + timedelta(seconds=offset))
    rows = events_in_db(rt.settings)
    assert len(rows) == 1
    assert rows[0][2] == 3
    _process(ingest_client, [ev()], T0 + timedelta(seconds=598 + 301))  # outside the window
    assert len(events_in_db(rt.settings)) == 2


def test_actor_internal_is_computed_at_ingest(ingest_client: TestClient) -> None:
    rt = runtime_of(ingest_client)
    _process(ingest_client, [ev(actor="192.0.2.50"), ev(actor="203.0.113.9")], T0)
    flags = {r[0]: bool(r[4]) for r in events_in_db(rt.settings)}
    assert flags == {"192.0.2.50": True, "203.0.113.9": False}


def test_raw_payload_stored_and_oversize_wrapped(ingest_client: TestClient) -> None:
    rt = runtime_of(ingest_client)
    resp = push(ingest_client, "echo", {"events": [ev()], "pad": "y" * 300_000})
    assert resp.status_code == 202
    (row,) = events_in_db(rt.settings)
    raw_path = rt.settings.data_dir / "raw" / row[5]
    wrapper = json.loads(raw_path.read_text(encoding="utf-8"))  # still valid JSON
    assert wrapper["truncated"] is True
    assert wrapper["size"] > 256 * 1024
    assert len(wrapper["sha256"]) == 64
    assert len(wrapper["prefix"]) <= 16 * 1024


def test_store_raw_false(ingest_settings: Callable[..., Settings]) -> None:
    with TestClient(create_app(ingest_settings(store_raw=False))) as c:
        push(c, "echo", {"events": [ev()]})
        (row,) = events_in_db(runtime_of(c).settings)
        assert row[5] is None


# --- freshness -------------------------------------------------------------------


def test_freshness_transitions_are_audited(ingest_client: TestClient) -> None:
    rt = runtime_of(ingest_client)
    assert push(ingest_client, "echo", {"events": [ev()]}).status_code == 202
    now = datetime.now(UTC)

    def check(at: datetime) -> dict[str, str]:
        async def go() -> dict[str, str]:
            await rt.freshness.check(at)
            return await rt.freshness.statuses()

        result: dict[str, str] = call(ingest_client, go)
        return result

    assert check(now)["echo"] == "ok"
    assert check(now + timedelta(seconds=120))["echo"] == "stale"
    assert (
        push(ingest_client, "echo", {"events": []}).status_code == 202
    )  # an empty push is a sign of life
    assert check(datetime.now(UTC))["echo"] == "ok"
    rows = run_sql(
        rt.settings,
        text("SELECT action, details FROM audit_entry WHERE action = 'source.status_changed'"),
    )
    transitions = [(json.loads(d) if isinstance(d, str) else d)["to"] for _a, d in rows]
    assert transitions[-2:] == ["stale", "ok"]


def test_never_seen_source_goes_stale(ingest_client: TestClient) -> None:
    rt = runtime_of(ingest_client)

    async def go() -> dict[str, str]:
        # past the window from now, not from the start: the source's window opens when
        # its row is written, which on a busy machine comes seconds after the start
        # (nightly CI, 9 December: 'pending' at started_at + 61 s)
        await rt.freshness.check(datetime.now(UTC) + timedelta(seconds=61))
        return await rt.freshness.statuses()

    assert call(ingest_client, go)["echo"] == "stale"


def test_a_source_added_later_has_its_own_window(ingest_client: TestClient) -> None:
    """A source added while seetact runs is measured from when it was added, not from
    the start of seetact: it must not read as silent before it could report."""
    from teufelsberg.db.models import Source

    rt = runtime_of(ingest_client)
    now = datetime.now(UTC)
    rt.freshness.started_at = now - timedelta(days=1)  # seetact has run for a day

    async def added_now() -> None:
        async with rt.sessionmaker.begin() as s:
            row = await s.get(Source, rt.ingest.sources["echo"].id)
            assert row is not None
            assert row.status == "pending"
            row.updated_at = now

    call(ingest_client, added_now)

    def check(at: datetime) -> str:
        async def go() -> dict[str, str]:
            await rt.freshness.check(at)
            return await rt.freshness.statuses()

        return str(call(ingest_client, go)["echo"])

    assert check(now + timedelta(seconds=30)) == "pending"
    assert check(now + timedelta(seconds=61)) == "stale"


def test_plugin_heartbeat_keeps_source_fresh(ingest_client: TestClient) -> None:
    rt = runtime_of(ingest_client)

    async def go() -> dict[str, str]:
        await rt.plugin_host.context("echo").heartbeat()
        await rt.freshness.check(datetime.now(UTC))
        return await rt.freshness.statuses()

    assert call(ingest_client, go)["echo"] == "ok"


# --- accounting property ------------------------------------------------------------

occurrence = st.tuples(
    st.sampled_from(["203.0.113.1", "203.0.113.2"]),
    st.sampled_from(["a", "b"]),
    # seconds since the previous occurrence: bursts (soft limit) and gaps (dedup window)
    st.one_of(st.integers(min_value=0, max_value=5), st.integers(min_value=0, max_value=400)),
)


def test_every_occurrence_is_counted_exactly_once(
    ingest_settings: Callable[..., Settings],
) -> None:
    # One app for every example: starting the app 25 times made this the slowest test.
    # Each example starts a day after the previous one, past every dedup window and
    # soft-limit minute, so no state carries over from one example to the next.
    with TestClient(create_app(ingest_settings(soft_limit_per_min=5))) as c:
        rt = runtime_of(c)
        day = iter(range(1, 10_000))

        async def total() -> tuple[int, int]:
            async with rt.sessionmaker() as s:
                rows = (await s.execute(select(Event))).scalars().all()
                return sum(r.count for r in rows), sum(1 for r in rows if r.aggregated)

        @settings(max_examples=25, deadline=None)
        @given(seq=st.lists(occurrence, min_size=1, max_size=40))
        def counted_once(seq: list[tuple[str, str, int]]) -> None:
            run_sql(rt.settings, text("DELETE FROM event"))
            at = T0 + timedelta(days=next(day))
            for actor, type_, gap in seq:
                at += timedelta(seconds=gap)
                _process(c, [ev(actor=actor, type_=type_)], at)
            counted, _aggregated_rows = call(c, total)
            assert counted == len(seq)

        counted_once()


def test_tokens_cannot_ingest(ingest_client: TestClient) -> None:
    """API tokens are not ingest secrets (ADR 0015)."""
    assert login(ingest_client) == 303
    token = ingest_client.post(
        "/api/v1/tokens",
        json={"name": "t", "scopes": ["admin"]},
        headers=csrf_header(ingest_client),
    ).json()["token"]
    assert push(ingest_client, "echo", {"events": [ev()]}, secret=token).status_code == 401


def test_home_shows_sources_and_their_status(ingest_client: TestClient) -> None:
    assert login(ingest_client) == 303
    page = ingest_client.get("/").text
    assert "crowdsec" in page
    assert re.search(r"crowdsec[^<]* reported yet", page)  # pending: visible, not shown as calm
