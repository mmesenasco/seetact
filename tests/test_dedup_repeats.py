"""Occurrences that ingest deduplication folds into one event (``count``) still count
for correlation, one match each; the level still sees one event (ADR 0019)."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import EngineInput, Event
from teufelsberg.engine.model import EventRepeated, EventSeen
from teufelsberg.engine.pipeline import CORRELATION_SOURCE

from .ingest_support import call, ev, push, runtime_of


def _failure() -> dict[str, Any]:
    e = ev(actor="198.51.100.66", type_="vpn.login", category="authentication", target="vpn")
    e["attributes"] = {"outcome": "failure"}
    return e


def _rows(c: TestClient, model: Any, *where: Any) -> list[Any]:
    async def q() -> list[Any]:
        async with runtime_of(c).sessionmaker() as s:
            return list((await s.execute(select(model).where(*where))).scalars())

    return call(c, q)


def _step(c: TestClient, minutes: float = 0) -> None:
    service = runtime_of(c).engine_service
    assert service is not None
    now = datetime.now(UTC) + timedelta(minutes=minutes)
    call(c, lambda: service.step(now))


def test_a_burst_folded_by_dedup_still_fires_the_burst_rule(
    ingest_settings: Callable[..., Settings],
) -> None:
    with TestClient(create_app(ingest_settings()), client=("198.51.100.5", 1)) as c:
        assert push(c, "echo", {"events": [_failure()]}).status_code == 202
        _step(c)
        assert push(c, "echo", {"events": [_failure()] * 24}).status_code == 202
        _step(c, minutes=1)
        (event,) = _rows(c, Event)  # one row: dedup folded the 25 attempts
        assert event.count == 25
        inputs = _rows(c, EngineInput)
    hits = [
        r.payload["type"]
        for r in inputs
        if r.kind == "event" and r.payload["source_id"] == CORRELATION_SOURCE
    ]
    assert hits == ["corr.authentication_failure_burst"]
    hit = next(
        r for r in inputs if r.kind == "event" and r.payload["source_id"] == CORRELATION_SOURCE
    )
    assert hit.payload["members"] == [event.id]  # the real event, once
    repeats = [r for r in inputs if r.kind == "event_repeat"]
    # 19 more matches complete the burst of 20; more can change no count
    assert 19 <= len(repeats) <= 24
    assert {r.payload["event_id"] for r in repeats} == {event.id}


def test_repeats_do_not_add_signals_to_the_level(ingest_settings: Callable[..., Settings]) -> None:
    with TestClient(create_app(ingest_settings()), client=("198.51.100.5", 1)) as c:
        push(c, "echo", {"events": [ev(actor="198.51.100.67")]})
        _step(c)
        push(c, "echo", {"events": [ev(actor="198.51.100.67")] * 5})
        _step(c, minutes=1)
        service = runtime_of(c).engine_service
        assert service is not None
        site = next(iter(service.sites.values()))
        own = [k for k, s in site.engine.state.signals.items() if s.source_id != CORRELATION_SOURCE]
    assert len(own) == 1


def test_a_repeat_is_logged_and_reloaded_like_any_input() -> None:
    from teufelsberg.engine.service import dump_input, load_input

    seen = EventSeen(
        at=datetime(2026, 3, 1, 12, tzinfo=UTC),
        event_id="e1",
        source_id="s",
        category="authentication",
        type="vpn.login",
        severity=30,
        actor="198.51.100.66",
        attributes={"outcome": "failure"},
    )
    rep = EventRepeated.of(seen, occurrence=3, at=seen.at + timedelta(seconds=5))
    kind, payload = dump_input(rep)
    assert kind == "event_repeat"
    assert load_input(kind, payload) == rep
    occurrence = rep.seen()
    assert occurrence.event_id == "e1#3"
    assert occurrence.attributes == {"outcome": "failure"}
