"""A pattern that repeats within its window refreshes the hit (ADR 0019, amended).

One attack is one hit: a repetition within the rule's timespan after the hit
refreshes it (same id, its signal's decay restarts, its triggers are held longer)
instead of raising a new signal. A completion after the window has passed with
no repetition is a new hit.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any

from hypothesis import given, settings
from hypothesis import strategies as st
from starlette.testclient import TestClient

from teufelsberg.engine.config import load_engine_config
from teufelsberg.engine.core import Engine
from teufelsberg.engine.correlation.evaluator import Correlator, CorrEvent, Hit, Refreshed
from teufelsberg.engine.correlation.rules import load_rules
from teufelsberg.engine.model import (
    CorrelationRefreshed,
    EventDismissed,
    EventSeen,
    SignalRefreshed,
    SourceUpdate,
)
from teufelsberg.engine.pipeline import CORRELATION_SOURCE, Pipeline

from .conftest import login
from .ingest_support import call, ev, push, runtime_of

T0 = datetime(2026, 11, 26, tzinfo=UTC)
LIBRARY = load_rules()


def _rule(id_: str) -> Any:
    return next(r for r in LIBRARY if r.id == id_)


def _failure(i: int, at: datetime, actor: str = "198.51.100.9") -> CorrEvent:
    return CorrEvent(
        at,
        f"f{i}",
        {
            "category": "authentication",
            "attributes.outcome": "failure",
            "actor": actor,
            "source": "vpn",
            "source_class": "firewall",
        },
    )


def _results(c: Correlator, events: list[CorrEvent]) -> list[Any]:
    out: list[Any] = []
    for e in events:
        out += c.apply(e)
    return out


def test_a_long_burst_is_one_hit_then_refreshes() -> None:
    c = Correlator([_rule("corr.authentication_failure_burst")])
    burst = [_failure(i, T0 + timedelta(seconds=10 * i)) for i in range(200)]
    out = _results(c, burst)
    hits = [r for r in out if isinstance(r, Hit)]
    refreshed = [r for r in out if isinstance(r, Refreshed)]
    assert len(hits) == 1
    assert len(refreshed) == 9
    assert {r.hit_id for r in refreshed} == {hits[0].hit_id}
    assert refreshed[0].event_ids[-1] == "f39"
    # after a quiet window, the same pattern is a new attack: a new hit
    later = [_failure(1000 + i, T0 + timedelta(hours=2, seconds=i)) for i in range(20)]
    again = [r for r in _results(c, later) if isinstance(r, Hit)]
    assert len(again) == 1
    assert again[0].hit_id != hits[0].hit_id


def _ordered(i: int, at: datetime, outcome: str | None) -> CorrEvent:
    fields: dict[str, Any] = {
        "category": "authentication" if outcome else "network",
        "actor": "198.51.100.20",
        "source": "edge",
        "source_class": "edge-detection",
    }
    if outcome:
        fields["attributes.outcome"] = outcome
    return CorrEvent(at, f"o{i}", fields)


def test_a_sequence_repeated_within_the_window_refreshes_with_its_new_events() -> None:
    c = Correlator([_rule("corr.access_after_probing")])
    out = _results(
        c,
        [
            _ordered(0, T0, None),  # probing
            _ordered(1, T0 + timedelta(minutes=5), "success"),
            _ordered(2, T0 + timedelta(minutes=10), "success"),  # was invisible before
        ],
    )
    (hit,) = [r for r in out if isinstance(r, Hit)]
    (again,) = [r for r in out if isinstance(r, Refreshed)]
    assert again.hit_id == hit.hit_id
    assert again.event_ids == ("o0", "o2")
    # the probing has left the window: a lone success is nothing
    late = _results(c, [_ordered(3, T0 + timedelta(hours=2), "success")])
    assert late == []


def test_the_refresh_window_extends_with_each_repetition() -> None:
    c = Correlator([_rule("corr.authentication_failure_burst")])
    out: list[Any] = []
    # four bursts of 20, each 9 minutes after the previous one (window: 10 minutes)
    for b in range(4):
        start = T0 + timedelta(minutes=9 * b)
        out += _results(c, [_failure(100 * b + i, start + timedelta(seconds=i)) for i in range(20)])
    assert [type(r).__name__ for r in out] == ["Hit", "Refreshed", "Refreshed", "Refreshed"]


def test_open_hits_survive_a_restart() -> None:
    rules = [_rule("corr.access_after_probing")]
    c = Correlator(rules)
    _results(c, [_ordered(0, T0, None), _ordered(1, T0 + timedelta(minutes=5), "success")])
    resumed = Correlator.restore(rules, json.loads(json.dumps(c.snapshot())))
    out = _results(resumed, [_ordered(2, T0 + timedelta(minutes=10), "success")])
    assert [type(r).__name__ for r in out] == ["Refreshed"]


def test_an_older_snapshot_without_open_hits_loads() -> None:
    rules = [_rule("corr.access_after_probing")]
    snap = Correlator(rules).snapshot()
    for raw in snap["rules"].values():
        raw.pop("open", None)
    assert Correlator.restore(rules, snap).state


# --- the level engine ------------------------------------------------------------------


def _pipeline() -> Pipeline:
    rules = [_rule("corr.authentication_failure_burst")]
    p = Pipeline(load_engine_config(None), rules, Engine)  # where failures alone weigh
    p.feed(SourceUpdate(at=T0 - timedelta(days=4), source_id="vpn", name="vpn", klass="firewall"))
    return p


def _seen(i: int, at: datetime) -> EventSeen:
    return EventSeen(
        at=at,
        event_id=f"f{i}",
        source_id="vpn",
        category="authentication",
        type="vpn.login",
        severity=40,
        actor="198.51.100.9",
        target="vpn",
        attributes={"outcome": "failure"},
    )


def test_a_refresh_restarts_the_signal_and_raises_no_new_one() -> None:
    p = _pipeline()
    applied = []
    for i in range(40):
        applied += p.feed(_seen(i, T0 + timedelta(seconds=10 * i)))
    hit_inputs = [
        a.input
        for a in applied
        if isinstance(a.input, EventSeen) and a.input.source_id == CORRELATION_SOURCE
    ]
    refreshes = [a for a in applied if isinstance(a.input, CorrelationRefreshed)]
    assert len(hit_inputs) == 1
    assert len(refreshes) == 1
    hit_id = hit_inputs[0].event_id
    assert refreshes[0].input.event_id == hit_id
    assert any(
        isinstance(c, SignalRefreshed) and c.event_id == hit_id for c in refreshes[0].changes
    )
    signal = p.engine.state.signals[hit_id]
    assert signal.created_at == refreshes[0].input.at


def test_a_dismissed_hit_is_not_brought_back_by_a_refresh() -> None:
    p = _pipeline()
    applied = []
    for i in range(20):
        applied += p.feed(_seen(i, T0 + timedelta(seconds=10 * i)))
    (hit,) = [
        a.input
        for a in applied
        if isinstance(a.input, EventSeen) and a.input.source_id == CORRELATION_SOURCE
    ]
    p.feed(
        EventDismissed(
            at=T0 + timedelta(minutes=4), event_ids=(hit.event_id,), category="test", by="u"
        )
    )
    later = []
    for i in range(20, 40):
        later += p.feed(_seen(i, T0 + timedelta(minutes=4, seconds=10 * (i - 19))))
    assert any(isinstance(a.input, CorrelationRefreshed) for a in later)
    assert hit.event_id not in p.engine.state.signals
    assert not any(isinstance(c, SignalRefreshed) for a in later for c in a.changes)


def test_what_if_replay_drops_recorded_refreshes(monkeypatch: Any) -> None:
    from teufelsberg.engine import replay

    p = _pipeline()
    applied = []
    for i in range(40):
        applied += p.feed(_seen(i, T0 + timedelta(seconds=10 * i)))
    recorded = [a.input for a in applied]
    assert any(isinstance(i, CorrelationRefreshed) for i in recorded)
    fed: list[Any] = []
    real_feed_all = Pipeline.feed_all

    def spy(self: Pipeline, inputs: list[Any]) -> Any:
        fed.extend(inputs)
        return real_feed_all(self, inputs)

    monkeypatch.setattr(Pipeline, "feed_all", spy)
    replay.what_if(
        recorded,
        [],
        load_engine_config(None),
        [_rule("corr.authentication_failure_burst")],
        config_versions=[],
    )
    assert fed
    assert not any(isinstance(i, CorrelationRefreshed) for i in fed)


# --- service and API ---------------------------------------------------------------------


def test_the_event_of_a_repetition_shows_its_pattern(ingest_client: TestClient) -> None:
    service = runtime_of(ingest_client).engine_service
    assert service is not None
    now = datetime.now(UTC)
    call(ingest_client, lambda: service.step(now))
    for i in range(40):
        body = {
            "events": [
                ev(
                    actor="198.51.100.9",
                    type_=f"vpn.login.{i}",  # distinct, so ingest does not merge them
                    category="authentication",
                    attributes={"outcome": "failure"},
                )
            ]
        }
        assert push(ingest_client, "echo", body).status_code == 202
    call(ingest_client, lambda: service.step(now + timedelta(seconds=30)))
    login(ingest_client)
    items = ingest_client.get("/api/v1/events", params={"limit": 50}).json()["items"]
    last = next(e for e in items if e["type"] == "vpn.login.39")
    detail = ingest_client.get(f"/api/v1/events/{last['id']}").json()
    rules = [c["rule"] for c in detail["influence"]["correlations"]]
    assert rules == ["corr.authentication_failure_burst"]
    history = ingest_client.get("/api/v1/level/history?site=default").json()
    assert history  # one hit, refreshed: the chain still verifies
    assert ingest_client.get("/api/v1/evidence/verify").json()["ok"]


@settings(max_examples=60, deadline=None)
@given(st.lists(st.integers(1, 30), min_size=19, max_size=300), st.integers(0, 300))
def test_a_continuous_attack_is_one_hit_and_a_longer_one_never_loses_it(
    gaps: list[int], cut: int
) -> None:
    """Failures at most 30 s apart (20 of them always fit in the 10-minute window):
    exactly one hit, however long, and a prefix never has more hits than the whole."""
    at, events = T0, []
    for i, gap in enumerate([0, *gaps]):
        at += timedelta(seconds=gap)
        events.append(_failure(i, at))
    rule = [_rule("corr.authentication_failure_burst")]
    whole = [r for r in _results(Correlator(rule), events) if isinstance(r, Hit)]
    prefix = [r for r in _results(Correlator(rule), events[: max(cut, 1)]) if isinstance(r, Hit)]
    assert len(whole) == 1
    assert len(prefix) <= len(whole)
