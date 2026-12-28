"""The shipped correlation rules on the pipeline: what feeds them and what does not."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from teufelsberg.engine.config import load_engine_config, parse_engine_config
from teufelsberg.engine.correlation.rules import load_rules
from teufelsberg.engine.model import EventSeen, SourceUpdate
from teufelsberg.engine.pipeline import CORRELATION_SOURCE, Pipeline

T0 = datetime(2026, 3, 1, 12, 0, tzinfo=UTC)
LIBRARY = load_rules(None)


def _pipeline(**overrides: Any) -> Pipeline:
    config = load_engine_config(None)
    if overrides:
        data = config.model_dump()
        data.update(overrides)
        config = parse_engine_config(data)
    p = Pipeline(config, LIBRARY)
    for sid, klass in (("ids", "ids"), ("fw", "firewall")):
        p.feed(SourceUpdate(at=T0 - timedelta(days=1), source_id=sid, name=sid, klass=klass))
    return p


def _hits(p: Pipeline, events: list[EventSeen]) -> list[str]:
    out: list[str] = []
    for e in events:
        for a in p.feed(e):
            if isinstance(a.input, EventSeen) and a.input.source_id == CORRELATION_SOURCE:
                out.append(a.input.type)
    return out


def _sweep(actor: str, source_id: str = "ids") -> list[EventSeen]:
    return [
        EventSeen(
            at=T0 + timedelta(minutes=i),
            event_id=f"{source_id}-{actor}-{i}",
            source_id=source_id,
            category="network",
            type="scan",
            severity=40,
            actor=actor,
            target=f"srv-{i}",
        )
        for i in range(6)
    ]


def test_a_sweep_from_an_unknown_address_correlates() -> None:
    assert "corr.actor_many_assets" in _hits(_pipeline(), _sweep("198.51.100.9"))


def test_an_allowlisted_scanner_feeds_no_correlation() -> None:
    p = _pipeline(scanner_allowlist=["192.0.2.50/32"])
    assert _hits(p, _sweep("192.0.2.50")) == []
    assert _hits(p, _sweep("192.0.2.50", source_id="fw")) == []
    assert not any(s.source_id == CORRELATION_SOURCE for s in p.engine.state.signals.values())


def test_a_few_failures_then_a_success_is_not_probing() -> None:
    def auth(i: int, outcome: str) -> EventSeen:
        return EventSeen(
            at=T0 + timedelta(minutes=i),
            event_id=f"a{i}",
            source_id="fw",
            category="authentication",
            type="vpn.login",
            severity=30,
            actor="198.51.100.20",
            target="vpn",
            attributes={"outcome": outcome},
        )

    hits = _hits(_pipeline(), [auth(0, "failure"), auth(1, "failure"), auth(2, "success")])
    assert "corr.access_after_probing" not in hits


def test_the_core_derives_user_and_ignores_a_plugins_own() -> None:
    from teufelsberg.engine.service import engine_attributes

    assert engine_attributes({"user": "mario.rossi", "outcome": "success"}) == {
        "outcome": "success"
    }  # a clear name a plugin put there never reaches the engine
    assert engine_attributes({"username_pseudonym": "p1"})["user"] == "p1"
    assert engine_attributes({"username_pseudonym": "p1", "account_ref": "vt:1"})["user"] == "vt:1"
    both = {"account_ref": "vt:1", "account_sid_pseudonym": "s1", "username_pseudonym": "p1"}
    assert engine_attributes(both)["user"] == "s1"  # the SID: stable across Windows events
