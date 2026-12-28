"""Correlation engine (ADR 0019): rule format, evaluator, bounded state, library."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from teufelsberg.config import ConfigError
from teufelsberg.engine.correlation.evaluator import Correlator, CorrEvent, Hit, Saturated
from teufelsberg.engine.correlation.rules import load_catalogue, load_rules, parse_rule
from teufelsberg.engine.correlation.testing import run_rule_tests

T0 = datetime(2026, 11, 1, tzinfo=UTC)
LIBRARY = load_rules()


def rule(**overrides: Any) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "schema_version": 1,
        "id": "corr.test",
        "title": "test",
        "detections": {"hit": {"selection": {"category": "network"}, "condition": "selection"}},
        "correlation": {
            "type": "event_count",
            "rules": ["hit"],
            "group-by": ["actor"],
            "timespan": "10m",
            "condition": {"gte": 3},
        },
    }
    doc.update(overrides)
    return doc


def ev(minutes: float, n: int | str = 0, **fields: Any) -> CorrEvent:
    base = {"category": "network", "actor": "192.0.2.1"}
    return CorrEvent(T0 + timedelta(minutes=minutes), f"e{n}", {**base, **fields})


def hits(results: list[Any]) -> list[Hit]:
    return [r for r in results if isinstance(r, Hit)]


def feed(c: Correlator, *events: CorrEvent) -> list[Any]:
    out: list[Any] = []
    for e in events:
        out += c.apply(e)
    return out


# --- the shipped library ---


@pytest.mark.parametrize("r", LIBRARY, ids=lambda r: r.id)
def test_every_shipped_rule_passes_its_own_examples(r: Any) -> None:
    assert r.tests, f"{r.id} ships without examples"
    assert any(t.expect == "fire" for t in r.tests)
    assert any(t.expect == "no_fire" for t in r.tests)
    assert run_rule_tests(r, LIBRARY) == []  # a chain runs with the rules it names


def test_library_is_written_on_classes_not_products() -> None:
    assert len(LIBRARY) >= 6
    for r in LIBRARY:
        text = json.dumps(r.source).lower()
        for product in ("opencanary", "crowdsec", "fortigate", "wazuh", "suricata", "entra"):
            assert product not in text, f"{r.id} names a product"


def test_every_shipped_rule_declares_its_field_catalogue() -> None:
    assert {r.schema_version for r in LIBRARY} == {load_catalogue(1).version}


# --- loading refuses what it cannot honour ---


@pytest.mark.parametrize(
    ("doc", "message"),
    [
        (rule(schema_version=None), "schema_version"),
        (rule(schema_version=99), "unknown field catalogue"),
        (rule(id="test"), "corr.name"),
        (rule(colour="red"), "unknown key"),
        (
            rule(detections={"hit": {"selection": {"categroy": "x"}, "condition": "selection"}}),
            "unknown field 'categroy'",
        ),
        (
            rule(detections={"hit": {"selection": {"type|re": ".*"}, "condition": "selection"}}),
            "regular expressions",
        ),
        (
            rule(detections={"hit": {"selection": {"type|base64": "x"}, "condition": "selection"}}),
            "unsupported modifier",
        ),
        (
            rule(detections={"hit": {"selection": {"category": "x"}, "condition": "selection or"}}),
            "condition",
        ),
        (
            rule(detections={"hit": {"selection": {"category": "x"}, "condition": "other"}}),
            "unknown selection",
        ),
        (
            rule(
                detections={"hit": {"selection": {"severity|gt": "high"}, "condition": "selection"}}
            ),
            "needs a number",
        ),
        (
            rule(
                detections={"hit": {"selection": {"actor|cidr": "nope"}, "condition": "selection"}}
            ),
            "needs a network",
        ),
        (
            rule(
                correlation={
                    "type": "temporal",
                    "rules": ["hit"],
                    "group-by": ["actor"],
                    "timespan": "1h",
                }
            ),
            "at least two",
        ),
        (
            rule(
                correlation={
                    "type": "value_count",
                    "rules": ["hit"],
                    "group-by": ["actor"],
                    "timespan": "1h",
                    "condition": {"gte": 2},
                }
            ),
            "field",
        ),
        (
            rule(
                correlation={
                    "type": "event_count",
                    "rules": ["hit"],
                    "group-by": ["actor"],
                    "timespan": "40d",
                    "condition": {"gte": 2},
                }
            ),
            "30 days",
        ),
        (
            rule(
                correlation={
                    "type": "event_count",
                    "rules": ["hit"],
                    "group-by": ["actr"],
                    "timespan": "1h",
                    "condition": {"gte": 2},
                }
            ),
            "unknown field",
        ),
        (
            rule(
                correlation={
                    "type": "sequence",
                    "rules": ["hit"],
                    "group-by": ["actor"],
                    "timespan": "1h",
                }
            ),
            "correlation.type",
        ),
        (
            rule(
                correlation={
                    "type": "event_count",
                    "rules": ["hit"],
                    "group-by": ["actor"],
                    "timespan": "1h",
                    "condition": {"gte": 2},
                    "generate": True,
                }
            ),
            "unsupported key",
        ),
        (rule(tests=[{"expect": "fire", "events": [{"after": "0s", "nope": 1}]}]), "unknown field"),
    ],
)
def test_bad_rules_are_refused_with_one_line(doc: dict[str, Any], message: str) -> None:
    with pytest.raises(ConfigError) as exc:
        parse_rule(doc)
    assert message in str(exc.value)
    assert "\n" not in str(exc.value)


# --- detections ---


def _match(selection: dict[str, Any], condition: str = "selection", **fields: Any) -> bool:
    r = parse_rule(
        rule(
            detections={"hit": {"selection": selection, "condition": condition}},
            correlation={
                "type": "event_count",
                "rules": ["hit"],
                "group-by": ["actor"],
                "timespan": "1h",
                "condition": {"gte": 1},
            },
        )
    )
    return bool(hits(Correlator([r]).apply(ev(0, **fields))))


def test_modifiers_and_case() -> None:
    assert _match({"type|contains": "LOGIN"}, type="ssh.login_attempt")
    assert _match({"type|startswith": "ssh."}, type="SSH.login")
    assert _match({"type|endswith": ".login"}, type="ssh.login")
    assert not _match({"type|endswith": ".login"}, type="ssh.logout")
    assert _match({"actor|cidr": "192.0.2.0/24"})
    assert not _match({"actor|cidr": "10.0.0.0/8"})
    assert _match({"severity|gte": 70}, severity=70)
    assert not _match({"severity|gt": 70}, severity=70)
    assert not _match({"severity|gt": 1}, severity=True)  # booleans are not numbers
    assert _match({"category": ["malware", "network"]})  # a list is "any of"
    assert _match({"attributes.c2_connection": True}, **{"attributes.c2_connection": True})
    assert not _match({"attributes.c2_connection": True})  # missing is not true


def test_conditions_combine() -> None:
    r = parse_rule(
        rule(
            detections={
                "hit": {
                    "a": {"category": "network"},
                    "b": {"source_class": "deception"},
                    "condition": "a and not b",
                }
            }
        )
    )
    c = Correlator([r])
    assert not hits(feed(c, *[ev(i, i, source_class="deception") for i in range(5)]))
    assert hits(feed(c, *[ev(10 + i, 10 + i, source_class="ids") for i in range(3)]))


# --- correlation types ---


def test_event_count_fires_once_per_pattern_and_respects_the_window() -> None:
    c = Correlator([parse_rule(rule())])
    assert hits(feed(c, ev(0, 1), ev(1, 2), ev(2, 3)))
    assert not hits(feed(c, ev(3, 4)))  # the group was cleared by the hit
    assert not hits(feed(c, ev(20, 5), ev(31, 6), ev(42, 7)))  # never 3 within 10 min


def test_temporal_ordered_needs_the_order_and_is_completed_by_the_last_event() -> None:
    doc = rule(
        detections={
            "first": {"s": {"type": "a"}, "condition": "s"},
            "second": {"s": {"type": "b"}, "condition": "s"},
        },
        correlation={
            "type": "temporal_ordered",
            "rules": ["first", "second"],
            "group-by": ["actor"],
            "timespan": "1h",
        },
    )
    c = Correlator([parse_rule(doc)])
    assert not hits(feed(c, ev(0, 1, type="b"), ev(1, 2, type="a")))
    (hit,) = hits(feed(c, ev(2, 3, type="b")))
    assert hit.event_ids == ("e2", "e3")
    assert hit.group == (("actor", "192.0.2.1"),)


def test_events_without_the_group_key_are_skipped() -> None:
    c = Correlator([parse_rule(rule())])
    assert not hits(feed(c, *[ev(i, i, actor=None) for i in range(5)]))


# --- bounded state ---


def test_too_many_groups_saturate_and_say_so_once_per_window() -> None:
    c = Correlator([parse_rule(rule(max_groups=3))])
    out = feed(c, *[ev(i * 0.1, i, actor=f"192.0.2.{i}") for i in range(10)])
    saturated = [r for r in out if isinstance(r, Saturated)]
    assert len(saturated) == 1
    assert len(c.state["corr.test"].groups) == 3  # bounded
    out = feed(c, *[ev(11 + i * 0.1, 100 + i, actor=f"198.51.100.{i}") for i in range(5)])
    assert len([r for r in out if isinstance(r, Saturated)]) == 1  # a new window, a new signal


def test_too_many_events_in_a_group_keep_the_newest() -> None:
    doc = rule(max_events_per_group=5)
    doc["correlation"]["condition"] = {"gte": 50}
    c = Correlator([parse_rule(doc)])
    out = feed(c, *[ev(i * 0.01, i) for i in range(20)])
    assert any(isinstance(r, Saturated) for r in out)
    entries = c.state["corr.test"].groups[next(iter(c.state["corr.test"].groups))]
    assert [e.event_id for e in entries] == [f"e{i}" for i in range(15, 20)]


def test_tick_prunes_expired_groups() -> None:
    c = Correlator([parse_rule(rule())])
    feed(c, ev(0, 1))
    c.tick(T0 + timedelta(minutes=11))
    assert c.state["corr.test"].groups == {}


# --- properties ---

VALUES = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(-5, 200),
    st.text(max_size=12),
    st.sampled_from(
        [
            "192.0.2.1",
            "198.51.100.2",
            "network",
            "authentication",
            "failure",
            "success",
            "deception",
            "ids",
            "malware",
        ]
    ),
)
FIELDS = sorted(load_catalogue(1).fields)


@st.composite
def streams(draw: st.DrawFn) -> list[CorrEvent]:
    n = draw(st.integers(0, 80))
    at = T0
    out = []
    for i in range(n):
        at += timedelta(seconds=draw(st.integers(0, 3600)))
        fields = draw(st.dictionaries(st.sampled_from(FIELDS), VALUES, max_size=6))
        out.append(CorrEvent(at, f"x{i}", fields))
    return out


@settings(max_examples=150, deadline=None)
@given(streams())
def test_library_is_deterministic_and_never_raises(events: list[CorrEvent]) -> None:
    a, b = Correlator(LIBRARY), Correlator(LIBRARY)
    assert feed(a, *events) == feed(b, *events)


@settings(max_examples=100, deadline=None)
@given(streams(), st.integers(0, 80))
def test_snapshot_and_restore_resume_exactly(events: list[CorrEvent], cut: int) -> None:
    cut = min(cut, len(events))
    straight = Correlator(LIBRARY)
    expected = feed(straight, *events)
    first = Correlator(LIBRARY)
    head = feed(first, *events[:cut])
    resumed = Correlator.restore(LIBRARY, json.loads(json.dumps(first.snapshot())))
    assert head + feed(resumed, *events[cut:]) == expected


def test_hits_record_the_events_that_formed_them() -> None:
    from teufelsberg.engine.config import load_engine_config
    from teufelsberg.engine.correlation.rules import load_rules as _load
    from teufelsberg.engine.model import EventSeen
    from teufelsberg.engine.pipeline import CORRELATION_SOURCE, Pipeline
    from teufelsberg.engine.scenarios import _Builder, config_for, load_scenarios
    from teufelsberg.engine.service import dump_input, load_input

    scenario = next(s for s in load_scenarios() if s.name == "vpn_bruteforce_compromise")
    config = config_for(load_engine_config(None), scenario)
    applied = Pipeline(config, _load(None)).feed_all(_Builder(scenario).inputs())
    real = {a.input.event_id for a in applied if isinstance(a.input, EventSeen)}
    hits = [
        a.input
        for a in applied
        if isinstance(a.input, EventSeen) and a.input.source_id == CORRELATION_SOURCE
    ]
    assert hits
    for hit in hits:
        assert hit.members
        assert set(hit.members) <= real
        kind, payload = dump_input(hit)
        assert load_input(kind, payload) == hit  # survives the input log
    # inputs logged before members existed still load
    kind, payload = dump_input(hits[0])
    del payload["members"]
    assert load_input(kind, payload).members == ()
