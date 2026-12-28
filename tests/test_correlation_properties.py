"""Metamorphic properties and adversarial cases of the correlation library (ADR 0019).

Each shipped rule's own "fire" examples are the attack. The properties say what
must not change it: noise from other actors and targets, a shift in time, an
event delivered twice. The adversarial cases say what the engine does under a
flood it cannot hold: it may lose the pattern, but never silently.
"""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from teufelsberg.config import parse_duration
from teufelsberg.engine.correlation.evaluator import Correlator, CorrEvent, Hit, Saturated
from teufelsberg.engine.correlation.rules import Rule, load_rules, parse_rule

T0 = datetime(2026, 11, 26, tzinfo=UTC)
LIBRARY = load_rules()
ATTACKS = [(rule, test) for rule in LIBRARY for test in rule.tests if test.expect == "fire"]
CATEGORIES = ["network", "authentication", "malware", "honeypot", "vulnerability", "system"]


def _attack(test: Any, shift: timedelta = timedelta(0)) -> list[CorrEvent]:
    return [
        CorrEvent(
            T0 + shift + timedelta(seconds=parse_duration(raw.get("after", 0))),
            f"a{i}",
            {k: v for k, v in raw.items() if k != "after"},
        )
        for i, raw in enumerate(test.events)
    ]


def _hits(rules: list[Rule], events: list[CorrEvent]) -> list[tuple[str, tuple[str, ...]]]:
    c = Correlator(rules)
    out = []
    for e in sorted(events, key=lambda e: e.at):  # stable: equal times keep their order
        out += [(r.rule_id, r.event_ids) for r in c.apply(e) if isinstance(r, Hit)]
    return out


@st.composite
def noise(draw: st.DrawFn, span_s: int) -> list[CorrEvent]:
    """Events of any meaning, from actors, targets and users the attack never uses
    (RFC 3849 addresses and made-up names), anywhere in the attack's time span."""
    out = []
    for i in range(draw(st.integers(0, 60))):
        n = draw(st.integers(0, 40))
        fields: dict[str, Any] = {
            "category": draw(st.sampled_from(CATEGORIES)),
            "actor": f"2001:db8::{n:x}",
            "target": f"noise-host-{n}",
            "attributes.user": f"pd:noise{n}",
            "source_class": draw(st.sampled_from(["ids", "edr", "firewall", "deception"])),
        }
        if draw(st.booleans()):
            fields["attributes.outcome"] = draw(st.sampled_from(["failure", "success"]))
        if draw(st.booleans()):
            fields["attributes.c2_connection"] = True
        at = T0 + timedelta(seconds=draw(st.integers(0, max(span_s, 1))))
        out.append(CorrEvent(at, f"n{i}", fields))
    return out


def _span(events: list[CorrEvent]) -> int:
    return int((max(e.at for e in events) - T0).total_seconds())


@pytest.mark.parametrize(("rule", "test"), ATTACKS, ids=lambda x: getattr(x, "id", None) or x.name)
@settings(max_examples=40, deadline=None)
@given(data=st.data())
def test_noise_from_other_actors_does_not_change_the_attack(
    rule: Rule, test: Any, data: st.DataObject
) -> None:
    attack = _attack(test)
    alone = _hits(LIBRARY, attack)
    extra = data.draw(noise(_span(attack)))
    mixed = _hits(LIBRARY, attack + extra)
    attack_ids = {e.event_id for e in attack}
    assert [h for h in mixed if set(h[1]) <= attack_ids] == alone
    # a hit never mixes the attack with the noise
    assert all(set(h[1]) <= attack_ids or not set(h[1]) & attack_ids for h in mixed)


@pytest.mark.parametrize(("rule", "test"), ATTACKS, ids=lambda x: getattr(x, "id", None) or x.name)
@settings(max_examples=20, deadline=None)
@given(shift_s=st.integers(-(10**7), 10**7))
def test_moving_the_attack_in_time_changes_nothing(rule: Rule, test: Any, shift_s: int) -> None:
    attack = _attack(test)
    moved = _attack(test, timedelta(seconds=shift_s))
    assert _hits(LIBRARY, moved) == _hits(LIBRARY, attack)


@pytest.mark.parametrize(("rule", "test"), ATTACKS, ids=lambda x: getattr(x, "id", None) or x.name)
@settings(max_examples=20, deadline=None)
@given(data=st.data())
def test_an_event_delivered_twice_counts_once(rule: Rule, test: Any, data: st.DataObject) -> None:
    attack = _attack(test)
    twice = data.draw(st.sampled_from(attack))
    assert _hits(LIBRARY, [*attack, twice]) == _hits(LIBRARY, attack)


def test_a_duplicate_does_not_complete_a_count() -> None:
    (burst,) = [r for r in LIBRARY if r.id == "corr.authentication_failure_burst"]
    event = {"category": "authentication", "attributes.outcome": "failure", "actor": "198.51.100.9"}
    same = [CorrEvent(T0 + timedelta(seconds=i), "only-one", event) for i in range(25)]
    assert _hits([burst], same) == []


# --- adversarial ---------------------------------------------------------------------------


def test_a_flood_of_actors_never_hides_the_attack_silently() -> None:
    """An attacker who generates actors to evict the real attack's state: the attack
    is either found or the rule reports saturation (confidence degrades)."""
    doc = json.loads(
        json.dumps(next(r for r in LIBRARY if r.id == "corr.authentication_failure_burst").source)
    )
    doc["max_groups"] = 50
    rule = parse_rule(doc)
    fail = {"category": "authentication", "attributes.outcome": "failure"}
    events = []
    for i in range(20):  # the real attack, one failure every 20 s
        events.append(
            CorrEvent(T0 + timedelta(seconds=20 * i), f"a{i}", {**fail, "actor": "198.51.100.9"})
        )
        for j in range(10):  # ten fresh actors between two attempts
            n = 10 * i + j
            events.append(
                CorrEvent(
                    T0 + timedelta(seconds=20 * i + 1 + j),
                    f"n{n}",
                    {**fail, "actor": f"2001:db8::{n:x}"},
                )
            )
    c = Correlator([rule])
    results = [r for e in events for r in c.apply(e)]
    hits = [r for r in results if isinstance(r, Hit)]
    assert any(isinstance(r, Saturated) for r in results)
    assert all(set(h.event_ids) <= {f"a{i}" for i in range(20)} for h in hits)  # no false hit


def test_noise_alone_never_fires_the_library() -> None:
    """Single scattered events from many actors (internet background): no pattern."""
    events = [
        CorrEvent(
            T0 + timedelta(seconds=7 * i),
            f"n{i}",
            {
                "category": CATEGORIES[i % len(CATEGORIES)],
                "actor": f"2001:db8::{i:x}",
                "target": f"noise-host-{i}",
                "attributes.outcome": "failure",
                "source_class": "ids",
            },
        )
        for i in range(2000)
    ]
    assert _hits(LIBRARY, events) == []


def test_the_bench_command_reports_throughput_and_state() -> None:
    out = subprocess.run(
        [
            sys.executable,
            "-m",
            "teufelsberg",
            "rules",
            "bench",
            "--events",
            "3000",
            "--actors",
            "500",
            "--json",
        ],
        capture_output=True,
        text=True,
        check=True,
        timeout=120,
    ).stdout
    report = json.loads(out)
    assert report["events"] == 3000
    assert report["events_per_s"] > 0
    assert report["peak_memory_kib"] > 0
    assert report["groups"] >= 1
    assert set(report["rules"]) == {r.id for r in LIBRARY}


def test_an_event_without_the_counted_field_keeps_the_group() -> None:
    """value_count: an event of the right kind but without the counted field used to
    drop the group's progress; it changes nothing now."""
    (many,) = [r for r in LIBRARY if r.id == "corr.actor_many_assets"]
    test = next(t for t in many.tests if t.expect == "fire")
    attack = _attack(test)
    blank = {k: v for k, v in attack[0].fields.items() if k != "target"}
    middle = CorrEvent(attack[len(attack) // 2].at, "blank", blank)
    events = [*attack[: len(attack) // 2], middle, *attack[len(attack) // 2 :]]
    assert _hits([many], events) == _hits([many], attack)
