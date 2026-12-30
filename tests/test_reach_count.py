# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The count of ADR 0076, and its five guarantees. Synthetic traffic, no I/O."""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta
from itertools import pairwise
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from teufelsberg.engine.core import Engine
from teufelsberg.engine.correlation.rules import load_rules
from teufelsberg.engine.model import (
    CorrelationRefreshed,
    EventDismissed,
    EventSeen,
    Freshness,
    Input,
    SourceUpdate,
    Tick,
)
from teufelsberg.engine.pipeline import Pipeline
from teufelsberg.engine.reach_count import KNOCK_RULES, ReachEngine
from teufelsberg.engine.scenarios import (
    Scenario,
    _Builder,
    config_for,
    load_scenarios,
    run_scenario,
)
from teufelsberg.reach import RULES as PLACED

from .test_engine import CONFIG, T0, event, ticks

RULES = load_rules(None)
WATCH = ("ids", "firewall", "edge-detection", "cdn")  # the classes that watch traffic
TACTICS = ("reconnaissance", "initial-access", "credential-access", "discovery", None)


def _tools(*names: str, at: datetime | None = None) -> list[Input]:
    """``ids``, or ``ids2`` for a second tool of the same class."""
    at = at or T0 - timedelta(days=4)
    out: list[Input] = []
    for name in names:
        out.append(SourceUpdate(at=at, source_id=name, name=name, klass=name.rstrip("0123456789")))
        out.append(Freshness(at=at, source_id=name, status="ok"))
    return out


def _peak(inputs: list[Input], count: type[Engine] = ReachEngine) -> int:
    pipeline = Pipeline(CONFIG, RULES, count)
    peak = 1
    for inp in sorted(inputs, key=lambda i: i.at):
        pipeline.feed(inp)
        peak = max(peak, pipeline.engine.level)
    return peak


def _knocks(tools: tuple[str, ...], n: int, severity: int = 80) -> list[Input]:
    """Six days of scans and failed sign-ins, each seen by every tool."""
    out: list[Input] = []
    for i in range(n):
        when = T0 + timedelta(minutes=8640 / n * i)
        failed = i % 3 == 0
        for k, tool in enumerate(tools):
            attributes: dict[str, Any] = {"outcome": "failure"} if failed else {}
            tactic = TACTICS[i % len(TACTICS)]
            if tactic and not failed:
                attributes["attack_tactic"] = tactic
            out.append(
                event(
                    when + timedelta(seconds=k),
                    tool,
                    category="authentication" if failed else "network",
                    type=f"{tool}.{i % 7}",
                    severity=severity,
                    actor=f"203.0.113.{i % 40 + 1}",
                    target=f"host-{i % 6}",
                    **attributes,
                )
            )
    return out


# --- the guarantees ----------------------------------------------------------------------------


@pytest.mark.parametrize("tools", [WATCH[:1], WATCH[:2], WATCH])
def test_a_thousand_knocks_leave_the_level_at_one(tools: tuple[str, ...]) -> None:
    inputs = [*_tools(*tools), *_knocks(tools, 1000), Tick(at=T0 + timedelta(days=6))]
    assert _peak(inputs) == 1
    assert _peak(inputs, Engine) > 1  # the count of ADR 0022, for the contrast


@pytest.mark.parametrize("n", [40, 400])
def test_a_burst_of_failed_sign_ins_is_still_knocking(n: int) -> None:
    burst = [
        event(
            T0 + timedelta(seconds=5 * i),
            "firewall",
            category="authentication",
            type="vpn.login",
            severity=60,
            outcome="failure",
        )
        for i in range(n)
    ]
    assert _peak([*_tools("firewall"), *burst]) == 1


traffic = st.lists(
    st.tuples(
        st.integers(0, 4000),  # minute
        st.sampled_from(["knock", "aimed", "inside", "advancing", "unplaced", "failed"]),
        st.integers(20, 100),
        st.integers(1, 3),  # actor
        st.sampled_from(["host-a", "host-b"]),
    ),
    min_size=1,
    max_size=14,
)


def _seen(tool: str, items: list[Any]) -> list[Input]:
    out: list[Input] = []
    for minute, kind, severity, actor, target in items:
        inside = kind in ("inside", "advancing")
        attributes: dict[str, Any] = {
            "aimed": {"known_exploited": True},
            "unplaced": {"attack_tactic": "execution"},
            "failed": {"outcome": "failure"},
        }.get(kind, {})
        ev = event(
            T0 + timedelta(minutes=minute),
            tool,
            category="authentication" if kind == "failed" else "network",
            type="alert",
            severity=max(severity, 50) if inside else severity,
            actor=f"192.0.2.{actor}" if inside else f"203.0.113.{actor}",
            target=target,
            **attributes,
        )
        if kind == "advancing":
            ev = replace(ev, attributes={"attack_tactic": "impact"})
        out.append(replace(ev, actor_internal=inside))
    return out


def _evidence(inputs: list[Input]) -> list[tuple[float, int]]:
    """Points and the level they give after each input that carries an event's time."""
    e = ReachEngine(CONFIG)
    out: list[tuple[float, int]] = []
    ordered = sorted(inputs, key=lambda i: i.at)
    for now, following in pairwise([*ordered, None]):
        assert now is not None
        e.apply(now)
        if following is None or following.at > now.at:
            scores = e._scores(now.at, margin=False)
            out.append((scores.evidence, scores.score_level))
    return out


@settings(max_examples=120, deadline=None)
@given(items=traffic)
def test_one_more_tool_on_the_same_traffic_changes_nothing(items: list[Any]) -> None:
    alone = _evidence([*_tools("ids", "ids2"), *_seen("ids", items)])
    both = _evidence([*_tools("ids", "ids2"), *_seen("ids", items), *_seen("ids2", items)])
    for (a, m), (b, n) in zip(alone, both, strict=True):
        assert a == pytest.approx(b)
        assert m == n


@settings(max_examples=120, deadline=None)
@given(items=traffic, more=traffic, tool=st.sampled_from([*WATCH, "endpoint", "identity"]))
def test_one_more_tool_never_lowers_the_score(items: list[Any], more: list[Any], tool: str) -> None:
    name = f"{tool}2"
    clock: list[Input] = [
        Tick(at=T0 + timedelta(minutes=m)) for m in sorted({i[0] for i in [*items, *more]})
    ]
    base = [*_tools("ids", "firewall", name), *_seen("ids", items), *clock]
    before = _evidence(base)
    after = _evidence([*base, *_seen(name, more)])
    assert all(n >= m for (_, m), (_, n) in zip(before, after, strict=True))


def test_one_more_tool_seeing_an_intrusion_leaves_the_level_where_it_was() -> None:
    items = [(m, "inside", 90, 1, "host-a") for m in range(0, 60, 10)]
    alone = _peak([*_tools("ids"), *_seen("ids", items)])
    three = [*_tools("ids", "ids2", "ids3")]
    three += [i for t in ("ids", "ids2", "ids3") for i in _seen(t, items)]
    assert alone >= 2
    assert _peak(three) == alone


@pytest.mark.parametrize("tool", ["ids", "endpoint"])
def test_one_sign_inside_raises_the_level_in_a_sources_first_minute(tool: str) -> None:
    """A device of the site contacts a command server; the source has just been added."""
    inputs = [
        *_tools("firewall"),
        Tick(at=T0),
        *_tools(tool, at=T0 + timedelta(minutes=1)),
        replace(
            event(
                T0 + timedelta(minutes=1, seconds=30),
                tool,
                severity=80,
                actor="192.0.2.30",
                target=None,
                c2_connection=True,
            ),
            actor_internal=True,
        ),
    ]
    assert _peak(inputs) >= 4


def test_one_weak_sign_inside_is_not_lost_among_knocks() -> None:
    sign = _seen("ids", [(5000, "inside", 95, 1, "host-a")] * 3)
    knocks = _knocks(("ids",), 500)
    assert _peak([*_tools("ids"), *knocks, *sign]) >= 2


# Attempts from outside and nothing else: ADR 0076 stops them at level 1.
ONLY_KNOCKS = {"ban_then_quiet", "ban_then_silence", "rotation_after_ban"}


def _peak_of(scenario: Scenario, count: type[Engine]) -> int:
    t = run_scenario(scenario, CONFIG, RULES, count)
    return max([1, *(v for w, v in t.levels if w >= t.start)])


@pytest.mark.parametrize("scenario", load_scenarios(), ids=lambda s: s.name)
def test_every_attack_reaches_the_level_it_reaches_today(scenario: Scenario) -> None:
    new = _peak_of(scenario, ReachEngine)
    if scenario.name in ONLY_KNOCKS:
        assert new == 1
    else:
        assert new >= _peak_of(scenario, Engine)


def _requests(*tactics: str, asked: bool = True) -> list[Input]:
    """Exploits from different outside addresses against one machine, within a day."""
    extra: dict[str, Any] = {"actor_request": True} if asked else {}
    return [
        event(
            T0 + timedelta(hours=i),
            "firewall",
            type="suricata.attempted_administrator_privilege_gain",
            severity=70,
            actor=f"203.0.113.{i + 1}",
            target="192.0.2.80",
            attack_tactic=tactic,
            **extra,
        )
        for i, tactic in enumerate(tactics)
    ]


def test_scanners_whose_rules_name_later_tactics_are_still_knocks() -> None:
    seen = _requests("discovery", "initial-access", "lateral-movement")
    pipeline = Pipeline(CONFIG, RULES, ReachEngine)
    hits = [
        a.input
        for a in pipeline.feed_all([*_tools("firewall"), *seen])
        if isinstance(a.input, EventSeen) and a.input.category == "correlation"
    ]
    assert [h.type for h in hits] == ["corr.tactic_progression_on_asset"]
    assert pipeline.engine.level == 1


def test_without_a_direction_the_same_alerts_count() -> None:
    seen = _requests("discovery", "initial-access", "lateral-movement", asked=False)
    assert _peak([*_tools("firewall"), *seen]) >= 2


# --- how it works ----------------------------------------------------------------------------


def test_knocks_weigh_again_when_a_pattern_shows_someone_got_in() -> None:
    def sign_in(second: int, outcome: str) -> EventSeen:
        return event(
            T0 + timedelta(seconds=second),
            "firewall",
            category="authentication",
            type="vpn.login",
            severity=40,
            outcome=outcome,
        )

    pipeline = Pipeline(CONFIG, RULES, ReachEngine)
    pipeline.feed_all([*_tools("firewall"), *(sign_in(10 * i, "failure") for i in range(30))])
    engine = pipeline.engine
    assert isinstance(engine, ReachEngine)
    assert engine.level == 1
    assert engine.state.signals == {}
    assert engine.knocks_before(T0 + timedelta(minutes=5)) == 30
    pipeline.feed(sign_in(600, "success"))
    assert engine.level == 3
    assert len(engine.aside) < 30  # those behind the pattern are back
    parts = engine.make_up(T0 + timedelta(minutes=10))
    assert {p["part"] for p in parts} == {"source", "traffic:attempt", "traffic:sign"}


def test_a_network_tool_and_a_machine_tool_are_two_facts() -> None:
    items = [(m, "inside", 95, 1, "host-a") for m in range(0, 50, 5)]
    seen = [*_seen("ids", items), *_seen("endpoint", items)]
    assert _peak([*_tools("ids", "endpoint"), *seen]) == 4
    seen = [*_seen("ids", items), *_seen("firewall", items)]
    assert _peak([*_tools("ids", "firewall"), *seen]) == _peak([*_tools("ids"), *seen[:10]])


def test_a_dismissed_knock_does_not_come_back() -> None:
    e = ReachEngine(CONFIG)
    knock = event(T0, "ids")
    for inp in [*_tools("ids"), knock]:
        e.apply(inp)
    assert set(e.aside) == {knock.event_id}
    e.apply(EventDismissed(at=T0, event_ids=(knock.event_id,), category="test", by="u"))
    assert not e.aside


def test_every_rule_knocks_can_complete_is_a_rule() -> None:
    assert set(PLACED) >= KNOCK_RULES


@settings(max_examples=40, deadline=None)
@given(items=traffic, cut=st.integers(0, 20))
def test_a_restart_changes_nothing(items: list[Any], cut: int) -> None:
    inputs = sorted(
        [*_tools("ids", "firewall"), *_seen("ids", items), *_seen("firewall", items)],
        key=lambda i: i.at,
    )
    inputs += ticks(inputs[-1].at, 80, 240)
    whole = ReachEngine(CONFIG)
    for inp in inputs:
        whole.apply(inp)
    first = ReachEngine(CONFIG)
    for inp in inputs[:cut]:
        first.apply(inp)
    second = ReachEngine.restore(CONFIG, first.snapshot())
    for inp in inputs[cut:]:
        second.apply(inp)
    assert second.snapshot() == whole.snapshot()


def test_the_weights_add_up_to_what_counted() -> None:
    e = ReachEngine(CONFIG)
    items = [(m, "inside", 70, m % 3 + 1, "host-a") for m in range(0, 60, 7)]
    for inp in sorted(
        [*_tools("ids", "firewall"), *_seen("ids", items), *_seen("firewall", items[:4])],
        key=lambda i: i.at,
    ):
        e.apply(inp)
    now = T0 + timedelta(hours=1)
    total = sum(points for points, _ in e._evidence_parts(now)["host-a"].values())
    assert sum(e._weights(now).values()) == pytest.approx(total)


def test_a_loud_machine_does_not_hide_one_with_two_facts() -> None:
    items = [(m, "inside", 95, 1, "host-a") for m in range(0, 50, 5)]
    loud = [replace(e, target="host-b") for e in _seen("deception2", items * 3)]
    seen = [*_seen("ids", items), *_seen("endpoint", items)]
    tools = _tools("ids", "endpoint", "deception2")
    assert _peak([*tools, *seen]) == 4
    assert _peak([*tools, *seen, *loud]) == 4


# --- going on from the other count -----------------------------------------------------------


def _state(engine: ReachEngine) -> dict[str, Any]:
    kept = ("signals", "aside", "behind", "traffic")
    return {k: v for k, v in engine.snapshot().items() if k in kept}


@pytest.mark.parametrize("scenario", load_scenarios(), ids=lambda s: s.name)
def test_it_goes_on_from_the_other_count_as_if_it_had_counted_from_the_start(
    scenario: Scenario,
) -> None:
    config = config_for(CONFIG, scenario)
    inputs = _Builder(scenario).inputs()
    before, whole = (Pipeline(config, RULES, count) for count in (Engine, ReachEngine))
    applied = before.feed_all(inputs)
    whole.feed_all(inputs)
    seen = [a.input for a in applied if isinstance(a.input, EventSeen)]
    members = {
        a.input.event_id: a.input.members
        for a in applied
        if isinstance(a.input, CorrelationRefreshed)
    }
    engine = ReachEngine.adopt(before.engine, seen, members, lambda _name: None)
    assert isinstance(whole.engine, ReachEngine)
    assert _state(engine) == _state(whole.engine)
    assert engine.level == before.engine.level  # it moves with the next input, not now
    assert engine.state.triggers == before.engine.state.triggers


def test_what_is_no_longer_kept_counts_as_a_sign() -> None:
    before = Pipeline(CONFIG, RULES, Engine)
    before.feed_all([*_tools("firewall"), *_requests("discovery", "initial-access")])
    engine = ReachEngine.adopt(before.engine, [], {}, lambda _name: None)
    assert set(engine.state.signals) == set(before.engine.state.signals)
    assert {stage for stage, _actor in engine.traffic.values()} == {"sign"}


def test_a_scan_that_names_a_late_tactic_does_not_take_level_4_to_5() -> None:
    decoy = event(T0, "canary", category="honeypot", severity=90, actor="192.0.2.9")
    for asked, level in ((True, 4), (False, 5)):
        scan = _requests("lateral-movement", asked=asked)
        late = [replace(i, at=T0 + timedelta(minutes=5)) for i in scan]
        assert _peak([*_tools("firewall", "deception"), decoy, *late]) == level


def test_the_configuration_chooses_the_count() -> None:
    other = CONFIG.model_copy(update={"count": "sources"})
    assert type(Pipeline(CONFIG, RULES).engine) is ReachEngine
    assert type(Pipeline(other, RULES).engine) is Engine
    assert other.version_hash != CONFIG.version_hash
