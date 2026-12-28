"""Level and confidence engine (ADR 0022): pure, deterministic, no I/O.

Scenarios use synthetic sources of every class, not only today's collectors: the
model is about kinds of source, never about products.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml
from hypothesis import given, settings
from hypothesis import strategies as st

from teufelsberg.config import ConfigError
from teufelsberg.engine.config import EngineConfig, load_engine_config, parse_engine_config
from teufelsberg.engine.core import Engine
from teufelsberg.engine.model import (
    Acknowledge,
    Change,
    ConfidenceChanged,
    EventDismissed,
    EventEscalated,
    EventSeen,
    Freshness,
    IncidentDeclared,
    Input,
    LevelChanged,
    SignalAdded,
    SignalExpired,
    SourceUpdate,
    Tick,
)

T0 = datetime(2026, 11, 1, tzinfo=UTC)
CONFIG = load_engine_config()
SOURCES = {
    "s-canary": "deception",
    "s-ids": "ids",
    "s-edr": "endpoint",
    "s-idp": "identity",
    "s-fw": "firewall",
    "s-edge": "edge-detection",
    "s-kev": "vulnerability-feed",
    "s-exp": "exposure",
    "s-ioc": "ioc-feed",
    "s-hook": "generic",
}
_n = 0


def at(**delta: float) -> datetime:
    return T0 + timedelta(**delta)


def event(
    when: datetime,
    source: str,
    *,
    category: str = "network",
    type: str = "alert",
    severity: int = 70,
    target: str | None = "host-a",
    actor: str | None = "203.0.113.7",
    **attributes: Any,
) -> EventSeen:
    global _n
    _n += 1
    return EventSeen(
        at=when,
        event_id=f"e{_n:06d}",
        source_id=source,
        category=category,
        type=type,
        severity=severity,
        actor=actor,
        target=target,
        attributes=attributes,
    )


def engine(config: EngineConfig = CONFIG, *, calibrated: bool = True) -> Engine:
    """All synthetic sources registered and fresh. ``calibrated`` skips the
    population period by starting the clock early."""
    e = Engine(config)
    start = T0 - timedelta(days=4) if calibrated else T0
    for sid, klass in SOURCES.items():
        e.apply(SourceUpdate(at=start, source_id=sid, name=sid, klass=klass))
        e.apply(Freshness(at=start, source_id=sid, status="ok"))
    e.apply(Tick(at=start))
    e.apply(Tick(at=T0 - timedelta(minutes=1)))  # after the gap, an on-time tick
    e.apply(Tick(at=T0))
    return e


def levels(changes: list[Change]) -> list[int]:
    return [c.to_level for c in changes if isinstance(c, LevelChanged)]


def run(e: Engine, *inputs: Input) -> list[Change]:
    out: list[Change] = []
    for inp in inputs:
        out.extend(e.apply(inp))
    return out


def ticks(start: datetime, hours: float, every_min: int = 30) -> list[Tick]:
    n = int(hours * 60 / every_min)
    return [Tick(at=start + timedelta(minutes=every_min * (i + 1))) for i in range(n)]


# --- configuration ------------------------------------------------------------------------


def _defaults() -> dict[str, Any]:
    text = (Path(__file__).parent.parent / "src/teufelsberg/engine/default.yaml").read_text()
    data: dict[str, Any] = yaml.safe_load(text)
    return data


def test_defaults_load_and_hash() -> None:
    assert CONFIG.classes["deception"].reliability == "A"
    assert len(CONFIG.version_hash) == 16
    changed = _defaults()
    changed["floor"] = 2.0
    assert parse_engine_config(changed).version_hash != CONFIG.version_hash


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.update(typo=1),
        lambda d: d["classes"].pop("generic"),
        lambda d: d["bands"].update(risk=[50, 25]),
        lambda d: d["triggers"].append(dict(d["triggers"][0])),  # duplicate id
        lambda d: d["triggers"][0].update(min_level=6),
        lambda d: d["hysteresis"]["dwell"].pop(4),
        lambda d: d.update(scanner_allowlist=["not-a-network"]),
    ],
)
def test_bad_configuration_is_refused_in_one_line(mutate: Any) -> None:
    data = _defaults()
    mutate(data)
    with pytest.raises(ConfigError) as exc:
        parse_engine_config(data)
    assert "\n" not in str(exc.value)


# --- starting -----------------------------------------------------------------------------


def test_first_computation_and_confidence() -> None:
    e = Engine(CONFIG)
    changes = run(e, Tick(at=T0))
    assert levels(changes) == [1]
    conf = [c for c in changes if isinstance(c, ConfidenceChanged)]
    assert conf[-1].to_state == "unknown"  # no source at all
    run(e, SourceUpdate(at=at(minutes=1), source_id="s-ids", name="ids", klass="ids"))
    assert e.confidence == "unknown"  # registered but never seen: no fresh source
    run(e, SourceUpdate(at=at(minutes=1), source_id="s-edr", name="edr", klass="endpoint"))
    run(e, Freshness(at=at(minutes=2), source_id="s-ids", status="ok"))
    # one fresh, one not heard from yet: the new source has not had a chance to speak
    assert e.confidence == "ok"
    run(e, Freshness(at=at(minutes=3), source_id="s-edr", status="ok"))
    assert e.confidence == "ok"


def test_a_new_source_is_silent_only_when_its_window_passes() -> None:
    """A source added to a site that is fine does not make it look worse before its first
    report; once its window passes without one, freshness marks it stale and it counts."""
    e = Engine(CONFIG)
    run(e, Tick(at=T0))
    run(e, SourceUpdate(at=at(minutes=1), source_id="s-ids", name="ids", klass="ids"))
    run(e, Freshness(at=at(minutes=1), source_id="s-ids", status="ok"))
    assert e.confidence == "ok"
    changes = run(e, SourceUpdate(at=at(minutes=2), source_id="s-feed", name="feed", klass="intel"))
    assert not [c for c in changes if isinstance(c, ConfidenceChanged)]  # no history line
    assert e.confidence == "ok"
    run(e, Freshness(at=at(hours=2), source_id="s-feed", status="stale"))
    assert e.confidence == "degraded"


def test_population_period_caps_scores_but_not_triggers() -> None:
    e = engine(calibrated=False)
    assert e.calibrating
    flood = [event(at(minutes=i), s, severity=95) for i in range(20) for s in ("s-ids", "s-edr")]
    run(e, *flood)
    assert e.level == 3  # corroborated high evidence, capped while calibrating
    run(e, *ticks(at(minutes=30), hours=25, every_min=60))
    assert not e.calibrating
    assert e.level == 4  # the cap lifts once the period ends
    e2 = engine(calibrated=False)
    run(e2, event(at(minutes=1), "s-canary", category="honeypot", type="ssh.login"))
    assert e2.level == 4  # a trigger is never capped


# --- dimensions, caps, corroboration --------------------------------------------------------


def test_risk_alone_never_exceeds_three() -> None:
    e = engine()
    kev = [
        event(at(minutes=i), "s-kev", category="vulnerability", type="kev.match", exposed=True)
        for i in range(200)
    ]
    run(e, *kev)
    assert e.level == 3
    assert e.explain(at(minutes=200))["risk"] <= 100_000


def test_one_source_is_capped_and_never_reaches_four() -> None:
    e = engine()
    run(e, *[event(at(seconds=i), "s-ids", severity=100) for i in range(1000)])
    explanation = e.explain(at(seconds=1000))
    assert explanation["evidence"] <= int(CONFIG.classes["ids"].cap * 1000) + 20_000
    assert e.level == 3  # high evidence, one source: no corroboration
    assert explanation["corroborating_sources"] == 1


def test_high_risk_with_one_evidence_source_is_three() -> None:
    """Matrix cell (medium evidence, high risk) is 4 only with corroboration."""
    e = engine()
    risk = [
        event(at(seconds=i), "s-kev", category="vulnerability", type="kev.baseline")
        for i in range(100)
    ]
    risk += [
        event(
            at(seconds=200 + i), "s-exp", category="network", type="exposure.service", severity=100
        )
        for i in range(100)
    ]
    risk += [event(at(seconds=300 + i), "s-ioc", severity=100) for i in range(50)]
    run(e, *risk)
    assert e.explain(at(seconds=360))["cell"][1] == "high"
    run(e, *[event(at(seconds=400 + i), "s-edr", severity=95) for i in range(50)])
    x = e.explain(at(seconds=450))
    assert (x["cell"], x["matrix_level"], x["corroborating_sources"]) == (["medium", "high"], 4, 1)
    assert e.level == 3
    run(e, *[event(at(seconds=500 + i), "s-ids", severity=95) for i in range(50)])
    assert e.level == 4


def test_two_independent_sources_reach_four() -> None:
    e = engine()
    run(e, *[event(at(minutes=i), s, severity=90) for i in range(30) for s in ("s-ids", "s-edr")])
    assert e.level == 4
    assert e.explain(at(minutes=30))["corroborating_sources"] >= 2


def test_many_entities_add_a_bounded_bonus() -> None:
    e = engine()
    one = [event(at(seconds=i), "s-edr", target="host-a", severity=90) for i in range(40)]
    run(e, *one)
    single = e.explain(at(seconds=40))["evidence"]
    spread = [
        event(at(seconds=100 + i), "s-ids", target=f"host-{i % 20}", severity=90) for i in range(40)
    ]
    run(e, *spread)
    assert single < e.explain(at(seconds=200))["evidence"] <= 100_000


def test_signals_decay_and_expire() -> None:
    e = engine()
    changes = run(e, event(at(), "s-hook", severity=40))
    added = [c for c in changes if isinstance(c, SignalAdded)]
    assert len(added) == 1
    later = run(e, *ticks(at(), hours=72, every_min=60))
    assert any(isinstance(c, SignalExpired) for c in later)
    assert e.explain(at(hours=72))["contributions"] == []


def test_escalation_updates_the_signal() -> None:
    e = engine()
    first = event(at(), "s-ids", severity=20)
    run(e, first)
    low = e.explain(at())["evidence"]
    run(e, EventEscalated(at=at(minutes=1), event_id=first.event_id, severity=100))
    assert e.explain(at(minutes=1))["evidence"] > low


# --- triggers ---------------------------------------------------------------------------------


def test_deception_interaction_is_level_four_at_once() -> None:
    e = engine()
    changes = run(e, event(at(), "s-canary", category="honeypot", type="ssh.login", severity=70))
    assert levels(changes) == [4]
    change = next(c for c in changes if isinstance(c, LevelChanged))
    assert change.reason_template == "level.rise.trigger"
    assert [t["id"] for t in change.explanation["triggers"]] == ["deception.interaction"]


def test_allowlisted_scanners_fire_no_deception_trigger() -> None:
    data = _defaults()
    data["scanner_allowlist"] = ["192.0.2.0/28"]
    e = engine(parse_engine_config(data))
    run(e, event(at(), "s-canary", category="honeypot", actor="192.0.2.5"))
    assert e.level == 1
    run(e, event(at(minutes=1), "s-canary", category="honeypot", actor="198.51.100.9"))
    assert e.level == 4


def test_risk_triggers_never_exceed_three() -> None:
    data = _defaults()
    data["triggers"][4]["min_level"] = 5  # vulnerability.exposed, a risk trigger
    e = engine(parse_engine_config(data))
    run(e, event(at(), "s-kev", category="vulnerability", type="kev.match", exposed=True))
    assert e.level == 3


def test_silent_critical_sensor_raises_to_two_and_degrades_confidence() -> None:
    e = engine()
    run(e, Freshness(at=at(), source_id="s-canary", status="stale"))
    assert e.level == 2
    assert e.confidence == "degraded"
    run(e, Freshness(at=at(minutes=5), source_id="s-canary", status="ok"))
    assert e.confidence == "ok"
    # the trigger is gone; the level comes down through hysteresis, not at once
    assert e.explain(at(minutes=5))["triggers"] == []


def test_a_non_critical_silent_source_only_degrades_confidence() -> None:
    e = engine()
    run(e, Freshness(at=at(), source_id="s-fw", status="error"))
    assert e.level == 1
    assert e.confidence == "degraded"


def test_late_tactic_at_four_is_five() -> None:
    e = engine()
    run(e, event(at(), "s-canary", category="honeypot"))
    assert e.level == 4
    run(e, event(at(minutes=1), "s-edr", attack_tactic="lateral-movement"))
    assert e.level == 5


def test_late_tactic_below_four_is_not_five() -> None:
    e = engine()
    run(e, event(at(), "s-edr", attack_tactic="lateral-movement", severity=40))
    assert e.level < 5


# --- the way down -----------------------------------------------------------------------------


def test_level_five_waits_for_a_person() -> None:
    e = engine()
    run(e, event(at(), "s-canary", category="honeypot", decoy_credential=True))
    assert e.level == 5
    run(e, *ticks(at(), hours=24 * 10, every_min=120))
    assert e.level == 5  # ten days later, still latched
    run(e, Acknowledge(at=at(days=10, minutes=1), by="admin"))
    run(e, Tick(at=at(days=10, minutes=2)))
    assert e.level == 4  # acknowledged: one step down


def test_acknowledgement_never_lowers_below_what_inputs_justify() -> None:
    e = engine()
    run(e, event(at(), "s-canary", category="honeypot", decoy_credential=True))
    run(e, Acknowledge(at=at(minutes=1), by="admin"), Tick(at=at(minutes=2)))
    assert e.level == 5  # the decoy-credential trigger still holds
    run(e, *ticks(at(minutes=2), hours=25))
    assert e.level == 4  # trigger expired, acknowledgement already given


def test_a_new_five_after_acknowledgement_needs_a_new_one() -> None:
    e = engine()
    run(e, event(at(), "s-canary", category="honeypot", decoy_credential=True))
    run(e, Acknowledge(at=at(minutes=1), by="admin"))
    run(e, event(at(minutes=2), "s-canary", category="honeypot", decoy_credential=True))
    run(e, *ticks(at(minutes=2), hours=24 * 5, every_min=120))
    assert e.level == 5


def test_declared_incident_is_five_until_acknowledged() -> None:
    e = engine()
    run(e, IncidentDeclared(at=at(), by="admin"))
    assert e.level == 5
    run(e, *ticks(at(), hours=48, every_min=120))
    assert e.level == 5
    run(e, Acknowledge(at=at(hours=49), by="admin"), Tick(at=at(hours=49, minutes=1)))
    assert e.level == 4


def test_descent_is_one_step_per_dwell() -> None:
    e = engine()
    run(e, event(at(), "s-canary", category="honeypot"))
    assert e.level == 4
    changes = run(e, *ticks(at(), hours=24 * 8, every_min=30))
    steps = [c for c in changes if isinstance(c, LevelChanged)]
    assert [s.to_level for s in steps] == [3, 2, 1]
    # trigger held 24 h, then 12 h below band before 4 -> 3, 24 h before 3 -> 2, 48 h before 2 -> 1
    assert steps[0].at >= at(hours=24 + 12)
    assert steps[1].at - steps[0].at >= timedelta(hours=24)
    assert steps[2].at - steps[1].at >= timedelta(hours=48)
    assert all(s.reason_template == "level.fall.dwell" for s in steps)


def test_rising_again_resets_the_dwell() -> None:
    e = engine()
    run(e, event(at(), "s-canary", category="honeypot"))
    run(e, *ticks(at(), hours=30))
    run(e, event(at(hours=30, minutes=1), "s-canary", category="honeypot"))
    run(e, *ticks(at(hours=30, minutes=1), hours=30))
    assert e.level == 4  # the second hit restarted the hold and the dwell


# --- explanation --------------------------------------------------------------------------------


def test_explanation_is_complete_and_marks_personal_entities() -> None:
    e = engine()
    changes = run(e, *[event(at(minutes=i), s) for i in range(10) for s in ("s-ids", "s-idp")])
    change = [c for c in changes if isinstance(c, LevelChanged)][-1]
    x = change.explanation
    for key in (
        "risk",
        "evidence",
        "cell",
        "matrix_level",
        "corroborating_sources",
        "triggers",
        "contributions",
        "neutral_values",
        "calibrating",
        "config_version",
    ):
        assert key in x
    assert "credibility_default=0.5" in x["neutral_values"]
    assert x["config_version"] == CONFIG.version_hash
    added = [c for c in changes if isinstance(c, SignalAdded)]
    assert all(a.entity == "host-a" and not a.entity_personal for a in added)
    no_target = run(e, event(at(minutes=20), "s-ids", target=None))
    (signal,) = [c for c in no_target if isinstance(c, SignalAdded)]
    assert signal.entity == "203.0.113.7"
    assert signal.entity_personal  # an actor: the runtime stores a vault token


# --- properties ---------------------------------------------------------------------------------

KINDS = ["event", "escalate", "fresh", "tick", "ack", "incident"]
STATUSES = ["ok", "stale", "error", "pending"]
CATEGORIES = ["network", "honeypot", "vulnerability", "authentication", "malware"]


@st.composite
def scenarios(draw: st.DrawFn) -> list[Input]:
    steps = draw(
        st.lists(
            st.tuples(
                st.integers(1, 6 * 3600),
                st.sampled_from(KINDS),
                st.sampled_from(sorted(SOURCES)),
                st.sampled_from(CATEGORIES),
                st.integers(0, 100),
                st.sampled_from(["a", "b", "c", None]),
                st.booleans(),
                st.sampled_from([None, "lateral-movement", "discovery"]),
                st.sampled_from(STATUSES),
            ),
            max_size=60,
        )
    )
    now = T0
    inputs: list[Input] = []
    seen: list[str] = []
    for i, (gap, kind, src, cat, sev, tgt, flag, tactic, status) in enumerate(steps):
        now = now + timedelta(seconds=gap)
        if kind == "event":
            attrs: dict[str, Any] = {}
            if flag:
                attrs["decoy_credential" if cat == "honeypot" else "exposed"] = True
            if tactic:
                attrs["attack_tactic"] = tactic
            ev = EventSeen(
                at=now,
                event_id=f"p{i}",
                source_id=src,
                category=cat,
                type="kev.match" if cat == "vulnerability" else "x",
                severity=sev,
                target=tgt,
                actor="198.51.100.1",
                attributes=attrs,
            )
            seen.append(ev.event_id)
            inputs.append(ev)
        elif kind == "escalate" and seen:
            inputs.append(EventEscalated(at=now, event_id=seen[-1], severity=sev))
        elif kind == "fresh":
            inputs.append(Freshness(at=now, source_id=src, status=status))  # type: ignore[arg-type]
        elif kind == "ack":
            inputs.append(Acknowledge(at=now, by="admin"))
        elif kind == "incident" and flag and sev > 90:
            inputs.append(IncidentDeclared(at=now, by="admin"))
        else:
            inputs.append(Tick(at=now))
    return inputs


def _replay(inputs: list[Input]) -> tuple[Engine, list[Change]]:
    e = engine()
    return e, run(e, *inputs)


@settings(max_examples=150, deadline=None)
@given(scenarios())
def test_same_inputs_same_outputs(inputs: list[Input]) -> None:
    assert _replay(inputs)[1] == _replay(inputs)[1]


@settings(max_examples=150, deadline=None)
@given(scenarios())
def test_descent_rules_hold(inputs: list[Input]) -> None:
    _, changes = _replay(inputs)
    acks = [i.at for i in inputs if isinstance(i, Acknowledge)]
    reached: dict[int, datetime] = {}
    previous: LevelChanged | None = None
    for c in changes:
        if not isinstance(c, LevelChanged):
            continue
        if previous is not None and c.to_level < previous.to_level:
            assert previous.to_level - c.to_level == 1  # one step at a time
            if previous.to_level == 5:
                assert any(previous.at <= a <= c.at for a in acks)  # a person allowed it
            else:
                dwell = CONFIG.hysteresis.dwell[previous.to_level]  # type: ignore[index]
                assert c.at - previous.at >= timedelta(seconds=dwell)
        rising = previous is None or c.to_level > previous.to_level
        if rising and c.to_level >= 4 and not c.explanation["triggers"]:
            assert c.explanation["corroborating_sources"] >= 2
        reached[c.to_level] = c.at
        previous = c


@settings(max_examples=100, deadline=None)
@given(scenarios())
def test_risk_sources_alone_stay_at_three_or_below(inputs: list[Input]) -> None:
    risk_only = [
        i
        for i in inputs
        if not isinstance(i, (EventSeen, EventEscalated, IncidentDeclared, Freshness))
        or (isinstance(i, EventSeen) and i.source_id == "s-kev")
    ]
    e, _ = _replay(risk_only)
    assert e.level <= 3


@settings(max_examples=100, deadline=None)
@given(scenarios())
def test_a_stale_source_never_lowers_the_level(inputs: list[Input]) -> None:
    e = engine()
    for inp in inputs:
        if isinstance(inp, Freshness) and inp.status != "ok":
            # compared with the same moment without the news (time alone may end a
            # dwell), the silence never makes the level lower
            without = Engine.restore(CONFIG, e.snapshot())
            without.apply(Tick(at=inp.at))
            e.apply(inp)
            assert e.level >= without.level
            if inp.status in ("stale", "error"):  # pending: not heard from yet, see above
                assert e.confidence != "ok"
        else:
            e.apply(inp)


def test_every_shipped_plugin_declares_a_known_class() -> None:
    from teufelsberg.plugins.registry import available_plugins

    for name, plugin in available_plugins().items():
        assert plugin.source_class in CONFIG.classes, name


# --- virtual sources, snapshots, schema version ------------------------------


def test_correlation_is_weighted_but_never_corroborates_or_counts_for_confidence() -> None:
    e = engine()
    run(
        e,
        SourceUpdate(
            at=at(), source_id="corr", name="correlation", klass="correlation", virtual=True
        ),
    )
    assert e.confidence == "ok"  # a virtual source is not a sensor
    run(e, *[event(at(seconds=i), "corr", severity=90) for i in range(30)])
    run(e, *[event(at(seconds=100 + i), "s-ids", severity=90) for i in range(30)])
    x = e.explain(at(seconds=200))
    assert any(c["source"] == "correlation" for c in x["contributions"])  # it weighs
    assert x["corroborating_sources"] == 1  # but derived signals never corroborate
    assert e.level == 3


def test_engine_config_declares_its_field_catalogue_version() -> None:
    assert CONFIG.schema_version == 1
    data = _defaults()
    data["schema_version"] = 99
    with pytest.raises(ConfigError, match="schema_version"):
        parse_engine_config(data)
    data = _defaults()
    del data["schema_version"]
    with pytest.raises(ConfigError):
        parse_engine_config(data)


@settings(max_examples=60, deadline=None)
@given(scenarios(), st.integers(0, 60))
def test_snapshot_and_restore_resume_exactly(inputs: list[Input], cut: int) -> None:
    import json

    cut = min(cut, len(inputs))
    straight = engine()
    expected = run(straight, *inputs)
    first = engine()
    head = run(first, *inputs[:cut])
    data = json.loads(json.dumps(first.snapshot()))  # through JSON, as stored
    resumed = Engine.restore(CONFIG, data)
    assert head + run(resumed, *inputs[cut:]) == expected
    assert resumed.snapshot() == straight.snapshot()


def test_corroboration_counts_sources_behind_the_driving_entity() -> None:
    """Two sources on two different assets do not corroborate each other."""
    e = engine()
    risk = [
        event(at(seconds=i), "s-kev", category="vulnerability", type="kev.baseline")
        for i in range(100)
    ]
    risk += [
        event(
            at(seconds=200 + i), "s-exp", category="network", type="exposure.service", severity=100
        )
        for i in range(100)
    ]
    risk += [event(at(seconds=300 + i), "s-ioc", severity=100) for i in range(50)]
    run(e, *risk)
    run(e, *[event(at(seconds=400 + i), "s-ids", severity=90, target="srv-1") for i in range(50)])
    run(e, *[event(at(seconds=500 + i), "s-edr", severity=60, target="pc-9") for i in range(50)])
    assert e.explain(at(seconds=600))["corroborating_sources"] == 1
    assert e.level == 3
    run(e, *[event(at(seconds=700 + i), "s-edr", severity=90, target="srv-1") for i in range(50)])
    assert e.level == 4  # now both sources are behind srv-1


def test_weak_signals_never_weigh_as_much_as_a_strong_one() -> None:
    """ADR 0022 as amended: a source's cap scales with its strongest active signal."""
    weak = engine()
    run(weak, *[event(at(seconds=i), "s-edr", severity=20) for i in range(500)])
    weak_score = weak.explain(at(seconds=500))["evidence"]
    assert weak_score <= int(CONFIG.classes["endpoint"].cap * 0.20 * 1000)  # K x 20/100
    strong = engine()
    run(strong, *[event(at(seconds=i), "s-edr", severity=90) for i in range(3)])
    assert strong.explain(at(seconds=3))["evidence"] > weak_score
    assert weak.level == 1  # noise alone stays normal


# --- dismissal (ADR 0030) -----------------------------------------------------------------


def test_dismissing_a_decoy_test_lowers_the_level_at_once() -> None:
    e = engine()
    hit = event(at(), "s-canary", category="honeypot", type="ssh.login")
    run(e, hit)
    assert e.level == 4
    changes = run(
        e,
        EventDismissed(at=at(minutes=5), event_ids=(hit.event_id,), category="test", by="admin"),
    )
    assert levels(changes) == [1]  # no dwell: a person said the cause was not real
    change = next(c for c in changes if isinstance(c, LevelChanged))
    assert change.reason_template == "level.fall.dismissed"
    assert change.reason_params["category"] == "test"
    assert change.reason_params["dismissed"] == 1
    assert change.reason_params["by"] == "admin"  # a user id in the product, resolved at read time
    assert any(isinstance(c, SignalExpired) and c.event_id == hit.event_id for c in changes)
    assert e.explain(at(minutes=6))["triggers"] == []
    # a later real hit is level 4 again
    run(e, event(at(hours=1), "s-canary", category="honeypot", type="ssh.login"))
    assert e.level == 4


def test_dismissing_keeps_what_other_events_justify() -> None:
    e = engine()
    test_hit = event(at(), "s-canary", category="honeypot", target="host-a")
    real_hit = event(at(minutes=1), "s-canary", category="honeypot", target="host-b")
    run(e, test_hit, real_hit)
    run(
        e, EventDismissed(at=at(minutes=5), event_ids=(test_hit.event_id,), category="test", by="a")
    )
    assert e.level == 4  # the other decoy hit still fires its trigger


def test_dismissing_never_releases_level_five() -> None:
    e = engine()
    run(e, IncidentDeclared(at=at(), by="admin"))
    hit = event(at(minutes=1), "s-canary", category="honeypot")
    run(e, hit)
    run(e, EventDismissed(at=at(minutes=5), event_ids=(hit.event_id,), category="test", by="a"))
    assert e.level == 5  # only the acknowledgement releases the latch


def test_dismissing_unknown_events_changes_nothing() -> None:
    e = engine()
    changes = run(
        e, EventDismissed(at=at(), event_ids=("nope",), category="false_positive", by="a")
    )
    assert levels(changes) == []
    assert e.level == 1


def test_dismissal_survives_snapshot_and_restore() -> None:
    e = engine()
    hit = event(at(), "s-canary", category="honeypot")
    run(
        e, hit, EventDismissed(at=at(minutes=1), event_ids=(hit.event_id,), category="test", by="a")
    )
    restored = Engine.restore(CONFIG, e.snapshot())
    assert restored.level == 1
    assert hit.event_id not in restored.state.signals


def test_reason_names_the_person_only_when_resolved() -> None:
    from teufelsberg.engine.reasons import describe

    params = {"from": 4, "to": 1, "dismissed": 2, "category": "test", "by": "u-1"}
    assert "after a person dismissed" in describe("level.fall.dismissed", params)
    assert "after user mario dismissed 2 events as a test" in describe(
        "level.fall.dismissed", {**params, "who": "mario"}
    )
    ack = describe("level.fall.acknowledged", {"by": "u-1", "who": "mario"})
    assert ack == "The level fell from 5 to 4 after user mario acknowledged the incident."


# --- explanations: the cause first, roles and what each signal counts (plan PR A) ----------


def test_the_trigger_event_is_kept_however_weak() -> None:
    e = engine()
    strong = [
        event(at(seconds=i), "s-edge", severity=90, target=f"site-{i}", actor=f"198.51.100.{i}")
        for i in range(25)
    ]
    decoy = event(
        at(seconds=30),
        "s-canary",
        category="honeypot",
        severity=40,
        target="nas-backup",
        actor="192.0.2.1",
    )
    run(e, *strong, decoy)
    x = e.explain(at(seconds=31))
    assert [t["ref"] for t in x["triggers"]] == [decoy.event_id]
    first = x["contributions"][0]
    assert (first["signal"], first["cause"], first["entity_role"]) == (
        decoy.event_id,
        True,
        "target",
    )
    assert len(x["contributions"]) == 21  # the cause, then the top 20
    rest = [c["decayed"] for c in x["contributions"][1:]]
    assert rest == sorted(rest, reverse=True)
    assert not any(c["cause"] for c in x["contributions"][1:])


def test_roles_and_counted_points() -> None:
    e = engine()
    run(
        e,
        event(at(), "s-edge", severity=80, target=None, actor="203.0.113.9"),
        event(at(seconds=1), "s-edge", severity=80, target=None, actor=None),
        event(at(seconds=2), "s-ids", severity=60, target="host-a"),
        event(at(seconds=3), "s-ids", severity=60, target="host-a", type="other"),
    )
    x = e.explain(at(seconds=4))
    roles = sorted(c["entity_role"] for c in x["contributions"])
    assert roles == ["actor", "source", "target", "target"]
    ids_rows = [c for c in x["contributions"] if c["source"] == "s-ids"]
    # two signals of one source on one target: together they count the capped value,
    # never more than their raw points
    assert sum(c["weight"] for c in ids_rows) <= sum(c["decayed"] for c in ids_rows)
    assert all(c["weight"] > 0 for c in x["contributions"])
    for c in x["contributions"]:
        assert c["weight"] <= c["decayed"]


def test_replay_accepts_rows_recorded_before_causes_came_first() -> None:
    from teufelsberg.engine.replay import StoredChange, _compare

    strong = [(f"e{i:02d}", 90_000 - i * 1000) for i in range(25)]
    cause = ("decoy", 70_500)  # sixth strongest: inside the old top 20
    old = tuple(sorted([*strong, cause], key=lambda c: (-c[1], c[0]))[:20])
    new = (cause, *[c for c in sorted(strong, key=lambda c: (-c[1], c[0]))][:20])
    recorded = StoredChange("level", T0, 1, 4, "level.rise.trigger", (), old, legacy=True)
    replayed = StoredChange("level", T0, 1, 4, "level.rise.trigger", (), new)
    assert _compare([recorded], [replayed]) == []
    current = StoredChange("level", T0, 1, 4, "level.rise.trigger", (), new)
    assert _compare([current], [replayed]) == []
    changed = StoredChange("level", T0, 1, 4, "level.rise.trigger", (), old)
    assert _compare([changed], [replayed]) == [
        "change 1 (level at 2026-11-01T00:00:00+00:00): contributions differ"
    ]
