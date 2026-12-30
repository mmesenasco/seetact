# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Why the level does not fall yet: what is said has to be what then happens."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from teufelsberg.engine.core import Engine
from teufelsberg.engine.correlation.rules import load_rules
from teufelsberg.engine.model import Acknowledge, LevelChanged, Tick
from teufelsberg.engine.pipeline import Pipeline
from teufelsberg.engine.scenarios import _Builder, config_for, load_scenarios
from teufelsberg.web.level_words import way_down

from .test_engine import CONFIG, T0, at, engine, event, run, ticks

HOUR = timedelta(hours=1)


def test_nothing_to_say_at_level_1() -> None:
    e = engine()
    assert e.way_down(at()) is None
    assert way_down(None, at()) is None


@pytest.mark.parametrize("scenario", load_scenarios(), ids=lambda s: s.name)
def test_what_it_says_is_what_happens(scenario: Any) -> None:
    """After every attack of the bench, with nothing new: each announced time is kept."""
    p = Pipeline(config_for(CONFIG, scenario), load_rules(None))
    p.feed_all(_Builder(scenario).inputs())
    e = p.engine
    assert e.state.last_tick is not None
    now = max(e.state.last_tick, T0 + timedelta(seconds=scenario.duration_s))
    step = timedelta(minutes=30)
    announced: datetime | None = None
    for _ in range(2 * 24 * 40):
        now += step
        before = e.level
        changes = [c for c in e.apply(Tick(at=now)) if isinstance(c, LevelChanged)]
        if changes:
            assert changes[0].to_level == before - 1
            if before < 5:
                assert announced is not None
                assert now - step < announced <= now
        way = e.way_down(now)
        if way is None:
            break
        assert way["to"] == e.level - 1
        if way["waits_for"] == "acknowledgement":
            e.apply(Acknowledge(at=now, by="u"))
        ends = way["at"] if way["waits_for"] == "time" else None
        announced = datetime.fromisoformat(ends) if ends else None
        if ends and changes == [] and before == e.level:
            assert announced is not None
            assert announced > now
    assert e.level <= 2


def _held(e: Engine, now: datetime) -> int:
    return e._scores(now, margin=True).score_level


def test_the_value_it_names_is_where_the_wait_begins() -> None:
    e = engine()
    run(e, *(event(at(minutes=i), "s-ids", severity=90, type=f"t{i}") for i in range(12)))
    run(e, *(event(at(minutes=i), "s-edr", severity=60, type=f"u{i}") for i in range(4)))
    now = at(minutes=20)
    assert e.level >= 3
    way = e.way_down(now)
    assert way is not None
    assert way["waits_for"] == "scores"
    (below,) = way["below"].values()
    while _held(e, now) >= e.level:
        assert e._scores(now, margin=False).evidence * 1000 >= below - 1
        now += timedelta(minutes=1)
    assert e._scores(now, margin=False).evidence * 1000 <= below + 1


def test_a_trigger_holds_it_until_it_ends() -> None:
    e = engine()
    run(e, event(at(), "s-canary", category="honeypot"))
    way = e.way_down(at(minutes=1))
    assert way is not None
    assert (way["waits_for"], way["at"]) == ("trigger", at(hours=24).isoformat())
    run(e, *ticks(at(), hours=25))
    way = e.way_down(at(hours=25))
    assert way is not None
    assert way["waits_for"] == "time"


UTC_NOW = datetime(2026, 12, 30, 12, 0, tzinfo=UTC)


@pytest.mark.parametrize(
    ("way", "said"),
    [
        (
            {"waits_for": "scores", "below": {"evidence": 28000}, "wait_s": 86400},
            "It comes down to 2 when the evidence has been below 28 for 24 hours.",
        ),
        (
            {"waits_for": "scores", "below": {"risk": 20000}, "wait_s": 86400},
            "It comes down to 2 when the risk has been below 20 for 24 hours.",
        ),
        (
            {
                "waits_for": "scores",
                "below": {"evidence": 12000, "risk": 20000},
                "wait_s": 172800,
            },
            "It comes down to 2 when evidence is below 12 and risk below 20 for 48 hours.",
        ),
        (
            {"waits_for": "time", "at": (UTC_NOW + 3 * HOUR).isoformat(), "wait_s": 86400},
            "It is on its way down: level 2 at 15:00, if nothing new weighs.",
        ),
        (
            {"waits_for": "trigger", "at": None, "wait_s": 86400},
            "It cannot come down while a trigger without an end is in force.",
        ),
        (
            {"waits_for": "acknowledgement", "at": None, "wait_s": 0},
            "Level 5 stays until a person acknowledges it.",
        ),
    ],
)
def test_in_words(way: dict[str, Any], said: str) -> None:
    assert way_down({"to": 2, **way}, UTC_NOW) == said
