"""Rules built on other rules' hits (ADR 0019, "asset, zone, chains and a memory budget"):
depth 1, no cycles, hits only and never refreshes, group fields on both sides."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml

from teufelsberg.config import ConfigError
from teufelsberg.engine.correlation.coverage import Feeder, rule_status
from teufelsberg.engine.correlation.evaluator import Correlator, CorrEvent, Hit, Refreshed
from teufelsberg.engine.correlation.rules import load_rules, parse_rule
from teufelsberg.engine.correlation.sigma import to_sigma
from teufelsberg.engine.correlation.testing import run_rule_tests

T0 = datetime(2026, 3, 1, 12, 0, tzinfo=UTC)
LIBRARY = load_rules(None)
BY_ID = {r.id: r for r in LIBRARY}
CHAIN = "corr.burst_then_success"


def _auth(i: int, outcome: str, actor: str = "198.51.100.66", minutes: float = 0) -> CorrEvent:
    return CorrEvent(
        T0 + timedelta(seconds=10 * i, minutes=minutes),
        f"{outcome}-{i}-{minutes}",
        {
            "category": "authentication",
            "attributes.outcome": outcome,
            "actor": actor,
            "source_class": "firewall",
        },
    )


def _run(c: Correlator, events: list[CorrEvent]) -> list[Any]:
    out: list[Any] = []
    for e in events:
        out += c.apply(e)
    return out


def test_a_burst_then_a_success_is_a_chain_hit() -> None:
    c = Correlator(LIBRARY)
    out = _run(c, [_auth(i, "failure") for i in range(30)] + [_auth(31, "success")])
    hits = [r.rule_id for r in out if isinstance(r, Hit)]
    assert hits == ["corr.authentication_failure_burst", CHAIN]
    chain = next(r for r in out if isinstance(r, Hit) and r.rule_id == CHAIN)
    burst = next(r for r in out if isinstance(r, Hit) and r.rule_id != CHAIN)
    assert burst.hit_id in chain.event_ids  # the chain points at the hit it built on
    assert dict(chain.group) == {"actor": "198.51.100.66"}


def test_a_success_without_a_burst_is_no_chain_hit() -> None:
    c = Correlator(LIBRARY)
    out = _run(c, [_auth(i, "failure") for i in range(3)] + [_auth(4, "success")])
    assert not [r for r in out if isinstance(r, Hit)]


def test_another_actors_success_does_not_complete_the_chain() -> None:
    c = Correlator(LIBRARY)
    events = [_auth(i, "failure") for i in range(25)] + [_auth(26, "success", "198.51.100.67")]
    assert CHAIN not in [r.rule_id for r in _run(c, events) if isinstance(r, Hit)]


def _counting_chain() -> Any:
    """Fires on two burst hits of the same actor: only hits may count, never refreshes."""
    return parse_rule(
        {
            "schema_version": 1,
            "id": "corr.two_bursts",
            "title": "two bursts",
            "detections": {"x": {"s": {"category": "network"}, "condition": "s"}},
            "correlation": {
                "type": "event_count",
                "rules": ["corr.authentication_failure_burst"],
                "group-by": ["actor"],
                "timespan": "1d",
                "condition": {"gte": 2},
            },
        }
    )


def test_a_refresh_never_feeds_a_chain() -> None:
    rules = [BY_ID["corr.authentication_failure_burst"], _counting_chain()]
    c = Correlator(rules)
    out = _run(c, [_auth(i, "failure") for i in range(80)])  # one hit, then refreshes
    assert any(isinstance(r, Refreshed) for r in out)
    assert [r.rule_id for r in out if isinstance(r, Hit)] == ["corr.authentication_failure_burst"]
    # a second attack after the window: a new hit, and the chain counts two
    later = [_auth(i, "failure", minutes=24 * 60 - 60) for i in range(25)]
    out = _run(c, later)
    assert "corr.two_bursts" in [r.rule_id for r in out if isinstance(r, Hit)]


def test_a_base_event_never_matches_a_rule_step_and_a_hit_never_matches_a_detection() -> None:
    rule = parse_rule(
        {
            "schema_version": 1,
            "id": "corr.odd",
            "title": "odd",
            "detections": {
                "anything": {"decoy": {"source_class": "deception"}, "condition": "not decoy"}
            },
            "correlation": {
                "type": "temporal",
                "rules": ["corr.authentication_failure_burst", "anything"],
                "group-by": ["actor"],
                "timespan": "1h",
            },
        }
    )
    c = Correlator([BY_ID["corr.authentication_failure_burst"], rule])
    # failures from a decoy-class source: they feed the burst but are not "anything";
    # the burst's hit has no source class, so only a wrong match would complete the pair
    events = [
        CorrEvent(e.at, e.event_id, {**e.fields, "source_class": "deception"})
        for e in (_auth(i, "failure") for i in range(20))
    ]
    out = _run(c, events)
    assert "corr.authentication_failure_burst" in [r.rule_id for r in out if isinstance(r, Hit)]
    assert "corr.odd" not in [r.rule_id for r in out if isinstance(r, Hit)]


def _write(tmp: Path, docs: list[dict[str, Any]]) -> Path:
    for d in docs:
        (tmp / f"{d['id'].removeprefix('corr.')}.yaml").write_text(yaml.safe_dump(d))
    return tmp


def _base(rid: str = "corr.base", group_by: tuple[str, ...] = ("actor",)) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "id": rid,
        "title": rid,
        "detections": {"n": {"s": {"category": "network"}, "condition": "s"}},
        "correlation": {
            "type": "event_count",
            "rules": ["n"],
            "group-by": list(group_by),
            "timespan": "1h",
            "condition": {"gte": 2},
        },
    }


def _chain(rid: str, ref: str, group_by: tuple[str, ...] = ("actor",)) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "id": rid,
        "title": rid,
        "detections": {"n": {"s": {"category": "network"}, "condition": "s"}},
        "correlation": {
            "type": "temporal",
            "rules": [ref, "n"],
            "group-by": list(group_by),
            "timespan": "1h",
        },
    }


@pytest.mark.parametrize(
    ("docs", "message"),
    [
        ([_chain("corr.c", "corr.missing")], "names corr.missing, which is not loaded"),
        (
            [_base(), _chain("corr.c1", "corr.base"), _chain("corr.c2", "corr.c1")],
            "names corr.c1, which is itself built on other rules",
        ),
        ([_chain("corr.c", "corr.c")], "names itself"),
        (
            [_base(group_by=("target",)), _chain("corr.c", "corr.base", ("actor",))],
            "groups by actor, which corr.base does not group by",
        ),
    ],
)
def test_guards_stop_the_load_with_one_line(
    tmp_path: Path, docs: list[dict[str, Any]], message: str
) -> None:
    with pytest.raises(ConfigError) as exc:
        load_rules(_write(tmp_path, docs))
    assert message in str(exc.value)
    assert "\n" not in str(exc.value)


def test_the_shipped_chain_examples_run_with_the_rules_they_name() -> None:
    assert run_rule_tests(BY_ID[CHAIN], LIBRARY) == []


def test_the_sigma_export_names_the_rule_it_builds_on() -> None:
    (*_, correlation) = to_sigma(BY_ID[CHAIN])
    assert correlation["correlation"]["rules"][0] == "authentication_failure_burst"
    (*_, base) = to_sigma(BY_ID["corr.authentication_failure_burst"])
    assert base["name"] == "authentication_failure_burst"


def test_a_chain_waits_while_the_rule_it_names_waits() -> None:
    crowdsec = Feeder("edge-detection", frozenset({"cve"}))
    fortigate = Feeder("firewall", frozenset({"outcome"}))
    need = rule_status(BY_ID[CHAIN], [crowdsec], LIBRARY)
    assert [n.detection for n in need] == ["corr.authentication_failure_burst", "success"]
    assert rule_status(BY_ID[CHAIN], [fortigate], LIBRARY) == []
