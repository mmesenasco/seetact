"""Correlator memory (ADR 0019, "asset, zone, chains and a memory budget"): groups keep
only the entries that can still complete their pattern, the worst case of the loaded
rules is measured, and it must fit the configured budget."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from teufelsberg.__main__ import main
from teufelsberg.config import ConfigError
from teufelsberg.engine.correlation.budget import check_budget, entries_bound, worst_case
from teufelsberg.engine.correlation.evaluator import (
    MAX_EVENT_IDS,
    Correlator,
    CorrEvent,
    Hit,
    Refreshed,
    Saturated,
)
from teufelsberg.engine.correlation.rules import load_rules, parse_rule

T0 = datetime(2026, 3, 1, 12, 0, tzinfo=UTC)
LIBRARY = load_rules(None)
BY_ID = {r.id: r for r in LIBRARY}


def _sequence_rule(ctype: str, steps: int, span_s: int) -> Any:
    names = [f"s{i}" for i in range(steps)]
    return parse_rule(
        {
            "schema_version": 1,
            "id": "corr.seq",
            "title": "seq",
            "detections": {n: {"x": {"type": n}, "condition": "x"} for n in names},
            "correlation": {
                "type": ctype,
                "rules": names,
                "group-by": ["actor"],
                "timespan": f"{span_s}s",
            },
            "max_events_per_group": 100_000,
        }
    )


def _reference(ctype: str, steps: int, span_s: int, events: list[tuple[int, int]]) -> list[int]:
    """The algorithm before pruning, with no bound: keep every entry in the window; after
    a completion drop only the completing event. Returns the indexes that completed."""
    names = [f"s{i}" for i in range(steps)]
    entries: list[tuple[int, str, int]] = []  # (t, step, index)
    fired = []
    for i, (t, s) in enumerate(events):
        entries = [e for e in entries if e[0] >= t - span_s]
        entries.append((t, names[s], i))
        if ctype == "temporal":
            ok = {e[1] for e in entries} >= set(names)
        else:
            want, last = 0, None
            for e in entries:
                if e[1] == names[want]:
                    want, last = want + 1, e
                    if want == steps:
                        break
            ok = want == steps and last is not None and last[2] == i
        if ok:
            fired.append(i)
            entries = [e for e in entries if e[2] != i]
    return fired


@settings(max_examples=300, deadline=None)
@given(
    ctype=st.sampled_from(["temporal", "temporal_ordered"]),
    steps=st.integers(2, 4),
    span_s=st.integers(5, 60),
    raw=st.lists(st.tuples(st.integers(0, 20), st.integers(0, 3)), min_size=1, max_size=60),
)
def test_pruning_never_changes_what_completes(
    ctype: str, steps: int, span_s: int, raw: list[tuple[int, int]]
) -> None:
    events, t = [], 0
    for gap, step in raw:
        t += gap
        events.append((t, step % steps))
    rule = _sequence_rule(ctype, steps, span_s)
    c = Correlator([rule])
    fired = []
    for i, (at, s) in enumerate(events):
        ev = CorrEvent(T0 + timedelta(seconds=at), f"e{i}", {"type": f"s{s}", "actor": "a"})
        if any(isinstance(r, Hit | Refreshed) for r in c.apply(ev)):
            fired.append(i)
        assert len(c.state[rule.id].groups.get("a", [])) <= entries_bound(rule)
    assert fired == _reference(ctype, steps, span_s, events)


def _network(i: int, actor: str = "198.51.100.9", target: str = "web") -> CorrEvent:
    return CorrEvent(
        T0 + timedelta(seconds=i),
        f"n{i}",
        {"category": "network", "source_class": "edge-detection", "actor": actor, "target": target},
    )


def test_a_flood_of_probes_keeps_one_entry_and_still_completes() -> None:
    rule = BY_ID["corr.access_after_probing"]
    c = Correlator([rule])
    out = []
    for i in range(3000):
        out += c.apply(_network(i))
    assert not any(isinstance(r, Saturated) for r in out)
    assert len(c.state[rule.id].groups["198.51.100.9"]) == 1
    success = CorrEvent(
        T0 + timedelta(seconds=3001),
        "ok",
        {"category": "authentication", "attributes.outcome": "success", "actor": "198.51.100.9"},
    )
    assert any(isinstance(r, Hit) for r in c.apply(success))


def test_one_value_repeated_keeps_one_entry() -> None:
    rule = BY_ID["corr.actor_many_assets"]
    c = Correlator([rule])
    out = []
    for i in range(3000):
        out += c.apply(_network(i))  # always the same target
    assert not any(isinstance(r, Saturated) for r in out)
    assert len(c.state[rule.id].groups["198.51.100.9"]) == 1


def test_an_open_hit_keeps_a_bounded_list_of_members() -> None:
    rule = BY_ID["corr.authentication_failure_burst"]
    c = Correlator([rule])
    for i in range(2000):  # one hit, then refreshes
        c.apply(
            CorrEvent(
                T0 + timedelta(seconds=i),
                f"f{i}",
                {"category": "authentication", "attributes.outcome": "failure", "actor": "a"},
            )
        )
    (open_hit,) = c.state[rule.id].open.values()
    assert len(open_hit.members) <= MAX_EVENT_IDS


def test_the_bounds_follow_the_shape_of_each_rule() -> None:
    assert entries_bound(BY_ID["corr.authentication_failure_burst"]) == 20
    assert entries_bound(BY_ID["corr.actor_many_assets"]) == 5
    assert entries_bound(BY_ID["corr.access_after_probing"]) == 2
    assert entries_bound(BY_ID["corr.deception_and_internal_evidence"]) == 2


def test_a_rule_has_at_most_ten_steps() -> None:
    with pytest.raises(ConfigError, match="at most 10"):
        _sequence_rule("temporal", 11, 60)


def test_the_shipped_library_fits_the_default_budget_with_room() -> None:
    report = worst_case(LIBRARY, sample=200)
    assert report.total_bytes < 768 * 2**20  # three quarters of the default, for one site
    check_budget(LIBRARY, budget_mib=1024)


def test_over_the_budget_the_service_does_not_start_and_says_why() -> None:
    with pytest.raises(ConfigError) as exc:
        check_budget(LIBRARY, budget_mib=16)
    text = str(exc.value)
    assert "\n" not in text
    assert "16 MiB" in text
    assert "per site" in text
    assert "corr." in text  # names the largest rules


def test_the_budget_is_per_site(ingest_settings: Any) -> None:
    """Many sites start with the default budget: each has its own correlator."""
    from starlette.testclient import TestClient

    from teufelsberg.app import create_app
    from teufelsberg.config import Settings

    data = ingest_settings().model_dump()
    data["sites"] = [{"name": f"site-{i}", "internal_networks": ["192.0.2.0/24"]} for i in range(5)]
    data["sources"] = []
    with TestClient(create_app(Settings.model_validate(data))) as c:
        assert c.get("/healthz").status_code == 200


def test_the_bench_reports_the_worst_case(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["rules", "bench", "--worst-case", "--sample", "50", "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert set(report["rules"]) == set(BY_ID)
    assert report["total_mib"] > 0
    for r in report["rules"].values():
        assert r["entries_per_group"] >= 1
        assert r["bytes_per_group"] > 0
