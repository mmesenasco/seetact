# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""A bench of labelled activity (``data/correlation_bench.yaml``): how well events of
several tools become one episode per fact (ADR 0037).

Two numbers, over pairs of events: joined and should not be, which hides an attack inside
another and must stay at zero; and apart and should not be, which costs a second look and
may only go down.

The same two numbers for campaigns (ADR 0077), over pairs of episodes, and how many of those
left apart are at least said to be suspected."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from itertools import combinations
from pathlib import Path
from typing import Any

import pytest

from teufelsberg.campaigns import Linker, facts_of
from teufelsberg.episodes import group
from teufelsberg.geoip import Organisation
from teufelsberg.yamlload import safe_load

T0 = datetime(2026, 12, 20, 9, 0, tzinfo=UTC)
CASES = safe_load((Path(__file__).parent / "data/correlation_bench.yaml").read_text())["cases"]
MISSED = 0  # pairs of one fact left apart, over the whole bench


def events_of(case: dict[str, Any]) -> list[dict[str, Any]]:
    """The case's events as the API returns them, with their labels."""
    out = []
    for n, e in enumerate(case["events"]):
        observed = T0 + timedelta(minutes=e["at"] + e.get("clock", 0))
        received = T0 + timedelta(minutes=e.get("arrives", e["at"]), seconds=n)
        out.append(
            {
                "id": f"e{n:03}",
                "site": "default",
                "source": e["tool"],
                "observed_at": observed.isoformat(),
                "received_at": received.isoformat(),
                "category": "network",
                "type": e["type"],
                "severity": 50,
                "actor": e["from"],
                "target": e["target"],
                "outcome": e.get("said"),
                "attributes": e.get("attributes") or {},
                "org": e.get("org"),
                "fact": e["fact"],
                "story": e["story"],
            }
        )
    return out


def score(case: dict[str, Any]) -> tuple[int, int]:
    """(joined and should not be, apart and should not be), in pairs of events."""
    episodes = group(events_of(case), since=T0 - timedelta(days=1), until=T0 + timedelta(days=1))
    where = {e["id"]: (ep["id"], e["fact"]) for ep in episodes for e in ep["items"]}
    wrong = missed = 0
    for (ep_a, fact_a), (ep_b, fact_b) in combinations(where.values(), 2):
        wrong += ep_a == ep_b and fact_a != fact_b
        missed += ep_a != ep_b and fact_a == fact_b
    return wrong, missed


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["name"])
def test_nothing_is_joined_that_should_not_be(case: dict[str, Any]) -> None:
    assert score(case)[0] == 0


def test_facts_left_apart_only_go_down() -> None:
    assert sum(score(c)[1] for c in CASES) == MISSED


def test_the_bench_can_fail() -> None:
    """The labels are read: a case labelled the other way round scores."""
    case = {"events": [{**e, "fact": str(i)} for i, e in enumerate(CASES[0]["events"])]}
    assert score(case) == (3, 0)


# --- campaigns -------------------------------------------------------------------------------

STORIES_MISSED = 0  # pairs of one story left apart, over the whole bench
STORIES_UNSAID = 0  # those of them that are not even said to be suspected


def _background(case: dict[str, Any]) -> list[dict[str, Any]]:
    b = case.get("background")
    if b is None:
        return []
    return [
        {
            "id": f"b{n:03}",
            "site": "default",
            "source": "ids",
            "observed_at": (T0 - timedelta(days=5, hours=-7 * n)).isoformat(),
            "received_at": (T0 - timedelta(days=5, hours=-7 * n)).isoformat(),
            "category": "network",
            "type": b["type"],
            "severity": 50,
            "actor": f"2001:db8:{n:x}::7",
            "target": "192.0.2.10",
            "attributes": b.get("attributes") or {},
            "org": b.get("org"),
        }
        for n in range(b["networks"])
    ]


def stories(case: dict[str, Any]) -> tuple[int, int, int]:
    """(joined and should not be, apart and should not be, of those not suspected)."""
    events = [*_background(case), *events_of(case)]
    orgs = {e["actor"]: e.get("org") for e in events}
    linker = Linker()
    said: set[frozenset[str]] = set()
    story: dict[str, str | None] = {}
    episodes = group(events, since=T0 - timedelta(days=8), until=T0 + timedelta(days=1))
    for ep in sorted(episodes, key=lambda e: e["first_seen_at"]):
        facts = facts_of(
            list(reversed(ep["items"])),
            ep["first_event_id"],
            organisation=lambda ip: Organisation(orgs[ip], "Example") if orgs[ip] else None,
        )
        assert facts is not None, ep["actor"]
        linker.add(facts)
        story[facts.id] = next((e["story"] for e in ep["items"] if "story" in e), None)
        found = linker.consider(facts.id)
        said |= {frozenset((facts.id, other)) for other, _why in found.suspected}
        if found.campaign is not None:
            linker.join(found.campaign, facts.id, facts.id)
        elif found.partner is not None:
            linker.join(f"c-{found.partner}", found.partner, found.partner)
            linker.join(f"c-{found.partner}", found.partner, facts.id)
    wrong = missed = unsaid = 0
    of = linker.campaign_of
    for a, b in combinations(sorted(story), 2):
        joined = a in of and of[a] == of.get(b)
        if story[a] is None or story[b] is None:
            wrong += joined and (story[a] is None) != (story[b] is None)
            continue
        wrong += joined and story[a] != story[b]
        if not joined and story[a] == story[b]:
            missed += 1
            unsaid += frozenset((a, b)) not in said
    return wrong, missed, unsaid


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["name"])
def test_no_two_stories_become_one_campaign(case: dict[str, Any]) -> None:
    assert stories(case)[0] == 0


def test_stories_left_apart_only_go_down() -> None:
    assert sum(stories(c)[1] for c in CASES) == STORIES_MISSED
    assert sum(stories(c)[2] for c in CASES) == STORIES_UNSAID
