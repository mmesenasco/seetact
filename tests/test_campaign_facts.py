# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""A campaign as facts for the AI roles and the case report (ADR 0077, amendment of
2026-12-28): counts, times and kinds of reasons, no address and no value."""

from __future__ import annotations

import json
from typing import Any

from starlette.testclient import TestClient

from teufelsberg.ai.episode_input import TIES
from teufelsberg.ai.episode_source import load_episode
from teufelsberg.ai.reporting import build_input
from teufelsberg.campaigns import MEDIUM, STRONG
from teufelsberg.web.case_report import TIED

from .ingest_support import call, runtime_of
from .test_campaigns import _episodes, _sweep, _visit, client  # noqa: F401

ACTOR, NEAR = "203.0.113.5", "203.0.113.77"


def _input(c: TestClient, event: str) -> Any:
    async def go() -> Any:
        episode = await load_episode(runtime_of(c), event)
        assert episode is not None
        return episode.triage_input()

    return call(c, go)


def test_every_reason_has_words() -> None:
    assert set(TIES) == set(TIED) == {*STRONG, *MEDIUM, "person"}


def test_the_model_reads_the_visits_before(client: TestClient) -> None:  # noqa: F811
    for hours in (30, 12, 2):
        _visit(client, ACTOR, hours, target="web")
    _sweep(client)
    built = _input(client, _episodes(client)[0]["first_event_id"])
    story = built.payload["episode"]["campaign"]
    assert (story["episodes"], story["addresses"], story["hours"]) == (3, 1, 28)
    assert story["tied_by"][0] == "the same address came back"
    assert story["joined_by"] == "seetact's written rules"
    assert [(e["minutes_from_this_one"], e["same_address"]) for e in story["nearest_episodes"]] == [
        (-28 * 60, True),
        (-10 * 60, True),
    ]
    notes = " ".join(built.payload["episode"]["notes"])
    assert "one of 3 of a campaign, from one address over 28 hours" in notes
    assert "not that they got in" in notes
    assert ACTOR not in built.text


def test_an_episode_alone_has_no_campaign(client: TestClient) -> None:  # noqa: F811
    _visit(client, ACTOR, 2)
    _sweep(client)
    episode = _input(client, _episodes(client)[0]["first_event_id"]).payload["episode"]
    assert "campaign" not in episode
    assert "maybe_related_episodes" not in episode


def test_a_suspected_relation_is_a_count_and_nothing_more(
    client: TestClient,  # noqa: F811
) -> None:
    _visit(client, ACTOR, 5, target="web")
    _visit(client, NEAR, 2, type_="other", target="mail")
    _sweep(client)
    built = _input(client, _episodes(client)[0]["first_event_id"])
    episode = built.payload["episode"]
    assert "campaign" not in episode
    assert episode["maybe_related_episodes"] == 1
    assert "do not read them as one story" in " ".join(episode["notes"])
    assert "203.0.113" not in built.text


def test_a_long_campaign_sends_the_nearest_episodes(client: TestClient) -> None:  # noqa: F811
    for hours in range(30, 2, -2):
        _visit(client, ACTOR, hours)
    _sweep(client)
    story = _input(client, _episodes(client)[0]["first_event_id"]).payload["episode"]["campaign"]
    assert story["episodes"] == 14
    minutes = [e["minutes_from_this_one"] for e in story["nearest_episodes"]]
    assert minutes == [-120 * n for n in range(10, 0, -1)]


def test_the_report_says_how_much_of_it_the_case_holds(client: TestClient) -> None:  # noqa: F811
    for hours in (30, 12, 2):
        _visit(client, ACTOR, hours, target="web")
    _sweep(client)
    event = _episodes(client)[0]["first_event_id"]
    case = client.post("/api/v1/cases", json={"title": "Back again", "episode": event}).json()
    facts = client.get(f"/api/v1/cases/{case['id']}/report").json()["facts"]
    (campaign,) = facts["campaigns"]
    assert (campaign["episodes"], campaign["in_case"]) == (3, [event])
    said = "1 of these episodes belong to a campaign of 3, from 1 address"
    assert said in client.get(f"/cases/{case['id']}/report").text
    text = client.get(f"/cases/{case['id']}/report.md").text
    assert said in text
    assert "Tied by: the same address, which came back" in text

    payload, refs, _book = build_input(facts)
    (sent,) = payload["campaigns"]
    assert (sent["ref"], sent["episodes"], sent["episodes_in_case"]) == ("k1", 3, ["e1"])
    assert "k1" in refs
    assert ACTOR not in json.dumps(payload)
    # facts kept by a report made final before
    old = {k: v for k, v in facts.items() if k != "campaigns"}
    assert build_input(old)[0]["campaigns"] == []
