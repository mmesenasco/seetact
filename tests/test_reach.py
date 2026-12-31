# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""How far an event says someone got (ADR 0076)."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.engine.correlation.rules import load_rules
from teufelsberg.episodes import group
from teufelsberg.reach import (
    RULES,
    TROJAN_CLASS,
    furthest,
    only_requests,
    reach,
    requests_across,
)
from teufelsberg.web.templating import TEMPLATES

from .conftest import csrf_header, login
from .ingest_support import _process, ev


def event(category: str = "network", klass: str | None = "ids", **over: Any) -> dict[str, Any]:
    attributes = over.pop("attributes", {})
    return {
        "category": category,
        "type": "x.y",
        "source_class": klass,
        "actor": "203.0.113.7",
        "actor_internal": False,
        "attributes": attributes,
        "outcome": None,
        "severity": 50,
        **over,
    }


INSIDE = {"actor": "192.0.2.50", "actor_internal": True}


@pytest.mark.parametrize(
    ("given", "expected"),
    [
        # tried from outside
        (event(), "knock"),
        (event(klass="edge-detection", outcome="blocked"), "knock"),
        (event(klass="firewall", outcome="not_blocked"), "knock"),
        (event(attributes={"attack_tactic": "initial-access"}), "knock"),
        (event("authentication", "identity", attributes={"outcome": "failure"}), "knock"),
        # a request on a connection the outside address opened: what the rule names is
        # what the exploit is for
        (event(type=TROJAN_CLASS, attributes={"actor_request": True}), "knock"),
        (
            event(attributes={"actor_request": True, "attack_tactic": "lateral-movement"}),
            "knock",
        ),
        (event(attributes={"actor_request": True, "attack_tactic": "execution"}), "knock"),
        # aimed at this site
        (event(attributes={"known_exploited": True}), "aimed"),
        (event("honeypot", "deception"), "aimed"),
        (event("correlation", None, type="corr.authentication_failure_burst"), "aimed"),
        (event("correlation", None, type="corr.actor_many_assets"), "aimed"),
        # inside
        (event(**INSIDE), "inside"),
        (event("correlation", None, type="corr.actor_many_assets", **INSIDE), "inside"),
        (event("honeypot", "deception", **INSIDE), "inside"),
        (event(attributes={"c2_connection": True}, **INSIDE), "inside"),
        (event("honeypot", "deception", attributes={"decoy_credential": True}), "inside"),
        (event("malware", "endpoint", actor=None), "inside"),
        (event(type="suricata.successful_administrator_privilege_gain"), "inside"),
        (
            event(
                type="suricata.successful_administrator_privilege_gain",
                attributes={"actor_request": True},
            ),
            "inside",
        ),
        (event(type=TROJAN_CLASS, attributes={"actor_request": True}, **INSIDE), "inside"),
        (
            event(
                "authentication", "identity", attributes={"outcome": "success", "ioc_match": True}
            ),
            "inside",
        ),
        # moving or doing damage
        (
            event("system", "endpoint", actor=None, attributes={"attack_tactic": "impact"}),
            "advancing",
        ),
        (event(attributes={"attack_tactic": "lateral-movement"}, **INSIDE), "advancing"),
        # code cannot say: never a knock
        (event(type=TROJAN_CLASS), None),
        (event(attributes={"attack_tactic": "lateral-movement"}), None),
        (
            event(attributes={"actor_request": True, "attack_tactic": "command-and-control"}),
            None,
        ),
        (event(attributes={"actor_request": True, "attack_tactic": "exfiltration"}), None),
        (
            event(
                type="suricata.malware_command_and_control_activity_detected",
                attributes={"actor_request": True},
            ),
            None,
        ),
        (event(attributes={"attack_tactic": "command-and-control"}), None),
        (event(severity=20, **INSIDE), None),
        (event(klass="generic"), None),
        (event(klass=None), None),
        (event(actor=None), None),
        (event("authentication", "firewall"), None),
        (event("authentication", "identity", attributes={"outcome": "success"}), None),
        (event("authentication", "identity", attributes={"outcome": "failure"}, **INSIDE), None),
        (event("malware", "firewall"), None),
        (event("malware", "endpoint", actor=None, outcome="blocked"), None),
        (event("vulnerability", "vulnerability-feed", actor=None), None),
        (event("self", None), None),
        (event("correlation", None, type="corr.of_the_site"), None),
        ({}, None),
    ],
)
def test_reach(given: dict[str, Any], expected: str | None) -> None:
    assert reach(given) == expected


def test_every_rule_of_the_library_has_a_place() -> None:
    assert set(RULES) == {r.id for r in load_rules(None)}


def test_the_furthest_wins_and_nothing_is_not_harmless() -> None:
    assert furthest(["knock", None, "inside", "aimed"]) == "inside"
    assert furthest([None, "knock"]) == "knock"
    assert furthest([None]) is None
    assert furthest([]) is None


@pytest.fixture
def client(ingest_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    with TestClient(create_app(ingest_settings()), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def test_the_api_and_the_pages_say_it(client: TestClient) -> None:
    now = datetime.now(UTC)
    _process(client, [ev(type_="decoy.touched", category="honeypot", actor="203.0.113.7")], now)
    (event_,) = client.get("/api/v1/events").json()["items"]
    assert event_["reach"] == "aimed"
    (episode,) = client.get("/api/v1/episodes").json()["items"]
    assert episode["reach"] == "aimed"
    assert "aimed at you" in client.get("/events").text
    assert "aimed at you" in client.get(f"/events/{event_['id']}").text
    assert "aimed at you" in client.get(f"/episodes/{event_['id']}").text


def test_a_knock_is_said_on_its_page_and_not_on_every_row() -> None:
    macros = TEMPLATES.env.get_template("macros.html").module
    assert "tried from outside" in str(macros.reach("knock"))  # type: ignore[attr-defined]
    assert str(macros.reach("knock", False)).strip() == ""  # type: ignore[attr-defined]
    assert str(macros.reach(None)).strip() == ""  # type: ignore[attr-defined]


def test_dismissed_and_expected_events_do_not_decide_an_episode() -> None:
    at = datetime(2026, 12, 24, 10, 0, tzinfo=UTC)
    base = {"received_at": at.isoformat(), "severity": 50, "actor": "203.0.113.7", "site": "s"}
    events = [
        {**base, "id": "1", "reach": "knock"},
        {**base, "id": "2", "reach": "inside", "expected": {"exception": "x"}},
        {**base, "id": "3", "reach": "advancing", "dismissed": {"category": "test"}},
    ]
    (episode,) = group(events, since=at - timedelta(days=1), until=at + timedelta(days=1))
    assert episode["reach"] == "knock"


def test_a_closed_group_of_neighbours_says_the_furthest(client: TestClient) -> None:
    now = datetime.now(UTC)
    _process(client, [ev(type_="probe", actor="203.0.113.8")], now)
    _process(client, [ev(type_="decoy.touched", category="honeypot", actor="203.0.113.7")], now)
    page = client.get("/events").text
    group_row = page[page.index('class="episode neighbours"') :]
    assert "aimed at you" in group_row[: group_row.index("</summary>")]


def _typed(**kw: Any) -> dict[str, Any]:
    return event(type=TROJAN_CLASS, **{"attributes": {"actor_request": True}, **kw})


def test_a_type_is_a_request_only_when_all_its_events_are() -> None:
    assert only_requests([_typed(), _typed()]) == [TROJAN_CLASS]
    # the site's machine answered, or it sent the request itself: the rule's words stay
    assert only_requests([_typed(), _typed(attributes={})]) == []
    assert only_requests([_typed(**INSIDE)]) == []


def test_over_several_episodes_each_has_to_agree() -> None:
    asked = {"types": [TROJAN_CLASS], "request_types": [TROJAN_CLASS]}
    other = {"types": ["x"], "request_types": []}
    assert requests_across([asked, other]) == [TROJAN_CLASS]
    assert requests_across([asked, {"types": [TROJAN_CLASS], "request_types": []}]) == []


def test_the_pages_call_it_a_request_and_show_the_rule(client: TestClient) -> None:
    rule = "ET WEB_SERVER ThinkPHP RCE Exploitation Attempt"
    seen = ev(
        type_=TROJAN_CLASS,
        actor="203.0.113.7",
        attributes={"actor_request": True, "signature": rule},
    )
    _process(client, [seen], datetime.now(UTC))
    (event_,) = client.get("/api/v1/events").json()["items"]
    (episode,) = client.get("/api/v1/episodes").json()["items"]
    assert episode["request_types"] == [TROJAN_CLASS]
    for path in ("/events", f"/events/{event_['id']}", f"/episodes/{event_['id']}"):
        page = client.get(path).text
        assert "Trojan-like request" in page
        assert "A network trojan was detected" not in page
    answers = client.get(f"/api/v1/episodes/{event_['id']}/assessment").json()["answers"]
    assert answers["concerns"]["rules"] == [rule]
    assert rule in client.get(f"/episodes/{event_['id']}/assessment").text
    case = client.post("/api/v1/cases", json={"title": "A visit", "episode": event_["id"]}).json()
    assert case["episodes"][0]["request"] is True
