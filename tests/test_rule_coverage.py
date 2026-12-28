"""Which correlation rules the configured sources can feed: a rule no source can feed is
shown as waiting, with what it waits for, instead of looking like a quiet network."""

from __future__ import annotations

from typing import Any

import pytest
from starlette.testclient import TestClient

from teufelsberg.engine.correlation.coverage import (
    ANY,
    Feeder,
    Need,
    Way,
    requirements,
    rule_status,
)
from teufelsberg.engine.correlation.rules import load_rules, parse_rule
from teufelsberg.plugins.registry import available_plugins

from .conftest import login

LIBRARY = {r.id: r for r in load_rules(None)}

CROWDSEC = Feeder("edge-detection", frozenset({"cve"}))
CANARY = Feeder("deception", frozenset({"decoy_credential"}))
FORTIGATE = Feeder("firewall", frozenset({"outcome"}))
SYSLOG = Feeder("generic", None)  # a generic sender may carry any attribute


def _waiting(rule_id: str, feeders: list[Feeder]) -> list[str]:
    return [n.detection for n in rule_status(LIBRARY[rule_id], feeders)]


def test_nothing_configured_leaves_every_rule_waiting() -> None:
    assert all(rule_status(r, []) for r in LIBRARY.values())


def test_a_site_without_sign_in_outcomes_waits_for_them() -> None:
    feeders = [CROWDSEC, CANARY]
    assert _waiting("corr.authentication_failure_burst", feeders) == ["failed"]
    assert _waiting("corr.access_after_probing", feeders) == ["success"]
    assert _waiting("corr.actor_many_assets", feeders) == []


def test_a_firewall_with_outcomes_feeds_the_sign_in_rules() -> None:
    feeders = [CROWDSEC, FORTIGATE]
    assert _waiting("corr.authentication_failure_burst", feeders) == []
    assert _waiting("corr.access_after_probing", feeders) == []


def test_a_class_restricted_detection_needs_that_class() -> None:
    need = rule_status(LIBRARY["corr.detection_then_c2"], [FORTIGATE, SYSLOG])
    assert need == [Need("detection", (Way(("endpoint",), ()),))]


def test_what_a_detection_waits_for_is_named() -> None:
    (need,) = rule_status(LIBRARY["corr.sensor_disabled_then_activity"], [CROWDSEC])
    assert need == Need("silenced", (Way((), ("sensor_state",)),))


def test_alternatives_are_named_and_one_open_way_makes_the_others_moot() -> None:
    by_id = {n.detection: n for r in LIBRARY.values() for n in requirements(r)}
    internal = [n for n in requirements(LIBRARY["corr.deception_and_internal_evidence"])][1]
    assert internal.ways == (
        Way(("endpoint", "identity", "ids"), ()),
        Way(("edge-detection", "firewall"), ()),
    )
    assert by_id["touch"].ways == (ANY,)


def test_a_negated_selection_asks_for_nothing() -> None:
    rule = parse_rule(
        {
            "schema_version": 1,
            "id": "corr.t",
            "title": "t",
            "severity": 10,
            "detections": {
                "a": {
                    "net": {"category": "network"},
                    "decoy": {"source_class": "deception"},
                    "condition": "net and not decoy",
                },
            },
            "correlation": {
                "type": "event_count",
                "rules": ["a"],
                "group-by": ["actor"],
                "timespan": "1h",
                "condition": {"gte": 2},
            },
        }
    )
    assert rule_status(rule, [CROWDSEC]) == []
    # one source must satisfy a whole detection: an event comes from one source
    both = parse_rule(
        {
            **rule.source,
            "detections": {
                "a": {
                    "s": {"source_class": "endpoint", "attributes.outcome": "failure"},
                    "condition": "s",
                }
            },
        }
    )
    assert rule_status(both, [Feeder("endpoint", frozenset()), FORTIGATE]) != []


@pytest.mark.parametrize("name", sorted(available_plugins()))
def test_plugins_declare_attributes_they_can_set(name: str) -> None:
    from teufelsberg.engine.model import MODEL_ATTRIBUTES

    declared = available_plugins()[name].normalized_attributes
    assert declared is None or declared <= set(MODEL_ATTRIBUTES)


def test_the_rules_api_shows_status_per_site(ingest_client: TestClient) -> None:
    login(ingest_client)
    r = ingest_client.get("/api/v1/sites/default/rules")
    assert r.status_code == 200
    rules: dict[str, Any] = {x["id"]: x for x in r.json()["rules"]}
    assert set(rules) == set(LIBRARY)
    # echo is generic (any attribute), crowdsec edge-detection, the canary deception
    assert rules["corr.access_after_probing"]["status"] == "active"
    c2 = rules["corr.detection_then_c2"]
    assert c2["status"] == "waiting"
    assert c2["waiting_for"] == [
        {"detection": "detection", "ways": [{"source_classes": ["endpoint"], "attributes": []}]}
    ]
    assert ingest_client.get("/api/v1/sites/nowhere/rules").status_code == 404


def test_the_rules_api_needs_a_read_token(ingest_client: TestClient) -> None:
    assert ingest_client.get("/api/v1/sites/default/rules").status_code == 401


def test_the_rules_page_lists_waiting_rules(ingest_client: TestClient) -> None:
    login(ingest_client)
    page = ingest_client.get("/settings/rules")
    assert page.status_code == 200
    assert "corr.detection_then_c2" in page.text
    assert "Waiting" in page.text
    assert "endpoint" in page.text
