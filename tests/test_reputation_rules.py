# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""IDS rules that match on the sender's address alone (ADR 0022): who knocked, not what
they did. No weight on the level, no correlation, not an attack on the display."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from teufelsberg.collectors.opnsense.plugin import OPNsenseCollector
from teufelsberg.collectors.suricata.plugin import SuricataCollector
from teufelsberg.display_data import NOT_ATTACKS
from teufelsberg.engine.config import load_engine_config
from teufelsberg.engine.core import Engine
from teufelsberg.engine.correlation.rules import load_rules
from teufelsberg.engine.model import EventSeen, SourceUpdate
from teufelsberg.engine.pipeline import Pipeline
from teufelsberg.explain import explain
from teufelsberg.ingest.syslog import header
from teufelsberg.plugins.eve import alert_event

NOW = datetime(2026, 12, 24, 15, 0, tzinfo=UTC)


def record(name: str, sid: int, **over: Any) -> dict[str, Any]:
    return {
        "timestamp": "2026-12-24T16:00:00.000000+0100",
        "event_type": "alert",
        "src_ip": "203.0.113.7",
        "dest_ip": "192.0.2.10",
        "dest_port": 80,
        "proto": "TCP",
        "direction": "to_server",
        "in_iface": "igb0",
        "alert": {
            "action": "allowed",
            "gid": 1,
            "signature_id": sid,
            "rev": 4321,
            "signature": name,
            "category": "Misc Attack",
            "severity": 2,
        },
        **over,
    }


DROP = ("ET DROP Spamhaus DROP Listed Traffic Inbound group 9", 2400008)


@pytest.mark.parametrize(
    ("name", "sid"),
    [
        DROP,
        ("ET DROP Dshield Block Listed Source group 1", 2402000),
        ("ET CINS Active Threat Intelligence Poor Reputation IP group 45", 2403344),
        ("ET COMPROMISED Known Compromised or Hostile Host Traffic group 26", 2500050),
        ("ET TOR Known Tor Exit Node Traffic group 73", 2520072),
        ("renamed by the site", 2522100),
    ],
)
@pytest.mark.parametrize("plugin", [SuricataCollector, OPNsenseCollector])
def test_address_list_rules_have_their_own_type(plugin: Any, name: str, sid: int) -> None:
    raw = f"<13>1 2026-12-24T15:00:00Z fw suricata - - - {json.dumps(record(name, sid))}"
    [event] = plugin().parse_syslog(header.parse(raw.encode()))
    assert (event.type, event.severity) == ("suricata.reputation", 10)
    assert event.attributes["signature"] == name


@pytest.mark.parametrize(
    "rec",
    [
        record("ET EXPLOIT Something", 2034647),
        record("ET TOR Tor2Web .onion Proxy Domain in SNI", 2027864),
        # command and control lists are about our own devices: never quieted
        record("ET CNC Feodo Tracker Reported CnC Server group 1", 2404300),
        record(*DROP, direction=None),
        # another generator's rule with the same number
        {**record("x", 2400008), "alert": {"gid": 3, "signature_id": 2400008, "severity": 2}},
    ],
)
def test_everything_else_keeps_its_class_and_severity(rec: dict[str, Any]) -> None:
    event = alert_event(rec, NOW)
    assert event is not None
    assert event.type != "suricata.reputation"
    assert event.severity == 50


def _feed(type_: str, severity: int) -> Pipeline:
    pipeline = Pipeline(load_engine_config(None), load_rules(), Engine)
    pipeline.feed(SourceUpdate(at=NOW, source_id="ids", name="ids", klass="ids"))
    for n in range(30):
        pipeline.feed(
            EventSeen(
                at=NOW + timedelta(minutes=n),
                event_id=f"e{n}",
                source_id="ids",
                category="network",
                type=type_,
                severity=severity,
                actor=f"203.0.113.{n % 3 + 1}",
                target=f"srv-{n}",
                attributes={},
            )
        )
    return pipeline


def test_any_number_of_them_gives_no_signal_and_no_pattern() -> None:
    quiet = _feed("suricata.reputation", 10).engine
    assert quiet.state.signals == {}
    assert quiet.state.triggers == []
    # the same traffic as real alerts does both: the test can fail
    loud = _feed("suricata.misc_attack", 50).engine
    assert any(s.source_id == "correlation" for s in loud.state.signals.values())


def test_the_display_does_not_count_them() -> None:
    assert "suricata.reputation" in NOT_ATTACKS


def test_what_it_means_never_says_it_reached_its_target() -> None:
    event = alert_event(record(*DROP), NOW)
    assert event is not None
    said = explain(
        {
            "type": event.type,
            "category": event.category,
            "source": "opnsense",
            "attributes": event.attributes,
        }
    )
    words = " ".join(p["text"] for p in said["what"]) + said["means"]
    assert "matches on the sender's address only" in words
    assert "The sensor did not drop the traffic." in words
    assert "who knocked, not that an attack succeeded" in words
    assert "reached its target" not in words
