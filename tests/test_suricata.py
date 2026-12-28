"""Standalone Suricata over syslog. Addresses come from RFC 5737."""

from __future__ import annotations

import json
from typing import Any

import pytest

from teufelsberg.collectors.suricata.plugin import SuricataCollector
from teufelsberg.ingest.syslog import header
from teufelsberg.plugins.api import EventIn, PayloadError
from teufelsberg.plugins.registry import load_plugin

ALERT: dict[str, Any] = {
    "timestamp": "2026-11-25T16:43:28.123456+0100",
    "event_type": "alert",
    "src_ip": "203.0.113.7",
    "src_port": 40000,
    "dest_ip": "192.0.2.10",
    "dest_port": 502,
    "proto": "TCP",
    "app_proto": "modbus",
    "alert": {
        "action": "allowed",
        "gid": 1,
        "signature_id": 2400001,
        "rev": 1,
        "signature": "Modbus write single coil from an unexpected host",
        "category": "Attempted Information Leak",
        "severity": 2,
    },
}


def syslog(record: dict[str, Any] | str) -> bytes:
    body = record if isinstance(record, str) else json.dumps(record)
    return f"<174>1 2026-11-25T15:43:28Z sensor-1 suricata 812 - - {body}".encode()


def parse(raw: bytes) -> list[EventIn]:
    return SuricataCollector().parse_syslog(header.parse(raw))


def test_registered_as_an_ids() -> None:
    plugin = load_plugin("suricata")
    assert plugin.mode == "syslog"
    assert plugin.source_class == "ids"
    assert not plugin.default_store_raw


def test_ot_alert() -> None:
    [event] = parse(syslog(ALERT))
    assert event.type == "suricata.attempted_information_leak"
    assert event.attributes["signature_id"] == 2400001
    assert event.severity == 50
    assert event.actor == "203.0.113.7"
    assert event.attributes["ot"] is True
    assert event.attributes["dest_port"] == 502
    assert event.attributes["sensor"] == "sensor-1"


def test_it_alert_is_not_marked_ot() -> None:
    [event] = parse(syslog({**ALERT, "app_proto": "http", "dest_port": 80}))
    assert "ot" not in event.attributes


@pytest.mark.parametrize("kind", ["flow", "dns", "tls", "http", "anomaly", "stats"])
def test_other_records_are_filtered(kind: str) -> None:
    assert parse(syslog({"event_type": kind, "src_ip": "192.0.2.1"})) == []


def test_status_lines_are_filtered_and_bad_json_is_rejected() -> None:
    assert parse(syslog("This is Suricata version 8.0.2 RELEASE running in SYSTEM mode")) == []
    with pytest.raises(PayloadError) as err:
        parse(syslog('{"event_type": "alert", '))
    assert err.value.code == "not_json"


def test_setup_has_the_eve_snippet() -> None:
    steps = SuricataCollector().setup("", "", {})
    assert "filetype: syslog" in steps[0].content
    assert "octet-counted" in steps[1].content


# --- ATT&CK tactic from the rule's metadata (Emerging Threats) ----------------------


def _with_metadata(**metadata: Any) -> dict[str, Any]:
    return {**ALERT, "alert": {**ALERT["alert"], "metadata": metadata}}


@pytest.mark.parametrize(
    ("metadata", "tactic"),
    [
        (
            {"mitre_tactic_id": ["TA0011"], "mitre_tactic_name": ["Command_And_Control"]},
            "command-and-control",
        ),
        ({"mitre_tactic_name": ["Lateral_Movement"]}, "lateral-movement"),
        ({"mitre_tactic_id": ["ta0040"]}, "impact"),
        # several: the earliest in ATT&CK order
        ({"mitre_tactic_id": ["TA0010", "TA0001"]}, "initial-access"),
        ({"mitre_tactic_name": ["Pwning"], "mitre_tactic_id": ["TA9999"]}, None),
        ({"mitre_tactic_id": "TA0011"}, None),  # not a list: not ET's shape
        ({"cve": ["CVE_2021_44228"]}, None),
    ],
)
def test_the_rule_metadata_names_the_tactic(metadata: dict[str, Any], tactic: str | None) -> None:
    [event] = parse(syslog(_with_metadata(**metadata)))
    assert event.attributes.get("attack_tactic") == tactic


def test_an_alert_without_metadata_has_no_tactic() -> None:
    [event] = parse(syslog(ALERT))
    assert "attack_tactic" not in event.attributes
