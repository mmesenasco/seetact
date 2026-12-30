"""Who is the actor of a Suricata alert on a response (lab notes, problem 11).

An alert on a packet from the server to the client (``direction: to_client``) has the
server as ``src_ip``: taking it as the actor made victims into attackers. Suricata's own
``alert.source``/``alert.target`` (rules with ``target:``) win; otherwise the actor is
whoever opened the flow. Addresses are RFC 5737."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest

from teufelsberg.plugins.eve import alert_event

NOW = datetime(2026, 12, 5, 10, 0, tzinfo=UTC)
CLIENT = "198.51.100.20"
SERVER = "192.0.2.30"


def record(**kw: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "timestamp": "2026-12-05T09:59:00.000000+0000",
        "event_type": "alert",
        "proto": "TCP",
        "alert": {
            "action": "allowed",
            "signature_id": 2013504,
            "signature": "ET INFO Unconfigured nginx Access",
            "category": "Potentially Bad Traffic",
            "severity": 2,
        },
    }
    base.update(kw)
    return base


@pytest.mark.parametrize("prefix", ["suricata", "opnsense"])
def test_to_server_is_as_before(prefix: str) -> None:
    rec = record(src_ip=CLIENT, src_port=51234, dest_ip=SERVER, dest_port=80, direction="to_server")
    event = alert_event(rec, NOW, prefix=prefix)
    assert event is not None
    assert (event.actor, event.destination) == (CLIENT, SERVER)
    assert event.attributes["dest_port"] == 80
    assert event.attributes["direction"] == "to_server"


@pytest.mark.parametrize("prefix", ["suricata", "opnsense"])
def test_to_client_takes_whoever_opened_the_flow(prefix: str) -> None:
    rec = record(
        src_ip=SERVER,
        src_port=80,
        dest_ip=CLIENT,
        dest_port=51234,
        direction="to_client",
        flow={"src_ip": CLIENT, "dest_ip": SERVER, "src_port": 51234, "dest_port": 80},
    )
    event = alert_event(rec, NOW, prefix=prefix)
    assert event is not None
    assert (event.actor, event.destination) == (CLIENT, SERVER)
    assert event.attributes["dest_port"] == 80
    assert event.attributes["direction"] == "to_client"


def test_to_client_without_the_flow_swaps_the_ends() -> None:
    rec = record(src_ip=SERVER, src_port=80, dest_ip=CLIENT, dest_port=51234, direction="to_client")
    event = alert_event(rec, NOW)
    assert event is not None
    assert (event.actor, event.destination) == (CLIENT, SERVER)
    assert event.attributes["dest_port"] == 80


def test_suricatas_source_and_target_win() -> None:
    # e.g. a malicious download: the rule says the external server is the source
    rec = record(
        src_ip=SERVER,
        src_port=80,
        dest_ip=CLIENT,
        dest_port=51234,
        direction="to_client",
        flow={"src_ip": CLIENT, "dest_ip": SERVER, "src_port": 51234, "dest_port": 80},
    )
    rec["alert"]["source"] = {"ip": SERVER, "port": 80}
    rec["alert"]["target"] = {"ip": CLIENT, "port": 51234}
    event = alert_event(rec, NOW)
    assert event is not None
    assert (event.actor, event.destination) == (SERVER, CLIENT)
    assert event.attributes["dest_port"] == 51234


def test_suricata_6_without_direction_is_as_before() -> None:
    rec = record(src_ip=SERVER, src_port=80, dest_ip=CLIENT, dest_port=51234)
    event = alert_event(rec, NOW)
    assert event is not None
    assert (event.actor, event.destination) == (SERVER, CLIENT)
    assert event.attributes["dest_port"] == 51234
    assert "direction" not in event.attributes


def test_odd_values_are_ignored() -> None:
    rec = record(src_ip=CLIENT, dest_ip=SERVER, dest_port=80, direction="sideways")
    rec["alert"]["source"] = {"ip": "not an address"}
    rec["alert"]["target"] = "nope"
    event = alert_event(rec, NOW)
    assert event is not None
    assert (event.actor, event.destination) == (CLIENT, SERVER)
    assert "direction" not in event.attributes


def test_a_request_of_whoever_opened_the_connection_says_so() -> None:
    rec = record(src_ip=CLIENT, dest_ip=SERVER, dest_port=80, direction="to_server")
    for flow in ({}, {"src_ip": CLIENT, "dest_ip": SERVER}):
        event = alert_event({**rec, "flow": flow}, NOW)
        assert event is not None
        assert event.attributes["actor_request"] is True


@pytest.mark.parametrize(
    "changed",
    [
        {"direction": None},  # not known
        {"direction": "to_client"},  # an answer
        {"flow": {"src_ip": SERVER, "dest_ip": CLIENT}},  # opened by the other end
    ],
)
def test_anything_else_does_not(changed: dict[str, Any]) -> None:
    rec = record(src_ip=CLIENT, dest_ip=SERVER, dest_port=80, direction="to_server")
    event = alert_event({**rec, **changed}, NOW)
    assert event is not None
    assert "actor_request" not in event.attributes


def test_a_server_a_rule_names_as_the_source_made_no_request() -> None:
    """A device inside that calls a command server: the rule makes the server the actor."""
    rec = record(src_ip=CLIENT, dest_ip=SERVER, dest_port=443, direction="to_server")
    rec["alert"]["source"] = {"ip": SERVER, "port": 443}
    rec["alert"]["target"] = {"ip": CLIENT, "port": 51234}
    event = alert_event(rec, NOW)
    assert event is not None
    assert event.actor == SERVER
    assert "actor_request" not in event.attributes
