"""The external peer of an event (ADR 0040): set by collectors as ``destination``,
computed by the core, kept like the actor, read by correlation."""

from __future__ import annotations

import ipaddress
import json
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from typing import Any

import pytest
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.engine.model import EventRepeated, EventSeen
from teufelsberg.ingest.pipeline import peer_of
from teufelsberg.plugins.api import EventIn

from .conftest import csrf_header, login
from .ingest_support import _process, ev

T0 = datetime(2026, 11, 24, 8, 0, tzinfo=UTC)
NETWORKS = [ipaddress.ip_network("192.0.2.0/24")]  # the site's internal network in tests
INSIDE, OUTSIDE, C2 = "192.0.2.33", "203.0.113.9", "198.51.100.66"


@pytest.mark.parametrize(
    ("actor", "destination", "peer"),
    [
        (OUTSIDE, INSIDE, OUTSIDE),  # inbound: the outsider
        (INSIDE, C2, C2),  # outbound: the address reached
        (INSIDE, "192.0.2.1", None),  # inside to inside
        (None, C2, C2),
        (OUTSIDE, None, OUTSIDE),
        (INSIDE, None, None),
    ],
)
def test_peer_of(actor: str | None, destination: str | None, peer: str | None) -> None:
    ip = ipaddress.ip_address(actor) if actor else None
    assert peer_of(ip, destination, NETWORKS) == peer


def test_destination_must_be_an_address() -> None:
    base: dict[str, Any] = {"category": "network", "type": "x.y", "observed_at": T0}
    assert EventIn(**base, destination=" 2001:DB8::1 ").destination == "2001:db8::1"
    assert EventIn(**base, destination="c2.example").destination is None


@pytest.fixture
def client(ingest_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    with TestClient(create_app(ingest_settings()), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def test_an_outbound_event_keeps_its_peer(client: TestClient) -> None:
    _process(client, [ev(actor=INSIDE, destination=C2)], T0)
    (item,) = client.get("/api/v1/events").json()["items"]
    assert item["peer"] == C2
    assert item["actor_internal"] is True
    page = client.get(f"/events/{item['id']}").text
    assert "Reached" in page
    assert C2 in page


def test_two_servers_reached_are_two_events(client: TestClient) -> None:
    _process(client, [ev(actor=INSIDE, destination=C2)], T0)
    _process(client, [ev(actor=INSIDE, destination="198.51.100.67")], T0)
    _process(client, [ev(actor=INSIDE, destination=C2)], T0)  # a repeat
    items = client.get("/api/v1/events").json()["items"]
    assert sorted((e["peer"], e["count"]) for e in items) == [(C2, 2), ("198.51.100.67", 1)]


def test_inbound_events_keep_their_dedup(client: TestClient) -> None:
    # the actor is the peer: events without a destination merge as before
    _process(client, [ev(actor=OUTSIDE), ev(actor=OUTSIDE, destination=INSIDE)], T0)
    (item,) = client.get("/api/v1/events").json()["items"]
    assert (item["peer"], item["count"]) == (OUTSIDE, 2)


def test_export_treats_the_peer_like_the_actor(client: TestClient) -> None:
    from .test_export import _export

    _process(client, [ev(actor=INSIDE, destination=C2)], T0)
    hidden = [json.loads(line) for line in _export(client, personal_data=False)]
    (event,) = [r for r in hidden if r.get("type") == "event"]
    assert event["peer"] != C2
    assert C2 not in json.dumps(hidden)
    shown = [json.loads(line) for line in _export(client, personal_data=True)]
    (event,) = [r for r in shown if r.get("type") == "event"]
    assert event["peer"] == C2


def test_correlation_reads_the_peer() -> None:
    from teufelsberg.engine.config import load_engine_config
    from teufelsberg.engine.pipeline import Pipeline, corr_fields

    p = Pipeline(load_engine_config(None), [])
    seen = EventSeen(
        at=T0,
        event_id="e1",
        source_id="ids",
        category="network",
        type="t",
        severity=50,
        actor=INSIDE,
        actor_internal=True,
        peer=C2,
    )
    assert corr_fields(p.engine, seen)["peer"] == C2
    assert EventRepeated.of(seen, 2, T0).seen().peer == C2
    old = EventSeen(at=T0, event_id="e0", source_id="ids", category="network", type="t", severity=1)
    assert old.peer is None  # inputs logged before ADR 0040 load unchanged


# --- collectors -------------------------------------------------------------------------------


def test_suricata_sets_the_destination() -> None:
    from .test_suricata import ALERT, parse, syslog

    [event] = parse(syslog(ALERT))
    assert (event.actor, event.destination) == ("203.0.113.7", "192.0.2.10")


def test_fortigate_detections_set_it_and_vpn_events_do_not() -> None:
    from .test_fortigate import default, parse

    ips = (
        'type="utm" subtype="ips" attack="X" attackid=1 severity="high" '
        "srcip=192.0.2.5 dstip=198.51.100.66"
    )
    [event] = parse(default(ips))
    assert event.destination == "198.51.100.66"
    vpn = (
        'type="event" subtype="vpn" logid="0101039426" action="ssl-login-fail" '
        "srcip=203.0.113.7 dstip=192.0.2.1"
    )
    [login_failed] = parse(default(vpn))
    assert login_failed.destination is None


def test_firewalls_set_it_on_detections() -> None:
    from . import test_sonicwall, test_watchguard

    [wg] = test_watchguard.parse(test_watchguard.IPS)
    assert (wg.actor, wg.destination) == ("203.0.113.7", "192.0.2.10")
    [sw] = test_sonicwall.parse(test_sonicwall.IPS)
    assert sw.destination == "192.0.2.10"


def test_sophos_sets_it_on_detections_only() -> None:
    from .test_sophos import IDP, VPN_FAIL, parse

    [idp] = parse(IDP)
    assert idp.destination is not None
    [vpn] = parse(VPN_FAIL)
    assert vpn.destination is None
