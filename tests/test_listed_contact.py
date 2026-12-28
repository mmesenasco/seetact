# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""A device of the site that reached an address a public list names, as an IDS rule that
looks at the address alone reports it (ADR 0022, amendment of 2026-12-28): the device is
not an attacker, and what is looked up is where it went. Addresses are RFC 5737."""

from __future__ import annotations

import ipaddress
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from typing import Any

import pytest
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg.ai.episode_source import load_episode
from teufelsberg.ai.triage import HARMLESS, SYSTEM
from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import Event
from teufelsberg.engine.config import load_engine_config
from teufelsberg.engine.correlation.rules import load_rules
from teufelsberg.engine.model import EventSeen, SourceUpdate
from teufelsberg.engine.pipeline import Pipeline
from teufelsberg.explain import CONTACT_TYPE
from teufelsberg.ingest.indicators import FeedList
from teufelsberg.plain import plain_type
from teufelsberg.plugins.eve import alert_event
from teufelsberg.reach import reach
from teufelsberg.web.assessment import contacts_text

from .conftest import login
from .ingest_support import _process, call, runtime_of
from .test_reputation_rules import DROP, NOW, record

DEVICE, LISTED = "192.0.2.92", "203.0.113.4"
CINS = ("ET CINS Active Threat Intelligence Poor Reputation IP group 183", 2403482)


def answer(device: str = DEVICE, listed: str = LISTED, **over: Any) -> dict[str, Any]:
    """The packet a listed server sends back to a device that opened the connection."""
    return record(
        *CINS,
        src_ip=listed,
        src_port=443,
        dest_ip=device,
        dest_port=51000,
        direction="to_client",
        app_proto="quic",
        flow={"src_ip": device, "dest_ip": listed, "src_port": 51000, "dest_port": 443},
        **over,
    )


@pytest.mark.parametrize("rule", [CINS, DROP])
def test_the_device_reached_the_listed_address(rule: tuple[str, int]) -> None:
    rec = answer()
    rec["alert"].update(signature=rule[0], signature_id=rule[1])
    event = alert_event(rec, NOW)
    assert event is not None
    assert (event.type, event.severity) == (CONTACT_TYPE, 20)
    assert (event.actor, event.destination) == (DEVICE, LISTED)
    assert event.attributes["dest_port"] == 443
    assert plain_type(event.type) == "Contact with a listed address"
    assert plain_type("suricata.reputation") == "Listed address"  # it knocked


def test_a_command_and_control_list_keeps_its_weight() -> None:
    rec = answer()
    rec["alert"].update(signature="ET CNC Reported CnC Server group 1", signature_id=2404300)
    event = alert_event(rec, NOW)
    assert event is not None
    assert (event.type, event.severity) == ("suricata.misc_attack", 50)


def test_code_does_not_place_it_until_a_list_of_the_site_does() -> None:
    event = {
        "category": "network",
        "type": CONTACT_TYPE,
        "severity": 20,
        "source_class": "firewall",
        "actor": DEVICE,
        "actor_internal": True,
        "attributes": {},
    }
    assert reach(event) is None  # not "a sign inside", and not a knock either
    assert reach({**event, "attributes": {"c2_connection": True}}) == "inside"


def _engine(**attributes: Any) -> Pipeline:
    pipeline = Pipeline(load_engine_config(None), load_rules())
    pipeline.feed(SourceUpdate(at=NOW, source_id="fw", name="fw", klass="firewall"))
    pipeline.feed(
        EventSeen(
            at=NOW,
            event_id="e1",
            source_id="fw",
            category="network",
            type=CONTACT_TYPE,
            severity=20,
            actor=DEVICE,
            actor_internal=True,
            peer=LISTED,
            attributes=attributes,
        )
    )
    return pipeline


def test_one_contact_weighs_little_and_a_list_of_the_site_makes_the_difference() -> None:
    alone = _engine().engine.state
    assert [s.source_id for s in alone.signals.values()] == ["fw"]  # little, not nothing
    assert alone.triggers == []
    named = _engine(ioc_match=True, ioc_on="peer").engine.state
    assert any(s.source_id == "correlation" for s in named.signals.values())
    c2 = _engine(ioc_match=True, ioc_on="peer", c2_connection=True).engine.state
    assert "network.c2_connection" in {t.id for t in c2.triggers}


# --- on the pages ----------------------------------------------------------------------------


@pytest.fixture
def client(make_settings: Callable[..., Settings], secret_file: str) -> Iterator[TestClient]:
    settings = make_settings(
        sites=[{"name": "default", "internal_networks": ["192.0.2.0/24"]}],
        sources=[{"name": "echo", "plugin": "echo", "secret_file": secret_file}],
    )
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        login(c)
        yield c


def _contact(c: TestClient, device: str = DEVICE, listed: str = LISTED) -> str:
    event = alert_event(answer(device, listed), datetime.now(UTC))
    assert event is not None
    _process(c, [event], datetime.now(UTC))

    async def newest() -> str:
        async with runtime_of(c).sessionmaker() as s:
            return str(
                await s.scalar(
                    select(Event.id)
                    .where(Event.actor == device)
                    .order_by(Event.received_at.desc())
                    .limit(1)
                )
            )

    return str(call(c, newest))


def _list(c: TestClient, *addresses: str) -> None:
    runtime = runtime_of(c)
    (site,) = runtime.site_ids.values()
    listed = FeedList.of("malicious", [ipaddress.ip_network(a) for a in addresses])
    runtime.ingest.indicators.active = lambda name: name == "ours"
    runtime.ingest.indicators.replace(site, "ours", listed)


def test_the_event_says_who_went_where_and_what_the_lists_say(client: TestClient) -> None:
    _list(client, "198.51.100.99")
    page = client.get(f"/events/{_contact(client)}").text
    assert "Contact with a listed address" in page
    assert "A connection opened from your side was answered" in page
    assert "reached its target" not in page
    assert "Your 1 list does not name the address." in page
    _list(client, LISTED)
    assert "The address is listed now by ours." in client.get(f"/events/{_contact(client)}").text


def test_without_a_list_it_is_not_an_all_clear(client: TestClient) -> None:
    page = client.get(f"/events/{_contact(client)}").text
    assert "Not known: no indicator list is connected." in page


def test_the_lists_are_asked_about_where_the_device_went(client: TestClient) -> None:
    _list(client, "198.51.100.99")
    event = _contact(client)
    part = client.get(f"/episodes/{event}/assessment").text
    assert "The address it reached is on none of 1 list, all up to date" in part
    _list(client, LISTED)
    part = client.get(f"/episodes/{event}/assessment").text
    assert "It reached an address listed by ours" in part
    found = client.get(f"/api/v1/episodes/{event}/assessment").json()["answers"]["lists"]
    assert (found["side"], found["listed"][0]["address"]) == ("peer", LISTED)


def test_a_device_with_no_outside_address_has_nothing_to_look_up(client: TestClient) -> None:
    _list(client, "198.51.100.99")
    event = _contact(client, listed="192.0.2.7")
    part = client.get(f"/episodes/{event}/assessment").text
    assert "There is no outside address to look up." in part
    assert "none of 1 list" not in part


def test_other_devices_are_said_with_what_they_reached(client: TestClient) -> None:
    event = _contact(client)
    _contact(client, "192.0.2.127", "203.0.113.5")
    _contact(client, "192.0.2.75", "203.0.113.4")
    part = client.get(f"/episodes/{event}/assessment").text
    assert "2 other addresses did the same within 24 hours, 2 inside your networks" in part
    assert "3 devices in all reached 2 listed addresses" in part


def test_whose_networks() -> None:
    base = {"devices": 3, "addresses": 2, "networks": (), "more_networks": 0, "unknown": 0}
    assert (
        contacts_text({**base, "networks": ("Example Cloud",)})
        == "3 devices in all reached 2 listed addresses, of Example Cloud."
    )
    assert contacts_text({**base, "devices": 1, "addresses": 1, "unknown": 1}).startswith(
        "1 device in all reached 1 listed address; for 1 "
    )


# --- for the model ----------------------------------------------------------------------------


def _input(c: TestClient, event: str) -> Any:
    async def go() -> Any:
        episode = await load_episode(runtime_of(c), event)
        assert episode is not None
        return episode.triage_input()

    return call(c, go)


def test_the_model_reads_which_side_is_listed(client: TestClient) -> None:
    _list(client, "198.51.100.99")
    _contact(client, "192.0.2.127", "203.0.113.5")
    event = _contact(client)
    built = _input(client, event)
    (sent,) = built.payload["events"]
    assert (sent["ids_rule"]["address_only"], sent["ids_rule"]["listed"]) == (True, "peer")
    episode = built.payload["episode"]
    assert episode["listed_contacts_24h"]["devices"] == 2
    assert episode["listed_contacts_24h"]["addresses"] == 2
    notes = " ".join(episode["notes"])
    assert "the listed side is the peer, not the actor" in notes
    assert "None of the organisation's own indicator lists names that address" in notes
    assert "who knocked" not in notes
    for clear in (DEVICE, LISTED, "192.0.2.127", "203.0.113.5"):
        assert clear not in built.text


def test_a_list_of_the_site_that_names_it_is_said_instead(client: TestClient) -> None:
    _list(client, LISTED)
    built = _input(client, _contact(client))
    notes = " ".join(built.payload["episode"]["notes"])
    assert "An internal host reached a listed address" in notes
    assert "None of the organisation's own" not in notes


def test_the_model_can_say_ordinary_traffic() -> None:
    assert "ordinary_traffic" in HARMLESS
    assert "never with confidence high" in SYSTEM.replace("\n", " ")
