"""The ``asset`` and ``zone`` fields (ADR 0019, amendment "asset, zone, chains and a
memory budget"): the site's own side of an event, and where it is."""

from __future__ import annotations

import ipaddress
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import EngineInput
from teufelsberg.engine.config import load_engine_config
from teufelsberg.engine.correlation.evaluator import Correlator, CorrEvent, Hit
from teufelsberg.engine.correlation.rules import load_rules
from teufelsberg.engine.correlation.zones import asset_of, zone_of
from teufelsberg.engine.model import EventSeen, SourceUpdate
from teufelsberg.engine.pipeline import Pipeline, corr_fields
from teufelsberg.engine.service import load_input

from .ingest_support import call, ev, push, runtime_of

T0 = datetime(2026, 3, 1, 12, 0, tzinfo=UTC)
OT = [ipaddress.ip_network("192.0.2.128/25")]
INTERNAL = [ipaddress.ip_network("192.0.2.0/24")]
LIBRARY = {r.id: r for r in load_rules(None)}


def test_the_asset_is_the_internal_actor_else_the_target() -> None:
    assert asset_of("192.0.2.30", True, "203.0.113.250") == "192.0.2.30"
    assert asset_of("198.51.100.9", False, "vpn") == "vpn"
    assert asset_of(None, False, None) is None


def test_the_zone_comes_from_the_site_networks() -> None:
    assert zone_of("192.0.2.200", OT, INTERNAL) == "ot"  # OT wins over internal
    assert zone_of("192.0.2.30", OT, INTERNAL) == "internal"
    assert zone_of("203.0.113.5", OT, INTERNAL) == "unknown"
    assert zone_of("vpn", OT, INTERNAL) == "unknown"  # a name without an address
    assert zone_of(None, OT, INTERNAL) is None


def test_rules_read_asset_and_zone() -> None:
    p = Pipeline(load_engine_config(None), [])
    p.feed(SourceUpdate(at=T0, source_id="fw", name="fw", klass="firewall"))
    seen = EventSeen(
        at=T0,
        event_id="e1",
        source_id="fw",
        category="network",
        type="c2",
        severity=80,
        actor="192.0.2.30",
        actor_internal=True,
        target="203.0.113.250",
        zone="internal",
    )
    fields = corr_fields(p.engine, seen)
    assert fields["asset"] == "192.0.2.30"
    assert fields["zone"] == "internal"


def test_an_input_logged_before_zones_loads() -> None:
    payload = {
        "at": T0.isoformat(),
        "event_id": "e1",
        "source_id": "fw",
        "category": "network",
        "type": "x",
        "severity": 10,
    }
    inp = load_input("event", payload)
    assert isinstance(inp, EventSeen)
    assert inp.zone is None


def test_a_machine_is_one_group_whichever_side_it_is_on() -> None:
    """The detection names the PC as its target; the C2 connection has it as the actor."""
    c = Correlator([LIBRARY["corr.detection_then_c2"]])
    detection = {"category": "malware", "source_class": "endpoint", "target": "192.0.2.33"}
    c2 = {
        "category": "network",
        "source_class": "firewall",
        "attributes.c2_connection": True,
        "actor": "192.0.2.33",
        "actor_internal": True,
        "target": "203.0.113.250",
    }
    results = []
    for i, f in enumerate((detection, c2)):
        fields = {
            **f,
            "asset": asset_of(f.get("actor"), bool(f.get("actor_internal")), f["target"]),
        }
        results += c.apply(CorrEvent(T0 + timedelta(hours=i), f"e{i}", fields))
    assert [type(r) for r in results] == [Hit]


def test_ingest_records_the_zone_in_the_engine_input(
    ingest_settings: Callable[..., Settings],
) -> None:
    data = ingest_settings().model_dump()
    data["sites"][0]["ot_networks"] = ["192.0.2.128/25"]
    settings = Settings.model_validate(data)
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        body = {
            "events": [
                ev(actor="192.0.2.200", type_="plc.write"),  # inside, in the OT network
                ev(actor="192.0.2.30", type_="pc.scan"),  # inside, not OT
                ev(actor="198.51.100.9", type_="web.scan"),  # outside: the target "web"
            ]
        }
        assert push(c, "echo", body).status_code == 202
        service = runtime_of(c).engine_service
        assert service is not None
        call(c, lambda: service.step(datetime.now(UTC)))

        async def rows() -> list[EngineInput]:
            async with runtime_of(c).sessionmaker() as s:
                q = select(EngineInput).where(EngineInput.kind == "event")
                return list((await s.execute(q)).scalars())

        zones = {r.payload["type"]: r.payload["zone"] for r in call(c, rows)}
    assert zones == {"plc.write": "ot", "pc.scan": "internal", "web.scan": "unknown"}
