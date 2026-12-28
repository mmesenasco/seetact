"""Cloudflare's events, as the collector maps them, with a firewall's or an IDS's as
their collectors parse them, fire the rules about an origin reached around the CDN
(and a reverse proxy behind the CDN does not)."""

from __future__ import annotations

import json
from typing import Any

from teufelsberg.collectors.cloudflare.mapping import to_event
from teufelsberg.collectors.crowdsec.plugin import CrowdSecCollector
from teufelsberg.plugins.api import EventIn

from . import test_fortigate as fortigate
from . import test_suricata as suricata
from .collector_rules import fired
from .test_cloudflare import _record
from .test_crowdsec import FIXTURES as CROWDSEC

ACTOR = "203.0.113.7"  # the address of the Suricata and FortiGate fixtures
AROUND = "corr.origin_reached_around_cdn"
MAYBE = "corr.origin_maybe_reached_around_cdn"


def cloudflare(**kw: Any) -> tuple[EventIn, str]:
    e = to_event(_record(clientIP=ACTOR, **kw))
    assert e is not None
    return e, "cdn"


def suricata_alert(action: str = "allowed") -> tuple[EventIn, str]:
    record = {**suricata.ALERT, "dest_port": 443, "app_proto": "tls"}
    record["alert"] = {**suricata.ALERT["alert"], "action": action}
    (e,) = suricata.parse(suricata.syslog(record))
    return e, "ids"


def fortigate_ips(action: str = "dropped") -> tuple[EventIn, str]:
    (e,) = fortigate.parse(fortigate.default(fortigate.IPS.replace('"dropped"', f'"{action}"')))
    return e, "firewall"


def test_suricata_lets_through_an_address_cloudflare_blocked() -> None:
    hits = fired([cloudflare(), suricata_alert("allowed")])
    assert AROUND in hits
    assert MAYBE not in hits


def test_the_order_does_not_matter() -> None:
    assert AROUND in fired([suricata_alert("allowed"), cloudflare(action="log")])


def test_suricata_blocking_it_is_a_closed_origin() -> None:
    hits = fired([cloudflare(), suricata_alert("blocked")])
    assert not {AROUND, MAYBE} & hits


def test_a_fortigate_that_does_not_say_is_the_weaker_rule() -> None:
    hits = fired([cloudflare(), fortigate_ips("detected")])
    assert MAYBE in hits
    assert AROUND not in hits


def test_a_fortigate_that_dropped_it_fires_nothing() -> None:
    assert not {AROUND, MAYBE} & fired([cloudflare(), fortigate_ips("dropped")])


def test_a_reverse_proxy_behind_cloudflare_is_not_the_origin_reached_around_it() -> None:
    """Behind Cloudflare, CrowdSec names the visitor's address for traffic that did pass
    through Cloudflare: it must never count as reaching the origin around it."""
    alerts = json.loads((CROWDSEC / "alerts_batch.json").read_text())
    (event,) = CrowdSecCollector().parse_push(json.dumps(alerts[0]).encode())
    assert event.actor == ACTOR
    hits = fired([cloudflare(), (event, "edge-detection")])
    assert not {AROUND, MAYBE} & hits


def test_a_waf_block_then_a_sign_in_is_access_after_probing() -> None:
    signin = {
        "category": "authentication",
        "type": "m365.signin.success",
        "severity": 20,
        "actor": ACTOR,
        "actor_internal": False,
        "target": "microsoft-365",
        "asset": "microsoft-365",
        "site": "site",
        "source_class": "identity",
        "attributes.outcome": "success",
    }
    assert "corr.access_after_probing" in fired([cloudflare(), signin])
