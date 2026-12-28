"""SonicWall over syslog. Hand-written after the SonicOS syslog format; RFC 5737
addresses and an invented serial number."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from teufelsberg.collectors.sonicwall.plugin import SonicWallCollector
from teufelsberg.ingest.syslog import header
from teufelsberg.plugins.api import EventIn, PayloadError
from teufelsberg.plugins.registry import load_plugin

HEAD = 'id=firewall sn=0017C5TEST01 time="2026-11-25 15:43:28 UTC" fw=192.0.2.1 pri=1'
IPS = (
    f'<129>{HEAD} c=32 m=609 msg="IPS Prevention Alert: WEB-ATTACKS Apache Struts RCE" '
    "sid=11483 ipscat=WEB-ATTACKS ipspri=1 n=12 src=203.0.113.7:40000:X1 "
    "dst=192.0.2.10:443:X0 proto=tcp/https fw_action=drop"
)
GAV = (
    f'<129>{HEAD} c=32 m=809 msg="Gateway Anti-Virus Alert: EICAR (Test)" sid=5 '
    'src=198.51.100.9:80:X1 dst=192.0.2.30:51000:X0 usr="bob" proto=tcp/http'
)
ADMIN = (
    f'<129>{HEAD} c=32 m=30 msg="Administrator login denied due to bad credentials" '
    'n=3 usr="admin" src=203.0.113.50:51022:X1 dst=192.0.2.1:443:X1 proto=tcp/https'
)
LOCKOUT = (
    f'<129>{HEAD} c=32 m=329 msg="User login failure rate exceeded - logins from user IP '
    'address denied" src=203.0.113.50:0:X1 usr="mrossi"'
)
BOTNET_OUT = (
    f'<129>{HEAD} c=32 m=1201 msg="Suspected Botnet responder blocked: 198.51.100.66" '
    "src=192.0.2.44:50123:X0 dst=198.51.100.66:443:X1"
)
CONFIG = f'<134>{HEAD} c=1024 m=1382 msg="Configuration succeeded: admin changed policy"'
TRAFFIC = (
    f'<134>{HEAD} c=1024 m=537 msg="Connection Closed" src=192.0.2.20:5000:X0 '
    "dst=198.51.100.5:443:X1 proto=tcp/https sent=294"
)
GEOIP = f'<129>{HEAD} c=32 m=1198 msg="Initiator from country blocked: XX" src=203.0.113.8:1:X1'
SMA = (
    '<181>SSLVPN: id=sslvpn sn=0017C5TEST02 time="2026-11-25 15:43:28" '
    'vp_time="2026-11-25 15:43:28 UTC" fw=192.0.2.2 pri=4 m=1 c=1 src=203.0.113.70 '
    'dst=192.0.2.2 user="mario.rossi" usr="mario.rossi" msg="User login failed" '
    'portal="VirtualOffice"'
)


def parse(raw: str) -> list[EventIn]:
    return SonicWallCollector().parse_syslog(header.parse(raw.encode()))


def test_registered_as_a_syslog_firewall() -> None:
    plugin = load_plugin("sonicwall")
    assert plugin.mode == "syslog"
    assert plugin.source_class == "firewall"
    assert not plugin.default_store_raw


def test_ips_prevention() -> None:
    [event] = parse(IPS)
    assert event.type == "sonicwall.ips"
    assert event.attributes["sid"] == "11483"
    assert event.category == "network"
    assert event.severity == 70  # ipspri 1
    assert event.actor == "203.0.113.7"
    assert event.observed_at == datetime(2026, 11, 25, 15, 43, 28, tzinfo=UTC)
    assert event.attributes["blocked"] is True
    assert event.attributes["dstport"] == "443"
    assert event.attributes["ipscat"] == "WEB-ATTACKS"
    assert "192.0.2.1" not in str(event.attributes)  # fw= is not kept


def test_antivirus_and_botnet() -> None:
    [av] = parse(GAV)
    assert av.category == "malware"
    assert av.type == "sonicwall.av"
    assert av.personal == {"username": "bob"}
    [bot] = parse(BOTNET_OUT)
    assert bot.type == "sonicwall.botnet_responder"
    assert bot.severity == 70
    assert bot.actor == "192.0.2.44"  # the inside host that reached the botnet
    assert "198.51.100.66" not in str(bot.attributes)


def test_logins_and_lockouts() -> None:
    [admin] = parse(ADMIN)
    assert admin.type == "sonicwall.admin_login_failed"
    assert admin.severity == 50
    assert admin.personal == {"username": "admin"}
    assert admin.actor == "203.0.113.50"
    [lock] = parse(LOCKOUT)
    assert lock.type == "sonicwall.user_lockout"
    assert lock.severity == 60
    [sma] = parse(SMA)
    assert sma.type == "sonicwall.sma_login_failed"
    assert sma.actor == "203.0.113.70"
    assert sma.personal == {"username": "mario.rossi"}
    assert sma.observed_at.tzinfo is not None  # no UTC marker: arrival time


def test_config_change() -> None:
    [event] = parse(CONFIG)
    assert event.type == "sonicwall.config_changed"
    assert event.severity == 20


@pytest.mark.parametrize("raw", [TRAFFIC, GEOIP])
def test_traffic_and_policy_blocks_are_filtered(raw: str) -> None:
    assert parse(raw) == []


def test_not_sonicwall() -> None:
    with pytest.raises(PayloadError) as err:
        parse("<13>Nov 25 15:43:28 host app: key=value")
    assert err.value.code == "not_sonicwall"


def test_hostile_values_stay_text() -> None:
    raw = IPS.replace("sid=11483", 'sid="$(reboot); <b>x</b>"').replace('time="', 'time="x')
    [event] = parse(raw)
    assert event.type == "sonicwall.ips"
    assert event.attributes["sid"] == "$(reboot); <b>x</b>"
    assert event.observed_at.tzinfo is not None
