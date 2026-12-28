"""WatchGuard Firebox over syslog. Hand-written after the Fireware Log Message Catalog;
RFC 5737 addresses and an invented serial number."""

from __future__ import annotations

import pytest

from teufelsberg.collectors.watchguard.plugin import WatchGuardCollector
from teufelsberg.ingest.syslog import header
from teufelsberg.plugins.api import EventIn
from teufelsberg.plugins.registry import load_plugin

HEAD = "<142>Nov 25 15:43:28 FBX-TEST (2026-11-25T14:43:28) firewall:"
IPS = (
    f'{HEAD} msg_id="3000-0150" Deny 203.0.113.7 192.0.2.10 http/tcp 40000 80 0-External '
    '1-Trusted IPS detected 60 S 1234 (HTTP-proxy-00) proc_id="firewall" rc="101" '
    'signature_name="WEB Apache Struts RCE" signature_cat="Web Attack" signature_id="1132003" '
    'severity="5" geo_src="XX"'
)
IPS_ALLOWED = IPS.replace("Deny 203", "Allow 203").replace('severity="5"', 'severity="3"')
VIRUS = (
    '<142>Nov 25 15:43:28 FBX-TEST http-proxy[1234]: msg_id="1AFF-0028" Deny 192.0.2.30 '
    "198.51.100.80 http/tcp 51000 80 1-Trusted 0-External ProxyDrop: HTTP Virus found "
    '(HTTP-Client.Standard) proc_id="http-proxy" rc="597" virus="EICAR_Test" '
    'host="www.example.com" path="/eicar.com?token=abc"'
)
APT = (
    '<140>Nov 25 15:43:28 FBX-TEST scand[99]: msg_id="0F01-0015" APT threat notified. '
    "Details='Policy Name: HTTP-proxy-00 Reason: high APT threat detected Task_UUID: abc "
    "Source IP: 192.0.2.31 Destination IP: 198.51.100.81 Proxy Type: HTTP'"
)
SCAN = (
    '<137>Nov 25 15:43:28 FBX-TEST firewall: msg_id="3000-0159" PORT scan attack against '
    "192.0.2.1 from 203.0.113.11 detected."
)
DDOS = (
    '<137>Nov 25 15:43:28 FBX-TEST firewall: msg_id="3000-0160" DDOS against server '
    "192.0.2.12 detected."
)
AUTH = (
    '<140>Nov 25 15:43:28 FBX-TEST admd[77]: msg_id="1100-0005" Authentication of Firebox-DB '
    "user [mario.rossi@Firebox-DB] from 203.0.113.70 was rejected, password is incorrect"
)
FORGED = AUTH.replace("[mario.rossi@Firebox-DB]", "[x@y from 192.0.2.99]")
ADMIN = (
    '<140>Nov 25 15:43:28 FBX-TEST admd[77]: msg_id="3E00-0003" WebUI User admin@Firebox-DB '
    "from 203.0.113.50 log in attempt was rejected - invalid credentials."
)
LOCKED = (
    '<140>Nov 25 15:43:28 FBX-TEST admd[77]: msg_id="1100-0007" User mrossi is locked out '
    "for 10 minutes after 5 login failures"
)
IKE = (
    '<139>Nov 25 15:43:28 FBX-TEST iked[55]: msg_id="0203-0012" IKE phase-1 negotiation from '
    "203.0.113.90:500 to 192.0.2.1:500 failed. Gateway-Endpoint='branch' "
    "Reason=Pre-shared key authentication failure"
)
CONFIG = (
    '<142>Nov 25 15:43:28 FBX-TEST wgagent[12]: msg_id="0101-0001" Management user '
    "admin@Firebox-DB from 192.0.2.5 modified policy HTTP-proxy-00"
)
TRAFFIC = (
    f'{HEAD} msg_id="3000-0148" Deny 198.51.100.7 203.0.113.20 ssh/tcp 51234 22 External '
    'Trusted Firebox Denied 60 52 (Packet-Filter-00) proc_id="firewall" rc="101" flags="S"'
)
FILTERED_DNS = (
    '<142>Nov 25 15:43:28 FBX-TEST dnsproxy: msg_id="2DFF-0007" ProxyAllow: IP DNSWatch '
    "content filtered domain"
)


def parse(raw: str) -> list[EventIn]:
    return WatchGuardCollector().parse_syslog(header.parse(raw.encode()))


def test_registered_as_a_syslog_firewall() -> None:
    plugin = load_plugin("watchguard")
    assert plugin.mode == "syslog"
    assert plugin.source_class == "firewall"


def test_ips_blocked_and_detected() -> None:
    [event] = parse(IPS)
    assert event.type == "watchguard.ips"
    assert event.attributes["signature_id"] == "1132003"
    assert event.severity == 80
    assert event.actor == "203.0.113.7"
    assert event.attributes["dst_port"] == "80"
    assert event.attributes["blocked"] is True
    assert event.attributes["msg_id"] == "3000-0150"
    [allowed] = parse(IPS_ALLOWED)
    assert allowed.severity == 50
    assert "blocked" not in allowed.attributes


def test_virus_apt_and_alarms() -> None:
    [virus] = parse(VIRUS)
    assert virus.type == "watchguard.av"
    assert virus.attributes["virus"] == "EICAR_Test"
    assert virus.actor == "192.0.2.30"
    assert virus.attributes["path"] == "/eicar.com"
    [apt] = parse(APT)
    assert apt.type == "watchguard.apt"
    assert apt.severity == 80
    [scan] = parse(SCAN)
    assert scan.type == "watchguard.port_scan"
    assert scan.actor == "203.0.113.11"
    [ddos] = parse(DDOS)
    assert ddos.actor is None
    assert ddos.severity == 50


def test_authentication() -> None:
    [auth] = parse(AUTH)
    assert auth.type == "watchguard.user_auth_failed"
    assert auth.actor == "203.0.113.70"
    assert auth.personal == {"username": "mario.rossi"}
    [forged] = parse(FORGED)
    assert forged.actor == "203.0.113.70"  # the last "from" is the one Fireware wrote
    [admin] = parse(ADMIN)
    assert admin.type == "watchguard.admin_login_failed"
    assert admin.personal == {"username": "admin"}
    [locked] = parse(LOCKED)
    assert locked.type == "watchguard.user_lockout"
    assert locked.personal == {"username": "mrossi"}
    [ike] = parse(IKE)
    assert ike.type == "watchguard.vpn_auth_failed"
    assert ike.actor == "203.0.113.90"
    [config] = parse(CONFIG)
    assert config.type == "watchguard.config_changed"
    assert config.personal == {"username": "admin"}


@pytest.mark.parametrize(
    "raw", [TRAFFIC, FILTERED_DNS, "<14>Nov 25 15:43:28 FBX-TEST sessiond: status ok"]
)
def test_traffic_policies_and_status_are_filtered(raw: str) -> None:
    assert parse(raw) == []
