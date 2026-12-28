"""Sophos Firewall over syslog. Hand-written after the Sophos syslog guide; RFC 5737
addresses and invented serial numbers."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from teufelsberg.collectors.sophos.plugin import SophosCollector
from teufelsberg.ingest.syslog import header
from teufelsberg.plugins.api import EventIn, PayloadError
from teufelsberg.plugins.registry import load_plugin

LEGACY = (
    'device="SFW" date=2026-11-25 time=16:43:28 timezone="CET" device_name="XGS-TEST" '
    "device_id=X1000TEST000001"
)
FUSION = (
    'device_name="XGS-TEST" timestamp="2026-11-25T16:43:28+0100" device_model="XGS2100" '
    'device_serial_id="X2100TEST00001"'
)
IDP = (
    f'<188>{LEGACY} log_id=020803407002 log_type="IDP" log_component="Signatures" '
    'log_subtype="Drop" priority=Critical idp_policy_id=13 fw_rule_id=9 user_name="" '
    'signature_id=58723 signature_msg="SERVER-WEBAPP Apache Struts RCE from 203.0.113.7" '
    'classification="Web Application Attack" rule_priority=1 platform="Linux" '
    'src_ip=203.0.113.7 dst_ip=192.0.2.10 protocol="TCP" src_port=40000 dst_port=443'
)
AV = (
    f'<185>{FUSION} log_id="030906208001" log_type="Anti-Virus" log_component="HTTP" '
    'log_subtype="Virus" severity="Critical" fw_rule_id=2 user_name="bob" '
    'malware="EICAR-AV-Test" url="http://www.example.com/eicar.com?session=abc" '
    "src_ip=192.0.2.30 dst_ip=198.51.100.80"
)
ATP = (
    f'<185>{FUSION} messageid="18009" log_type="ATP" log_component="Firewall" '
    'log_subtype="Alert" severity="Notice" malware="C2/Generic-A" src_ip=192.0.2.44 '
    'dst_ip=198.51.100.66 user_name=""'
)
VPN_FAIL = (
    f'<189>{FUSION} messageid="17711" log_type="Event" log_component="SSL VPN Authentication" '
    'log_subtype="Authentication" status="Failed" user_name="mario.rossi" src_ip=203.0.113.70 '
    'auth_mechanism="Local" reason="wrong credentials" '
    'message="User mario.rossi failed to login to SSL VPN through Local authentication"'
)
ADMIN_FAIL = (
    f'<189>{FUSION} log_type="Event" log_component="GUI" log_subtype="Admin" status="Failed" '
    'user_name="admin" src_ip=203.0.113.50 message="User admin failed to login to Webadmin"'
)
ADMIN_CHANGE = (
    f'<189>{FUSION} messageid="17504" log_type="Event" log_component="GUI" '
    'log_subtype="Admin" status="Successful" user_name="admin" src_ip=192.0.2.5 '
    'message="Interface Port2 was turned off by admin from 192.0.2.5"'
)
ADMIN_LOGIN = ADMIN_CHANGE.replace("Interface Port2 was turned off by", "User logged in:")
IPSEC_FAIL = (
    f'<189>{LEGACY} log_id=062910418046 log_type="Event" log_component="IPSec" '
    'log_subtype="System" status="Failed" connectionname="branch" remotepeer=203.0.113.90'
)
DOS = (
    f'<188>{LEGACY} log_id=010302603001 log_type="Firewall" log_component="DoS Attack" '
    'log_subtype="Drop" src_ip=203.0.113.11 dst_ip=192.0.2.1 protocol="TCP" dst_port=80'
)
WAF = (
    f'<188>{FUSION} messageid="17071" log_type="WAF" log_component="Web Application Firewall" '
    'log_subtype="Denied" reason="waf" src_ip=203.0.113.12 url="/login.php?id=1 or 1=1" '
    'user_agent="sqlmap"'
)
ALLOWED = (
    f'<190>{LEGACY} log_id=010101600001 log_type="Firewall" log_component="Firewall Rule" '
    'log_subtype="Allowed" src_ip=192.0.2.20 dst_ip=198.51.100.5'
)
WEB = (
    f'<190>{LEGACY} log_id=050901616001 log_type="Content Filtering" log_component="HTTP" '
    'log_subtype="Denied" category="Gambling" category_type="Objectionable" src_ip=192.0.2.21'
)
WAF_GEO = WAF.replace('reason="waf"', 'reason="geoip"')
VPN_OK = VPN_FAIL.replace('status="Failed"', 'status="Successful"')


def parse(raw: str) -> list[EventIn]:
    return SophosCollector().parse_syslog(header.parse(raw.encode()))


def test_registered_as_a_syslog_firewall() -> None:
    plugin = load_plugin("sophos")
    assert plugin.mode == "syslog"
    assert plugin.source_class == "firewall"
    assert not plugin.default_store_raw


def test_ips_drop() -> None:
    [event] = parse(IDP)
    assert event.type == "sophos.idp"
    assert event.attributes["signature_id"] == "58723"
    assert event.severity == 70
    assert event.actor == "203.0.113.7"
    assert event.attributes["blocked"] is True
    assert event.attributes["classification"] == "Web Application Attack"
    assert event.attributes["device"] == "XGS-TEST"
    assert "203.0.113.7" not in str(event.attributes)  # redacted in signature_msg
    assert event.personal == {}


def test_antivirus_atp_and_fusion_time() -> None:
    [av] = parse(AV)
    assert av.type == "sophos.av.virus"
    assert av.attributes["malware"] == "EICAR-AV-Test"
    assert av.category == "malware"
    assert av.personal == {"username": "bob"}
    assert av.attributes["url"] == "http://www.example.com/eicar.com"
    assert av.observed_at == datetime(2026, 11, 25, 15, 43, 28, tzinfo=UTC)
    [atp] = parse(ATP)
    assert atp.type == "sophos.atp"
    assert atp.attributes["malware"] == "C2/Generic-A"
    assert atp.severity == 80
    assert atp.actor == "192.0.2.44"  # the inside host that called home


def test_failed_logins() -> None:
    [vpn] = parse(VPN_FAIL)
    assert vpn.type == "sophos.vpn_auth_failed"
    assert vpn.severity == 40
    assert vpn.actor == "203.0.113.70"
    assert vpn.personal == {"username": "mario.rossi"}
    assert "message" not in vpn.attributes  # it names the user
    [admin] = parse(ADMIN_FAIL)
    assert admin.type == "sophos.admin_login_failed"
    assert admin.severity == 50
    [ipsec] = parse(IPSEC_FAIL)
    assert ipsec.type == "sophos.vpn_auth_failed"


def test_admin_change_dos_and_waf() -> None:
    [change] = parse(ADMIN_CHANGE)
    assert change.type == "sophos.config_changed"
    [dos] = parse(DOS)
    assert dos.type == "sophos.dos_attack"
    [waf] = parse(WAF)
    assert waf.type == "sophos.waf.waf"
    assert waf.attributes["url"] == "/login.php"
    assert "user_agent" not in waf.attributes


@pytest.mark.parametrize("raw", [ALLOWED, WEB, WAF_GEO, VPN_OK, ADMIN_LOGIN])
def test_traffic_policies_and_successes_are_filtered(raw: str) -> None:
    assert parse(raw) == []


def test_not_sophos() -> None:
    with pytest.raises(PayloadError) as err:
        parse("<13>Nov 25 15:43:28 host app: key=value")
    assert err.value.code == "not_sophos"
