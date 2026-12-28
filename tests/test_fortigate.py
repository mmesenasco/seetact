"""FortiGate over syslog: the three FortiOS formats, classification and personal data.

The fixtures are written by hand after the structure of FortiOS 8.0 logs; addresses
come from RFC 5737 and the serial number is invented.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime

import pytest

from teufelsberg.collectors.fortigate.plugin import FortiGateCollector, fields_of
from teufelsberg.ingest.syslog import header
from teufelsberg.plugins.api import EventIn, ObservationIn, PayloadError
from teufelsberg.plugins.registry import load_plugin

DEV = (
    'devname="FGT-TEST" devid="FGVM00TEST000001" eventtime=1795617808000046785 tz="+0100" vd="root"'
)
IPS = (
    'logid="0419016384" type="utm" subtype="ips" eventtype="signature" level="alert" '
    'severity="critical" srcip=203.0.113.7 srccountry="Reserved" dstip=192.0.2.10 '
    'srcport=40000 dstport=80 sessionid=1234 action="dropped" proto=6 service="HTTP" '
    'policyid=1 attack="Bash.Function.Definitions.Remote.Code.Execution" attackid=39294 '
    'profile="default" ref="http://www.fortinet.com/ids/VID39294" hostname="www.example.com" '
    'url="/cgi-bin/x?token=secret" msg="web_server: Bash.Function.Definitions"'
)
TRAFFIC = (
    'logid="0000000013" type="traffic" subtype="forward" level="notice" srcip=192.0.2.20 '
    'dstip=198.51.100.5 action="close" utmaction="block" policyid=1 service="HTTPS"'
)
ADMIN_FAIL = (
    'logid="0100032002" type="event" subtype="system" level="alert" logdesc="Admin login failed" '
    'sn="0" user="admin" ui="ssh(192.0.2.99)" method="ssh" srcip=192.0.2.99 dstip=192.0.2.1 '
    'action="login" status="failed" reason="passwd_invalid" '
    'msg="Administrator admin login failed from ssh(192.0.2.99) because of invalid password"'
)
AV_PASS = (
    'logid="0211008192" type="utm" subtype="virus" eventtype="infected" level="warning" '
    'srcip=198.51.100.9 dstip=192.0.2.30 action="passthrough" service="HTTP" '
    'virus="EICAR_TEST_FILE" filename="eicar.com" msg="File is infected." user="bob"'
)
AV_SANDBOX = (
    'logid="0201009238" type="utm" subtype="virus" eventtype="analytics" level="notice" '
    'srcip=198.51.100.9 dstip=192.0.2.30 action="monitored" filename="report.pdf"'
)
LOCKOUT = (
    'logid="0102043010" type="event" subtype="user" level="warning" srcip=203.0.113.50 '
    'user="alice" action="authentication" status="locked_out" logdesc="Authentication lockout" '
    'msg="User from 203.0.113.50 was locked out"'
)
SSLVPN = (
    'logid="0101039426" type="event" subtype="vpn" level="alert" logdesc="SSL VPN login fail" '
    'action="ssl-login-fail" tunneltype="ssl-web" remip=203.0.113.66 user="carol" '
    'reason="sslvpn_login_permission_denied" msg="SSL user failed to logged in"'
)
PERF = (
    'logid="0100040704" type="event" subtype="system" level="notice" action="perf-stats" '
    'msg="Performance statistics: average CPU: 0"'
)
WEB_MALICIOUS = (
    'logid="0316013056" type="utm" subtype="webfilter" eventtype="ftgd_blk" level="warning" '
    'srcip=192.0.2.40 dstip=198.51.100.80 action="blocked" cat=26 catdesc="Malicious Websites" '
    'hostname="bad.example.net" msg="URL belongs to a denied category in policy"'
)
WEB_POLICY = WEB_MALICIOUS.replace("cat=26", "cat=52").replace(
    "Malicious Websites", "Information Technology"
)
CEF_IPS = (
    "<185>Nov 25 15:43:28 FGT-TEST CEF:0|Fortinet|Fortigate|v8.0.2|16384|utm:ips signature"
    " dropped|5|deviceExternalId=FGVM00TEST000001 FTNTFGTeventtime=1795617808000046785"
    " FTNTFGTlogid=0419016384 cat=utm:ips FTNTFGTsubtype=ips FTNTFGTeventtype=signature"
    " FTNTFGTlevel=alert FTNTFGTvd=root FTNTFGTseverity=critical src=203.0.113.7 dst=192.0.2.10"
    " spt=40000 dpt=80 act=dropped app=HTTP FTNTFGTpolicyid=1"
    " FTNTFGTattack=Bash.Function.Definitions.Remote.Code.Execution FTNTFGTattackid=39294"
    " dhost=www.example.com request=/cgi-bin/x?token\\=secret"
)
CEF_WEB = (
    "<188>Nov 25 15:43:28 FGT-TEST CEF:0|Fortinet|Fortigate|v8.0.2|13056|utm:webfilter ftgd_blk"
    " blocked|4|FTNTFGTlogid=0316013056 cat=utm:webfilter FTNTFGTeventtype=ftgd_blk"
    " src=192.0.2.40 dst=198.51.100.80 act=blocked FTNTFGTcat=26 requestContext=Malicious Websites"
    " dhost=bad.example.net msg=URL belongs to a denied category in policy"
)
CEF_LOCKOUT = (
    "<188>Nov 25 15:43:28 FGT-TEST CEF:0|Fortinet|Fortigate|v8.0.2|43010|event:user|4|"
    "FTNTFGTlogid=0102043010 cat=event:user FTNTFGTsubtype=user FTNTFGTlevel=warning"
    " src=203.0.113.50 duser=alice act=authentication outcome=locked_out"
    " FTNTFGTlogdesc=Authentication lockout"
)

CEF_SSLVPN = (
    "<185>Nov 25 16:37:29 FGT-TEST CEF:0|Fortinet|Fortigate|v8.0.2|39426|event:vpn|7|"
    "deviceExternalId=FGVM00TEST000001 FTNTFGTeventtime=1795621049835585162 FTNTFGTtz=+0100"
    " FTNTFGTlogid=0101039426 cat=event:vpn FTNTFGTsubtype=vpn FTNTFGTlevel=alert FTNTFGTvd=root"
    " FTNTFGTlogdesc=SSL VPN login fail act=ssl-login-fail FTNTFGTtunneltype=ssl-web"
    " FTNTFGTtunnelid=0 dst=203.0.113.66 FTNTFGTsrccountry=Reserved duser=carol"
    " FTNTFGTgroup=N/A FTNTFGTdst_host=N/A reason=sslvpn_login_unknown_user"
    " msg=SSL user failed to logged in"
)

ADMIN_LOCKOUT = (
    'logid="0100032021" type="event" subtype="system" level="alert" logdesc="Admin login disabled" '
    'ui="192.0.2.99" action="login" status="failed" reason="exceed_limit" '
    'msg="Login disabled from IP 192.0.2.99 for 60 seconds because of 3 bad attempts"'
)
CEF_ADMIN_LOCKOUT = (
    "<185>Nov 25 16:42:18 FGT-TEST CEF:0|Fortinet|Fortigate|v8.0.2|32021|event:system failed|7|"
    "deviceExternalId=FGVM00TEST000001 FTNTFGTeventtime=1795621338029385504 FTNTFGTtz=+0100"
    " FTNTFGTlogid=0100032021 cat=event:system FTNTFGTsubtype=system FTNTFGTlevel=alert"
    " FTNTFGTvd=root FTNTFGTlogdesc=Admin login disabled sproc=192.0.2.99 act=login"
    " outcome=failed reason=exceed_limit"
    " msg=Login disabled from IP 192.0.2.99 for 60 seconds because of 3 bad attempts"
)


def default(body: str, pri: int = 185) -> bytes:
    return f"<{pri}>date=2026-11-25 time=15:43:28 {DEV} {body}".encode()


def rfc5424(body: str) -> bytes:
    """FortiOS leaves ``devname`` and ``devid`` out of this format: the header names the host."""
    rest = DEV.split(" ", 2)[2]
    return f"<185>1 2026-11-25T15:43:28+01:00 FGT-TEST - - - - {rest} {body}".encode()


def parse(raw: bytes) -> list[EventIn]:
    return FortiGateCollector().parse_syslog(header.parse(raw))


def test_registered_as_a_syslog_firewall() -> None:
    plugin = load_plugin("fortigate")
    assert plugin.mode == "syslog"
    assert plugin.source_class == "firewall"
    assert not plugin.default_store_raw


@pytest.mark.parametrize("wrap", [default, rfc5424])
def test_ips_in_key_value_formats(wrap: Callable[[str], bytes]) -> None:
    [event] = parse(wrap(IPS))
    assert event.category == "network"
    assert event.type == "fortigate.ips"
    assert event.attributes["attack"] == "Bash.Function.Definitions.Remote.Code.Execution"
    assert event.severity == 90
    assert event.actor == "203.0.113.7"
    assert event.target == "www.example.com"
    assert event.observed_at == datetime.fromtimestamp(1795617808.000046785, tz=UTC)
    attrs = event.attributes
    assert attrs["attackid"] == "39294"
    assert attrs["blocked"] is True
    assert attrs["url"] == "/cgi-bin/x"  # the query string is dropped
    assert attrs["devname"] == "FGT-TEST"


def test_cef_maps_back_to_fortios_names() -> None:
    [event] = parse(CEF_IPS.encode())
    [kv] = parse(default(IPS))
    assert (event.type, event.severity, event.actor, event.target) == (
        kv.type,
        kv.severity,
        kv.actor,
        kv.target,
    )
    assert event.attributes["url"] == "/cgi-bin/x"
    assert event.attributes["devname"] == "FGT-TEST"  # from the syslog header


def test_cef_web_category_and_user_names() -> None:
    [web] = parse(CEF_WEB.encode())
    assert web.type == "fortigate.webfilter.malicious"
    [lock] = parse(CEF_LOCKOUT.encode())
    assert lock.type == "fortigate.user_lockout"
    assert lock.personal == {"username": "alice"}


def test_traffic_routine_and_policy_blocks_are_filtered() -> None:
    for body in (TRAFFIC, PERF, WEB_POLICY, AV_SANDBOX):
        assert parse(default(body)) == []


def test_authentication_failures_keep_users_out_of_attributes() -> None:
    [admin] = parse(default(ADMIN_FAIL))
    assert admin.type == "fortigate.admin_login_failed"
    assert admin.severity == 50
    assert admin.personal == {"username": "admin"}
    assert admin.actor == "192.0.2.99"
    assert "msg" not in admin.attributes  # it names the user
    assert "192.0.2.99" not in str(admin.attributes)  # ``ui`` is redacted
    [lock] = parse(default(LOCKOUT))
    assert lock.severity == 60
    assert lock.attributes["logdesc"] == "Authentication lockout"
    [vpn] = parse(default(SSLVPN))
    assert vpn.type == "fortigate.sslvpn_login_failed"
    assert vpn.actor == "203.0.113.66"
    assert vpn.personal == {"username": "carol"}


def test_cef_sslvpn_failure_reads_the_client_address_from_dst() -> None:
    [event] = parse(CEF_SSLVPN.encode())
    [kv] = parse(default(SSLVPN))
    assert event.type == kv.type == "fortigate.sslvpn_login_failed"
    assert event.actor == "203.0.113.66"
    assert event.personal == {"username": "carol"}
    assert event.attributes["reason"] == "sslvpn_login_unknown_user"
    assert "msg" not in event.attributes


@pytest.mark.parametrize(
    "raw", [default(ADMIN_LOCKOUT), rfc5424(ADMIN_LOCKOUT), CEF_ADMIN_LOCKOUT.encode()]
)
def test_admin_lockout_takes_the_address_from_ui(raw: bytes) -> None:
    [event] = parse(raw)
    assert event.type == "fortigate.admin_login_disabled"
    assert event.severity == 70
    assert event.actor == "192.0.2.99"
    assert event.attributes["reason"] == "exceed_limit"
    assert "192.0.2.99" not in str(event.attributes)


def test_antivirus_passthrough_weighs_more_than_a_block() -> None:
    [passed] = parse(default(AV_PASS))
    assert passed.category == "malware"
    assert passed.severity == 85
    assert passed.type == "fortigate.av.passed"
    assert passed.attributes["virus"] == "EICAR_TEST_FILE"
    [blocked] = parse(default(AV_PASS.replace('"passthrough"', '"blocked"')))
    assert blocked.severity == 70
    [web] = parse(default(WEB_MALICIOUS))
    assert web.severity == 60
    assert web.target == "bad.example.net"


def test_hostile_values_stay_text() -> None:
    body = IPS.replace(
        'attack="Bash.Function.Definitions.Remote.Code.Execution"',
        'attack="$(reboot); <script>x</script>"',
    ).replace("eventtime=1795617808000046785", "eventtime=bogus")
    [event] = parse(default(body))
    assert event.type == "fortigate.ips"
    assert event.attributes["attack"] == "$(reboot); <script>x</script>"
    assert event.observed_at.tzinfo is not None  # falls back to the arrival time


def test_not_a_fortigate_message() -> None:
    with pytest.raises(PayloadError) as err:
        parse(b"<13>Nov 25 15:43:28 host sshd[1]: hello")
    assert err.value.code == "not_fortigate"
    assert fields_of(header.parse(default(IPS)))["subtype"] == "ips"


def test_setup_names_the_listener_port() -> None:
    steps = FortiGateCollector().setup("", "", {})
    assert "set port 5514" in steps[0].content
    assert "set mode reliable" in steps[0].content


# --- DHCP leases: inventory observations (ADR 0035) -------------------------------------------

DHCP_ACK = (
    'logid="0100026001" type="event" subtype="system" level="information" '
    'logdesc="DHCP Ack log" interface="internal" dhcp_msg="Ack" mac="00:0C:29:A6:05:FE" '
    'ip=192.0.2.110 lease=604800 hostname="Printer-2F" msg="DHCP server sends a DHCPACK"'
)


@pytest.mark.parametrize("wrap", [default, rfc5424])
def test_dhcp_ack_becomes_an_observation_not_an_event(wrap: Callable[[str], bytes]) -> None:
    (found,) = FortiGateCollector().parse_syslog(header.parse(wrap(DHCP_ACK)))
    assert isinstance(found, ObservationIn)
    assert (found.kind, found.ip, found.mac, found.hostname) == (
        "dhcp_lease",
        "192.0.2.110",
        "00:0c:29:a6:05:fe",
        "printer-2f",
    )


def test_dhcp_ack_with_a_hostile_hostname_keeps_the_device() -> None:
    body = DHCP_ACK.replace('hostname="Printer-2F"', 'hostname="<script>x</script>"')
    (found,) = FortiGateCollector().parse_syslog(header.parse(default(body)))
    assert isinstance(found, ObservationIn)
    assert found.hostname is None
    assert found.ip == "192.0.2.110"


def test_dhcp_release_and_odd_leases_are_filtered() -> None:
    release = DHCP_ACK.replace("0100026001", "0100026002").replace("Ack", "Release")
    assert parse(default(release)) == []
    assert parse(default(DHCP_ACK.replace("ip=192.0.2.110", "ip=127.0.0.1"))) == []
    assert parse(default(DHCP_ACK.replace("ip=192.0.2.110", "ip=none"))) == []


def test_a_failed_sign_in_targets_the_fortigate_itself() -> None:
    """A VPN or admin sign-in is a sign-in to the FortiGate: its name is the service, so
    failures from many addresses meet in one group (corr.distributed_failures_on_target)."""
    (vpn,) = parse(default(SSLVPN))
    assert vpn.category == "authentication"
    assert vpn.target == "FGT-TEST"  # devname
    assert vpn.attributes["outcome"] == "failure"  # what the sign-in rules read
    (lockout,) = parse(default(ADMIN_LOCKOUT))
    assert lockout.target == "FGT-TEST"
    assert lockout.attributes["outcome"] == "failure"
    (cef,) = parse(CEF_SSLVPN.encode())
    assert cef.target == "FGT-TEST"  # CEF names the device in the syslog header
    (ips,) = parse(default(IPS))
    assert ips.target != "FGT-TEST"  # other events keep their own target
    assert "outcome" not in ips.attributes


CONFIG_EDIT = (
    'logid="0100044547" type="event" subtype="system" level="information" vd="root" '
    'logdesc="Object attribute configured" user="admin" ui="GUI(198.51.100.7)" action="Edit" '
    'cfgtid=1234 cfgpath="firewall.policy" cfgobj="3" cfgattr="srcaddr[192.0.2.0->all]" '
    'msg="Edit firewall.policy 3"'
)
ADMIN_OK = (
    'logid="0100032001" type="event" subtype="system" level="information" '
    'logdesc="Admin login successful" sn="1" user="admin" ui="https(198.51.100.7)" method="https" '
    'srcip=198.51.100.7 dstip=192.0.2.1 action="login" status="success" reason="none" '
    'msg="Administrator admin logged in successfully from https(198.51.100.7)"'
)


def test_a_configuration_change_names_who_and_what() -> None:
    (change,) = parse(default(CONFIG_EDIT))
    assert change.type == "fortigate.config_changed"
    assert change.actor == "198.51.100.7"  # from ui, whatever its case ("GUI(...)")
    assert change.target == "FGT-TEST"
    assert change.attributes["change"] == "policy_changed"
    assert change.attributes["cfgpath"] == "firewall.policy"
    assert "cfgattr" not in change.attributes  # values may hold addresses
    assert "admin" not in change.attributes.values()
    assert change.personal == {"username": "admin"}


def test_a_successful_admin_login_is_kept_as_a_success() -> None:
    (login,) = parse(default(ADMIN_OK))
    assert login.type == "fortigate.admin_login"
    assert login.category == "authentication"
    assert login.severity == 10
    assert login.attributes["outcome"] == "success"
    assert login.actor == "198.51.100.7"
    assert login.target == "FGT-TEST"
    (failed,) = parse(default(ADMIN_FAIL))
    assert failed.attributes["outcome"] == "failure"
