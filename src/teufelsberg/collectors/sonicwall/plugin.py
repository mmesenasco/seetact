# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""SonicWall over syslog (ADR 0032): attacks and failed logins in, traffic counted out.

SonicOS (6.5, 7, 8) sends key=value messages, *Default* or *Enhanced* syslog
format: ``id=firewall sn=… time="…" fw=… pri=… c=… m=… msg="…" src=ip:port:if
dst=… usr="…"``. ``m`` is the event ID of the SonicOS *Log Events Reference
Guide*; the plugin classifies by that ID, never by the text, which varies by
release and language.

The Secure Mobile Access appliances (SMA 100, formerly SSL-VPN) send
``id=sslvpn … msg="User login failed"``: their failed logins are read too.

What becomes an event: IPS, IDP, anti-spyware and gateway anti-virus alerts;
botnet filter blocks; network attacks and scans the firewall dropped;
failed administrator, user, VPN and SMA logins and lockouts; configuration
changes. Everything else is filtered and counted (ADR 0013): traffic
reports (``c=1024``), connection logs, Geo-IP policy blocks, licences,
status messages.

Built from SonicWall's public documentation (docs/integrations/sonicwall.md).
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any, ClassVar, Literal

from teufelsberg.plugins.api import (
    NO_OPTIONS,
    CollectorPlugin,
    EventIn,
    PayloadError,
    SetupStep,
    SyslogMessage,
    redact_ips,
)
from teufelsberg.plugins.firewall import FIREWALL_ATTRIBUTES, sign_in_facts
from teufelsberg.plugins.formats import parse_kv

FRESHNESS_S = 6 * 3600
MAX_TEXT = 200
_TIME = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})(?: UTC)?$")

# SonicOS event ID (m=) -> (category, short type, severity). Severities of
# signature alerts come from the signature's priority instead (see _priority).
NETWORK = "network"
AUTH = "authentication"
EVENTS: dict[str, tuple[str, str, int]] = {
    # Security services: signatures
    "608": (NETWORK, "ips", 50),  # IPS Detection Alert
    "609": (NETWORK, "ips", 50),  # IPS Prevention Alert
    "789": (NETWORK, "idp", 50),  # IDP Detection Alert
    "790": (NETWORK, "idp", 50),  # IDP Prevention Alert
    "794": ("malware", "spyware", 60),  # Anti-Spyware Prevention Alert
    "795": ("malware", "spyware", 70),  # Anti-Spyware Detection Alert
    "809": ("malware", "av", 70),  # Gateway Anti-Virus Alert
    # Botnet filter: a blocked responder means an inside host reached a botnet
    "1200": (NETWORK, "botnet_initiator", 40),
    "1476": (NETWORK, "botnet_initiator", 40),
    "1518": (NETWORK, "botnet_initiator", 40),
    "1201": (NETWORK, "botnet_responder", 70),
    "1477": (NETWORK, "botnet_responder", 70),
    "1519": (NETWORK, "botnet_responder", 70),
    # Attacks the firewall dropped
    "22": (NETWORK, "ping_of_death", 40),
    "23": (NETWORK, "ip_spoof", 40),
    "25": (NETWORK, "syn_flood", 40),
    "27": (NETWORK, "land_attack", 40),
    "81": (NETWORK, "smurf_attack", 40),
    "82": (NETWORK, "port_scan", 30),  # possible
    "83": (NETWORK, "port_scan", 40),  # probable
    "177": (NETWORK, "port_scan", 40),  # TCP FIN scan
    "178": (NETWORK, "port_scan", 40),  # TCP Xmas scan
    "179": (NETWORK, "port_scan", 40),  # TCP Null scan
    "267": (NETWORK, "xmas_tree_attack", 40),
    "446": (NETWORK, "ftp_attack", 40),
    "527": (NETWORK, "ftp_attack", 40),
    "528": (NETWORK, "ftp_attack", 40),
    "580": (NETWORK, "invalid_packet", 30),  # TCP SYN/FIN
    "606": (NETWORK, "spank_attack", 40),
    # Logins
    "30": (AUTH, "admin_login_failed", 50),
    "200": (AUTH, "admin_login_failed", 50),  # CLI
    "35": (AUTH, "admin_login_disabled", 70),
    "32": (AUTH, "user_login_failed", 30),
    "33": (AUTH, "user_login_failed", 30),  # unknown user
    "243": (AUTH, "user_login_failed", 30),  # RADIUS
    "745": (AUTH, "user_login_failed", 30),  # LDAP
    "749": (AUTH, "user_login_failed", 30),  # LDAP credentials
    "987": (AUTH, "user_login_failed", 30),  # not found locally
    "329": (AUTH, "user_lockout", 60),
    "583": (AUTH, "user_login_disabled", 60),
    "140": (AUTH, "vpn_auth_failed", 30),  # XAUTH
    "67": (AUTH, "vpn_auth_failed", 30),  # IPsec
    "409": (AUTH, "vpn_auth_failed", 30),  # IKE notify AUTH_FAILED
    "312": (AUTH, "vpn_auth_failed", 30),  # L2TP local
    "344": (AUTH, "vpn_auth_failed", 30),  # L2TP user name
    # Configuration
    "1382": ("system", "config_changed", 20),
    "1432": ("system", "config_changed", 20),
    "574": ("system", "config_defaulted", 40),
}
# IPS priority (ipspri / pri of the signature): 1 high, 2 medium, 3 low.
SIGNATURE_PRIORITY = {"1": 70, "2": 50, "3": 30}
SIGNATURE_EVENTS = frozenset({"608", "609", "789", "790"})
PREVENTION = frozenset({"609", "790", "794", "809"})
ATTRIBUTES = ("sn", "c", "m", "gcat", "proto", "fw_action", "app", "appName", "sid", "ipscat")


def _text(value: Any) -> str | None:
    if value is None:
        return None
    text = redact_ips(str(value)).strip()
    return text[:MAX_TEXT] or None


def _endpoint(value: Any) -> tuple[str | None, str | None]:
    """``ip:port:interface[:host]`` (IPv4) or a bare address -> (address, port)."""
    text = str(value or "").strip()
    if not text:
        return None, None
    try:  # a bare address, IPv6 included
        ip = ipaddress.ip_address(text)
    except ValueError:
        head, _, rest = text.partition(":")
        try:
            ip = ipaddress.ip_address(head)
        except ValueError:
            return None, None
        port = rest.split(":", 1)[0]
        return (None if ip.is_unspecified else ip.compressed), (port or None)
    return (None if ip.is_unspecified else ip.compressed), None


def _observed(fields: Mapping[str, Any], now: datetime) -> datetime:
    """``time`` is the appliance clock; trusted only when it says UTC."""
    raw = str(fields.get("time") or "").strip()
    found = _TIME.match(raw)
    if found is None or not raw.endswith("UTC"):
        return now
    try:
        return datetime.strptime(found[1], "%Y-%m-%d %H:%M:%S").replace(tzinfo=UTC)
    except ValueError:
        return now


def classify(fields: Mapping[str, Any]) -> tuple[str, str, int] | None:
    if str(fields.get("id") or "").lower() == "sslvpn":  # Secure Mobile Access
        msg = str(fields.get("msg") or "").lower()
        if "login failed" in msg or "login denied" in msg:
            return AUTH, "sma_login_failed", 40
        return None
    event_id = str(fields.get("m") or "").strip()
    if event_id not in EVENTS:
        return None
    category, short, severity = EVENTS[event_id]
    if event_id in SIGNATURE_EVENTS:
        priority = str(fields.get("ipspri") or fields.get("spypri") or "").strip()
        severity = SIGNATURE_PRIORITY.get(priority, severity)
    return category, short, severity


def build(fields: Mapping[str, Any], message: SyslogMessage, now: datetime) -> list[EventIn]:
    found = classify(fields)
    if found is None:
        return []
    category, short, severity = found
    event_id = str(fields.get("m") or "")
    actor, _ = _endpoint(fields.get("src"))
    destination, dst_port = _endpoint(fields.get("dst"))
    if category == "authentication":  # the SonicWall itself, no peer (ADR 0040)
        destination = None
    attributes: dict[str, Any] = {}
    for key in ATTRIBUTES:
        value = _text(fields.get(key))
        if value is not None:
            attributes[key] = value
    msg = _text(fields.get("msg"))
    if msg is not None:
        attributes["msg"] = msg
    if dst_port is not None:
        attributes["dstport"] = dst_port[:10]
    if event_id in PREVENTION or str(fields.get("fw_action") or "").lower() == "drop":
        attributes["blocked"] = True
    device = _text(message.hostname)
    if device is not None:
        attributes["device"] = device
    if message.truncated:
        attributes["truncated"] = True
    # The signature is in ``sid`` and ``msg``: one type for each kind of detection.
    type_ = f"sonicwall.{short}"
    user = fields.get("usr") or fields.get("user")
    personal = {} if user in (None, "", '""') else {"username": str(user)[:256]}
    target = sign_in_facts(category, type_, attributes)
    return [
        EventIn(
            category=category,
            type=type_[:80],
            observed_at=_observed(fields, now),
            severity=severity,
            actor=actor,
            destination=destination,
            target=target,
            attributes=attributes,
            personal=personal,
        )
    ]


class SonicWallCollector(CollectorPlugin):
    name: ClassVar[str] = "sonicwall"
    version: ClassVar[str] = "1"
    mode: ClassVar[Literal["push", "pull", "syslog"]] = "syslog"
    source_class: ClassVar[str] = "firewall"
    device_product: ClassVar[tuple[str, str] | None] = ("SonicWall", "SonicOS")
    # usernames (pseudonyms) feed attributes.user, which the core derives
    normalized_attributes: ClassVar[frozenset[str] | None] = FIREWALL_ATTRIBUTES
    default_store_raw: ClassVar[bool] = False
    title: ClassVar[str] = "SonicWall"
    tagline: ClassVar[str] = "IPS, AV, botnet blocks, VPN and admin logins"
    summary: ClassVar[str] = (
        "Intrusion prevention, anti-virus, botnet blocks and failed VPN or admin logins "
        "from a SonicWall firewall or SMA appliance over syslog; traffic is counted, not stored."
    )

    def default_freshness_s(self, options: Mapping[str, Any]) -> int:
        return FRESHNESS_S

    def parse_syslog(
        self, message: SyslogMessage, options: Mapping[str, Any] = NO_OPTIONS
    ) -> list[EventIn]:
        fields = parse_kv(message.message)
        if "m" not in fields and str(fields.get("id") or "").lower() != "sslvpn":
            raise PayloadError("not a SonicWall message", code="not_sonicwall")
        return build(fields, message, datetime.now(UTC))

    def setup(self, url: str, token: str, options: Mapping[str, Any]) -> list[SetupStep]:
        return [
            SetupStep(
                title="Send SonicWall logs to seetact",
                kind="note",
                content=(
                    "Device → Log → Syslog (SonicOS 7/8; Manage → Log Settings → Syslog on 6.5): "
                    "add a syslog server with the seetact address and port 5514 (TCP if "
                    "your release offers it, otherwise UDP with the UDP listener on), and set "
                    "the Syslog Format to Default or Enhanced Syslog. Keep the Security "
                    "Services, Users and VPN events enabled for syslog; seetact drops "
                    "traffic reports itself."
                ),
            ),
            SetupStep(
                title="Use UTC timestamps",
                kind="note",
                content=(
                    "Tick 'Display UTC in logs (instead of local time)' so the event time "
                    "can be shown; seetact uses its own receive time for the level anyway."
                ),
            ),
            SetupStep(
                title="Allow the sender",
                kind="note",
                content=(
                    "Add the firewall's address (as seetact sees it) to this source's senders."
                ),
            ),
        ]
