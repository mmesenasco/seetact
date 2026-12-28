# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""WatchGuard Firebox over syslog (ADR 0032): detections and failed logins in, traffic out.

Fireware (12.x and the 2026 releases) writes each message with a ``msg_id``
such as ``"3000-0150"``, the ID of the *Fireware Log Message Catalog*, and
classification goes by that ID only. Traffic messages are positional
(``Deny 203.0.113.7 192.0.2.10 http/tcp 40000 80 …``) followed by key=value
details; event and alarm messages are sentences. Addresses are read from the
positional source of traffic messages, and from the last ``from <address>``
of a sentence, which is where Fireware puts the remote party.

What becomes an event: IPS matches (packet filter and proxies); gateway
anti-virus finds; APT Blocker threats; Reputation Enabled Defense and
DNSWatch blocks of known-bad destinations; scan, flood, DDoS and spoofing
alarms; failed user, management, BOVPN and IKE/XAuth authentications and
lockouts; configuration changes. Everything else is filtered and counted
(ADR 0013): allowed and denied traffic, content-filter categories, status.

Built from the public *Fireware Log Message Catalog* (docs/integrations/watchguard.md).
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
_MSG_ID = re.compile(r'msg_id="?([0-9A-Fa-f]{4})-?([0-9A-Fa-f]{4})"?')
_DISPOSITION = re.compile(r"\b(?:Allow|Deny)\s+(\S+)\s+(\S+)\s+\S+\s+\d+\s+(\d+)\b")
_FROM = re.compile(r"\bfrom\s+\[?([0-9A-Fa-f.:]+)")
_USER_AT = re.compile(r"\[?([^\s\[\]@]{1,128})@[^\s\]]+\]?\s+from\b")
_LOCKED = re.compile(r"\bUser\s+(\S{1,128})\s+is locked out")
_APT_LEVEL = re.compile(r"Reason:\s*(high|medium|low)\s+APT threat", re.IGNORECASE)

IPS = ("network", "ips")
VIRUS = ("malware", "av")
VPN = ("authentication", "vpn_auth_failed")
# Catalog ID (without the hyphen) -> (category, short type, severity).
EVENTS: dict[str, tuple[str, str, int]] = {
    # IPS: packet filter and proxies (severity refined from the signature)
    "30000150": (*IPS, 50),
    "1AFF0025": (*IPS, 50),
    "1AFF0026": (*IPS, 50),
    "1BFF0011": (*IPS, 50),
    # Gateway AntiVirus
    "1AFF0028": (*VIRUS, 70),
    "1BFF000C": (*VIRUS, 70),
    "1CFF000E": (*VIRUS, 70),
    "21FF000F": (*VIRUS, 70),
    # APT Blocker (severity refined from the reason)
    "0F010015": ("malware", "apt", 60),
    # Known-bad destinations an inside host tried to reach
    "1AFF002C": ("network", "bad_reputation", 50),
    "1AFF0040": ("network", "dnswatch_blackhole", 60),
    "2DFF0006": ("network", "dnswatch_blackhole", 60),
    # Alarms
    "30000158": ("network", "ip_scan", 40),
    "30000159": ("network", "port_scan", 40),
    "30000153": ("network", "syn_flood", 40),
    "30000160": ("network", "ddos", 50),
    "30000169": ("network", "ip_spoof", 40),
    # Authentication
    "11000005": ("authentication", "user_auth_failed", 30),
    "11000007": ("authentication", "user_lockout", 60),
    "11000008": (*VPN, 30),  # BOVPN over TLS client
    "3E000003": ("authentication", "admin_login_failed", 50),
    "50000001": ("authentication", "admin_login_failed", 50),
    "02030011": (*VPN, 30),
    "02030012": (*VPN, 30),
    "02030020": (*VPN, 30),
    "021A0013": (*VPN, 30),
    "021A0014": (*VPN, 30),
    "02060001": (*VPN, 30),  # XAuth failed
    # Configuration
    "01010001": ("system", "config_changed", 20),
    "15000000": ("system", "config_changed", 20),
    "15000001": ("system", "config_changed", 20),
}
# Fireware IPS severity: 1 (information) to 5 (critical).
IPS_SEVERITY = {"5": 80, "4": 70, "3": 50, "2": 30, "1": 10}
APT_SEVERITY = {"high": 80, "medium": 60, "low": 40}
SIGNATURE_IDS = frozenset({"30000150", "1AFF0025", "1AFF0026", "1BFF0011"})
ATTRIBUTES = (
    "signature_id",
    "signature_name",
    "signature_cat",
    "severity",
    "virus",
    "host",
    "policy",
    "proxy_act",
    "geo_src",
    "geo_dst",
    "reputation",
)


def _text(value: Any) -> str | None:
    if value is None or value == "":
        return None
    text = redact_ips(str(value)).strip()
    return text[:MAX_TEXT] or None


def _address(value: str | None) -> str | None:
    if not value:
        return None
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    return None if ip.is_unspecified else ip.compressed


def message_id(text: str) -> str | None:
    found = _MSG_ID.search(text)
    return (found[1] + found[2]).upper() if found else None


def _actor(text: str) -> tuple[str | None, str | None, str | None]:
    """(source address, destination port, destination address) of a traffic line,
    else the last ``from``."""
    traffic = _DISPOSITION.search(text)
    if traffic is not None:
        return _address(traffic[1]), traffic[3], _address(traffic[2])
    froms = _FROM.findall(text)
    if not froms:
        return None, None, None
    found = froms[-1].rstrip(".:")
    if found.count(":") == 1:  # IPv4 with a port
        found = found.split(":", 1)[0]
    return _address(found), None, None


def _user(text: str) -> str | None:
    found = _LOCKED.search(text) or _USER_AT.search(text)
    return found[1] if found else None


def build(text: str, message: SyslogMessage, now: datetime) -> list[EventIn]:
    msg_id = message_id(text)
    if msg_id is None or msg_id not in EVENTS:
        return []
    category, short, severity = EVENTS[msg_id]
    try:
        fields = parse_kv(text)
    except PayloadError:
        fields = {}
    type_ = f"watchguard.{short}"
    # Signature and virus names stay in the attributes: one type for each kind.
    if msg_id in SIGNATURE_IDS:
        severity = IPS_SEVERITY.get(str(fields.get("severity") or ""), severity)
    elif short == "apt":
        level = _APT_LEVEL.search(text)
        severity = APT_SEVERITY.get(level[1].lower(), severity) if level else severity
    actor, dst_port, destination = _actor(text)
    attributes: dict[str, Any] = {"msg_id": f"{msg_id[:4]}-{msg_id[4:]}"}
    for key in ATTRIBUTES:
        value = _text(fields.get(key))
        if value is not None:
            attributes[key] = value
    if dst_port is not None:
        attributes["dst_port"] = dst_port
    path = _text(fields.get("path"))
    if path is not None:
        attributes["path"] = path.split("?", 1)[0] or "/"
    if re.search(r"\b(Deny|ProxyDeny|ProxyDrop|dropped|blocked|blackholed)\b", text):
        attributes["blocked"] = True
    device = _text(message.hostname)
    if device is not None:
        attributes["device"] = device
    if message.truncated:
        attributes["truncated"] = True
    user = _user(text) if category in ("authentication", "system") else None
    target = sign_in_facts(category, type_, attributes)
    return [
        EventIn(
            category=category,
            type=type_[:80],
            observed_at=now,
            severity=severity,
            actor=actor,
            destination=destination,
            target=target,
            attributes=attributes,
            personal={"username": user[:256]} if user else {},
        )
    ]


class WatchGuardCollector(CollectorPlugin):
    name: ClassVar[str] = "watchguard"
    version: ClassVar[str] = "1"
    mode: ClassVar[Literal["push", "pull", "syslog"]] = "syslog"
    source_class: ClassVar[str] = "firewall"
    device_product: ClassVar[tuple[str, str] | None] = ("WatchGuard", "Firebox and XTM Appliances")
    # usernames (pseudonyms) feed attributes.user, which the core derives
    normalized_attributes: ClassVar[frozenset[str] | None] = FIREWALL_ATTRIBUTES
    default_store_raw: ClassVar[bool] = False
    title: ClassVar[str] = "WatchGuard Firebox"
    short_title = "WatchGuard"
    tagline: ClassVar[str] = "IPS, AV, APT Blocker, VPN logins"
    summary: ClassVar[str] = (
        "IPS, anti-virus, APT Blocker and attack alarms and failed VPN or admin logins from "
        "a WatchGuard Firebox over syslog; traffic is counted, not stored."
    )

    def default_freshness_s(self, options: Mapping[str, Any]) -> int:
        return FRESHNESS_S

    def parse_syslog(
        self, message: SyslogMessage, options: Mapping[str, Any] = NO_OPTIONS
    ) -> list[EventIn]:
        if message_id(message.message) is None:
            return []  # Fireware lines without a catalog ID: status and debug text
        return build(message.message, message, datetime.now(UTC))

    def setup(self, url: str, token: str, options: Mapping[str, Any]) -> list[SetupStep]:
        return [
            SetupStep(
                title="Send Firebox logs to seetact",
                kind="note",
                content=(
                    "System → Logging → Syslog Server: tick 'Send log messages to these syslog "
                    "servers', add the seetact address with port 5514 and log format "
                    "Syslog, and tick 'The serial number of the device'. Turn on logging in "
                    "the IPS, Gateway AntiVirus, APT Blocker, Reputation Enabled Defense and "
                    "DNSWatch settings and in Default Threat Protection."
                ),
            ),
            SetupStep(
                title="Allow the sender",
                kind="note",
                content=(
                    "Add the Firebox's address (as seetact sees it) to this source's "
                    "senders. If your Fireware release sends syslog over UDP only, turn on "
                    "seetact's UDP listener and keep the Firebox on a local network."
                ),
            ),
        ]
