# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Sophos Firewall over syslog (ADR 0032): detections and failed logins in, traffic out.

Sophos Firewall (SFOS 19 to 22) sends key=value messages in two layouts, the
*Device Standard* (legacy) format and the *Sophos Fusion / Central Reporting*
format. Both carry ``log_type``, ``log_component`` and ``log_subtype``, which
are what this plugin classifies on; field names that differ between the two
(``src_ip``/``sourceip``, ``user_name``/``user``, ``virus``/``malware``,
``priority``/``severity``) are both read.

What becomes an event: IPS signatures and anomalies; anti-virus and PUA
detections; ATP (a host talking to a known command-and-control server);
Zero Day Protection verdicts of *malicious*; web application firewall blocks
of attacks; DoS and IP spoof drops; failed logins on the admin console, the
user portal, VPNs and firewall authentication; IPsec authentication
failures; administrator changes. Everything else is filtered and counted
(ADR 0013): firewall rule allow/deny/drop, web filter categories, statistics,
heartbeats, successful logins.

Built from the public *Sophos Firewall syslog guide* (docs/integrations/sophos.md).
"""

from __future__ import annotations

import ipaddress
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
    type_part,
)
from teufelsberg.plugins.firewall import FIREWALL_ATTRIBUTES, sign_in_facts
from teufelsberg.plugins.formats import parse_kv

FRESHNESS_S = 6 * 3600
MAX_TEXT = 200

# Syslog-style priorities Sophos writes in ``priority`` (legacy) or ``severity`` (Fusion).
PRIORITY = {
    "emergency": 80,
    "alert": 70,
    "critical": 70,
    "error": 60,
    "warning": 50,
    "notice": 40,
    "information": 30,
    "informational": 30,
}
VPN_COMPONENTS = frozenset(
    {
        "vpn authentication",
        "ssl vpn authentication",
        "dial-in authentication",
        "vpn portal authentication",
    }
)
ADMIN_COMPONENTS = frozenset({"gui", "cli", "appliance", "appliance access", "ssh"})
WAF_ATTACKS = {"waf": 50, "cookie": 40, "url hardening": 40, "form hardening": 40, "av": 70}
IPSEC_AUTH_FAILURES = frozenset({"18046", "18047"})
ATTRIBUTES = (
    "log_component",
    "log_subtype",
    "status",
    "fw_rule_id",
    "idp_policy_id",
    "signature_id",
    "signature_msg",
    "classification",
    "category",
    "platform",
    "dst_port",
    "protocol",
    "reason",
    "auth_mechanism",
    "client_used",
    "virus",
    "malware",
    "threatname",
    "file_name",
    "file_hash",
    "url",
    "message",
)


def _get(fields: Mapping[str, Any], *names: str) -> str:
    for name in names:
        value = fields.get(name)
        if value not in (None, ""):
            return str(value)
    return ""


def _text(value: Any) -> str | None:
    if value is None or value == "":
        return None
    text = redact_ips(str(value)).strip()
    return text[:MAX_TEXT] or None


def _address(value: str) -> str | None:
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    return None if ip.is_unspecified else ip.compressed


def _message_id(fields: Mapping[str, Any]) -> str:
    """``messageid`` (Fusion) or the last five digits of the 12-digit ``log_id``."""
    explicit = _get(fields, "messageid", "message_id")
    if explicit:
        return explicit.lstrip("0")
    log_id = _get(fields, "log_id")
    return log_id[-5:].lstrip("0") if len(log_id) == 12 and log_id.isdigit() else ""


def _observed(fields: Mapping[str, Any], now: datetime) -> datetime:
    """Fusion ``timestamp`` carries its offset; the legacy date/time pair does not."""
    raw = _get(fields, "timestamp")
    if raw:
        try:
            stamp = datetime.fromisoformat(raw)
        except ValueError:
            return now
        if stamp.tzinfo is not None:
            return stamp.astimezone(UTC)
    return now


def _severity(fields: Mapping[str, Any], default: int) -> int:
    return PRIORITY.get(_get(fields, "severity", "priority").lower(), default)


def classify(fields: Mapping[str, Any]) -> tuple[str, str, int] | None:
    kind = _get(fields, "log_type").lower()
    component = _get(fields, "log_component").lower()
    subtype = _get(fields, "log_subtype").lower()
    status = _get(fields, "status").lower()
    if kind == "idp" and subtype in ("detect", "drop"):
        # The signature is in ``signature_id``/``signature_msg``: one type for all.
        return "network", "sophos.idp", _severity(fields, 50)
    if kind == "anti-virus" and subtype in ("virus", "pua"):
        # The name is in ``virus``/``malware``.
        return "malware", f"sophos.av.{subtype}", 70 if subtype == "virus" else 40
    if kind == "atp" and subtype in ("alert", "drop"):
        return "malware", "sophos.atp", 80  # the threat is in ``threatname``
    if kind in ("sandbox", "zero day protection") and "malicious" in _get(fields, "reason").lower():
        return "malware", "sophos.sandbox.malicious", 70
    if kind == "waf" and subtype == "denied":
        reason = _get(fields, "reason").lower()
        if reason in WAF_ATTACKS:
            return "network", f"sophos.waf.{type_part(reason, 'attack')}", WAF_ATTACKS[reason]
        return None  # geoip, dnsrbl: policies
    if kind == "firewall" and component in ("dos attack", "ip spoof"):
        return "network", f"sophos.{type_part(component, 'attack')}", 40
    if kind == "event":
        if component == "ipsec" and _message_id(fields) in IPSEC_AUTH_FAILURES:
            return "authentication", "sophos.vpn_auth_failed", 30
        if status == "failed" and subtype in ("authentication", "admin"):
            if component in VPN_COMPONENTS:
                return "authentication", "sophos.vpn_auth_failed", 40
            if subtype == "admin" or component in ADMIN_COMPONENTS:
                return "authentication", "sophos.admin_login_failed", 50
            return "authentication", "sophos.user_login_failed", 30
        if subtype == "admin" and status != "failed":
            text = _get(fields, "message").lower()
            if not any(word in text for word in ("logged in", "logged out", "login", "logout")):
                return "system", "sophos.config_changed", 20
    return None


def build(fields: Mapping[str, Any], message: SyslogMessage, now: datetime) -> list[EventIn]:
    found = classify(fields)
    if found is None:
        return []
    category, type_, severity = found
    attributes: dict[str, Any] = {}
    for key in ATTRIBUTES:
        value = _text(fields.get(key))
        if value is not None:
            attributes[key] = value
    if "url" in attributes:
        attributes["url"] = attributes["url"].split("?", 1)[0] or "/"
    device = _text(_get(fields, "device_name") or message.hostname)
    if device is not None:
        attributes["device"] = device
    subtype = _get(fields, "log_subtype").lower()
    if subtype in ("drop", "denied") or _get(fields, "log_type").lower() == "anti-virus":
        attributes["blocked"] = True
    if message.truncated:
        attributes["truncated"] = True
    user = _get(fields, "user_name", "user")
    if category == "authentication" or category == "system":
        attributes.pop("message", None)  # event messages name users and addresses
    target = sign_in_facts(category, type_, attributes)
    return [
        EventIn(
            category=category,
            type=type_[:80],
            observed_at=_observed(fields, now),
            severity=severity,
            actor=_address(_get(fields, "src_ip", "sourceip")),
            # Detections name the address reached; logins and admin events name the
            # firewall itself (ADR 0040).
            destination=None
            if category in ("authentication", "system")
            else _address(_get(fields, "dst_ip", "destinationip")),
            target=target,
            attributes=attributes,
            personal={"username": user[:256]} if user else {},
        )
    ]


class SophosCollector(CollectorPlugin):
    name: ClassVar[str] = "sophos"
    version: ClassVar[str] = "1"
    mode: ClassVar[Literal["push", "pull", "syslog"]] = "syslog"
    source_class: ClassVar[str] = "firewall"
    device_product: ClassVar[tuple[str, str] | None] = ("Sophos", "Firewall")
    # usernames (pseudonyms) feed attributes.user, which the core derives
    normalized_attributes: ClassVar[frozenset[str] | None] = FIREWALL_ATTRIBUTES
    default_store_raw: ClassVar[bool] = False
    title: ClassVar[str] = "Sophos Firewall"
    tagline: ClassVar[str] = "IPS, AV, ATP, WAF, VPN and admin logins"
    summary: ClassVar[str] = (
        "IPS, anti-virus, ATP and WAF detections and failed VPN or admin logins from a "
        "Sophos Firewall over syslog; traffic is counted, not stored."
    )

    def default_freshness_s(self, options: Mapping[str, Any]) -> int:
        return FRESHNESS_S

    def parse_syslog(
        self, message: SyslogMessage, options: Mapping[str, Any] = NO_OPTIONS
    ) -> list[EventIn]:
        fields = parse_kv(message.message)
        if "log_type" not in fields:
            raise PayloadError("not a Sophos Firewall message", code="not_sophos")
        return build(fields, message, datetime.now(UTC))

    def setup(self, url: str, token: str, options: Mapping[str, Any]) -> list[SetupStep]:
        return [
            SetupStep(
                title="Send Sophos Firewall logs to seetact",
                kind="note",
                content=(
                    "Configure → System services → Log settings → Syslog servers → Add: the "
                    "seetact address, port 5514, protocol TCP (or TCP-TLS on port 6514 with "
                    "a certificate), log format Device standard or Sophos Fusion. In the log "
                    "selection, tick at least IPS, Anti-virus, ATP, Zero-day protection, WAF, "
                    "Authentication, Admin and System events; traffic logs may stay off."
                ),
            ),
            SetupStep(
                title="Allow the sender",
                kind="note",
                content=(
                    "Add the firewall's address (as seetact sees it) to this source's "
                    "senders, or its certificate when you use TLS."
                ),
            ),
        ]
