# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""FortiGate over syslog (ADR 0032): security events in, traffic counted out.

FortiOS sends syslog in three formats, all read here:

- ``default``: ``<PRI>`` then key=value (``devname``, ``devid`` included);
- ``rfc5424``: an RFC 5424 header, then key=value;
- ``cef``: an RFC 3164 header, then CEF, with fields renamed (``src``, ``duser``,
  ``act``…) or prefixed with ``FTNTFGT``. They are mapped back to FortiOS names,
  so one classifier serves all three.

What becomes an event (everything else is *filtered* and counted, ADR 0013):

- UTM detections: IPS, anomaly (DoS), antivirus, WAF, virtual patching, DLP and
  file filter; web filter and DNS filter only for malicious categories;
- authentication: administrator login failures and lockouts, user
  authentication failures and lockouts (local, FSSO, NTLM), SSL-VPN login
  failures;
- system: configuration changed, reboot and shutdown, HA interface or state
  failures.

Traffic logs (including the session summaries of UTM-blocked sessions, which
would count an attack twice), statistics, successful logins, licences and
Security Rating results are filtered.

DHCP Ack logs (log IDs 26001 and 26011, when the FortiGate is the DHCP server)
become inventory observations: address, MAC address and the hostname the
client asked for. They update the asset list only and count as filtered
(ADR 0035).

Personal data: the source address goes to ``actor`` only; usernames go to
``personal``; every text attribute is IP-redacted and clipped. Event-log
``msg`` texts (which name users) are dropped for their fixed ``logdesc``, and
URLs lose their query string. Hostile values
(a username holding CLI commands, say) are plain text: never interpreted.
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
    ObservationIn,
    Parsed,
    PayloadError,
    SetupStep,
    SyslogMessage,
    clean_hostname,
    clean_mac,
    normalize_cve,
    redact_ips,
    type_part,
)
from teufelsberg.plugins.formats import parse_cef, parse_kv

FRESHNESS_S = 6 * 3600  # performance statistics arrive every few minutes when enabled
MAX_TEXT = 200
_UI_ADDRESS = re.compile(
    r"^(?:[a-z]+\()?([0-9a-f.:]{2,45})\)?$", re.IGNORECASE
)  # "GUI(192.0.2.1)", bare

# CEF names FortiOS uses for its own fields (Log Message Reference, "CEF support").
CEF_TO_FORTIOS = {
    "src": "srcip",
    "dst": "dstip",
    "spt": "srcport",
    "dpt": "dstport",
    "duser": "user",
    "suser": "user",
    "act": "action",
    "outcome": "status",
    "deviceExternalId": "devid",
    "request": "url",
    "requestClientApplication": "agent",
    "fname": "filename",
    "dhost": "hostname",
    "sproc": "ui",
    "externalId": "sessionid",
    "cnt": "count",
    "app": "service",
    "requestContext": "catdesc",
    "deviceInboundInterface": "srcintf",
    "deviceOutboundInterface": "dstintf",
    "smac": "mac",
}

# Keys of the CEF header itself, as ``parse_cef`` names them: not FortiOS fields.
CEF_HEADER = frozenset(
    {"cef_version", "vendor", "product", "device_version", "signature_id", "name", "severity"}
)

SEVERITY = {"critical": 90, "high": 70, "medium": 50, "low": 30, "info": 10, "information": 10}
LEVEL_SEVERITY = {
    "emergency": 90,
    "alert": 80,
    "critical": 70,
    "error": 50,
    "warning": 40,
    "notice": 20,
    "information": 10,
    "debug": 0,
}
MALICIOUS_WEB = ("malicious", "phishing", "spam url", "botnet", "command and control")
# FortiGuard web categories: 26 Malicious Websites, 61 Phishing, 86 Spam URLs.
MALICIOUS_CATEGORIES = frozenset({"26", "61", "86"})
# Antivirus event types that mean a detection; ``analytics`` is a sandbox submission.
AV_DETECTIONS = frozenset(
    {"infected", "machine-learning", "outbreak-prevention", "botnet", "content-disarm"}
)

# logid → (category, short type, severity) for event logs that matter.
ADMIN_LOGIN_OK = "0100032001"
EVENT_LOGIDS: dict[str, tuple[str, str, int]] = {
    "0100032001": ("authentication", "admin_login", 10),  # successful: kept for the chains
    "0100032002": ("authentication", "admin_login_failed", 50),
    "0100032021": ("authentication", "admin_login_disabled", 70),  # too many failures
    "0100032102": ("system", "config_changed", 20),
    "0100044544": ("system", "config_changed", 20),  # path configured
    "0100044545": ("system", "config_changed", 20),  # object configured
    "0100044546": ("system", "config_changed", 20),  # attribute configured
    "0100044547": ("system", "config_changed", 20),  # object attribute configured
    "0100032138": ("system", "device_rebooted", 40),
    "0100032200": ("system", "device_shutdown", 40),
    "0102043009": ("authentication", "user_auth_failed", 30),
    "0102043010": ("authentication", "user_lockout", 60),
    "0102043013": ("authentication", "fsso_auth_failed", 30),
    "0102043017": ("authentication", "ntlm_auth_failed", 30),
    "0102043018": ("authentication", "override_auth_failed", 30),
    "0101039426": ("authentication", "sslvpn_login_failed", 40),
}


def fields_of(message: SyslogMessage) -> dict[str, Any]:
    """FortiOS field names, whichever of the three formats arrived."""
    text = message.message
    if "CEF:" in text[:200]:
        cef = parse_cef(text)
        out: dict[str, Any] = {}
        for key, value in cef.items():
            if key.startswith("FTNTFGT"):
                out.setdefault(key[7:], value)
        labels = {k: v for k, v in cef.items() if re.fullmatch(r"cs\d+Label", k)}
        for label_key, label in labels.items():
            value = cef.get(label_key.removesuffix("Label"))
            if value is not None:
                out.setdefault(str(label).strip().lower().replace(" ", "_")[:40], value)
        for key, value in cef.items():
            name = CEF_TO_FORTIOS.get(key)
            if name is not None:
                out.setdefault(name, value)
        for key, value in cef.items():  # FortiOS names kept as they are (msg, reason, proto…)
            if key not in CEF_HEADER and not re.fullmatch(r"c[sn]\d+(Label)?", key):
                out.setdefault(key, value)
        cat = str(cef.get("cat") or "")
        if ":" in cat:
            out["type"], out["subtype"] = cat.split(":", 1)
        if out.get("subtype") == "vpn" and "remip" not in out and "dstip" in out:
            out["remip"] = out.pop("dstip")  # FortiOS puts the VPN client's address in dst
        return out
    if "logid=" not in text and "type=" not in text:
        raise PayloadError("not a FortiGate message", code="not_fortigate")
    return parse_kv(text)


def _text(value: Any) -> str | None:
    if value is None:
        return None
    text = redact_ips(str(value)).strip()
    return text[:MAX_TEXT] or None


def _address(value: Any) -> str | None:
    try:
        ip = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None
    return None if ip.is_unspecified else ip.compressed


def _observed(fields: Mapping[str, Any], now: datetime) -> datetime:
    """``eventtime`` is in ns since 8.0 (us or s on older releases); falls back to now."""
    try:
        raw = int(str(fields.get("eventtime", "")))
    except ValueError:
        return now
    for scale in (1e9, 1e6, 1e3, 1.0):
        seconds = raw / scale
        if 946684800 <= seconds < 4102444800:  # 2000 .. 2100
            return datetime.fromtimestamp(seconds, tz=UTC)
    return now


def _malicious(fields: Mapping[str, Any]) -> bool:
    if str(fields.get("cat") or "") in MALICIOUS_CATEGORIES:
        return True
    text = " ".join(str(fields.get(k) or "") for k in ("catdesc", "msg", "eventtype")).lower()
    return any(word in text for word in MALICIOUS_WEB)


def classify(fields: Mapping[str, Any]) -> tuple[str, str, int] | None:
    """(category, type, severity), or None for a message that is not a security event."""
    kind, sub = str(fields.get("type") or ""), str(fields.get("subtype") or "")
    action = str(fields.get("action") or "").lower()
    severity = SEVERITY.get(str(fields.get("severity") or "").lower())
    if kind == "utm":
        if sub in ("ips", "anomaly"):
            # The signature is in ``attack``/``attackid``: one type for every signature.
            return "network", f"fortigate.{sub}", severity or 50
        if sub == "virus":
            eventtype = str(fields.get("eventtype") or "")
            if eventtype == "analytics":
                return None  # a file sent to the sandbox, not a verdict
            if eventtype not in AV_DETECTIONS:
                return "system", f"fortigate.av.{type_part(eventtype, 'blocked')}", 40
            passed = action in ("passthrough", "monitored")  # an infected file got through
            # The virus name is in ``virus``: one type for a detection, one for a miss.
            if passed:
                return "malware", "fortigate.av.passed", 85
            return "malware", "fortigate.av.detected", 70
        if sub == "waf":
            name = type_part(str(fields.get("eventtype") or "").removeprefix("waf-"), sub)
            return "network", f"fortigate.waf.{name}", severity or 50
        if sub == "virtual-patch":
            return "network", "fortigate.virtual_patch", severity or 50
        if sub in ("dlp", "file-filter"):
            return "system", f"fortigate.{type_part(sub, 'dlp')}", 40
        if sub in ("webfilter", "dns") and _malicious(fields):
            return "network", f"fortigate.{sub}.malicious", 60
        return None
    if kind == "event":
        logid = str(fields.get("logid") or "")
        if logid in EVENT_LOGIDS:
            category, short, sev = EVENT_LOGIDS[logid]
            return category, f"fortigate.{short}", sev
        if sub == "vpn" and action == "ssl-login-fail":
            return "authentication", "fortigate.sslvpn_login_failed", 40
        if sub == "ha" and LEVEL_SEVERITY.get(str(fields.get("level")), 0) >= 40:
            return "system", f"fortigate.ha.{type_part(fields.get('logdesc'), 'event')}", 40
        return None
    return None  # traffic, fsw and the rest


ATTRIBUTES = (
    "devname",
    "vd",
    "logid",
    "subtype",
    "eventtype",
    "action",
    "status",
    "policyid",
    "profile",
    "service",
    "dstport",
    "cfgpath",  # what was configured (firewall.policy); cfgattr carries values, not kept
    "attack",
    "attackid",
    "cve",
    "ref",
    "virus",
    "filename",
    "url",
    "logdesc",
    "reason",
    "ui",
    "method",
    "level",
    "count",
)


# DHCP server Ack logs (IPv4, IPv6): the device that got the lease (ADR 0035).
DHCP_LEASE_LOGIDS = frozenset({"0100026001", "0100026011"})


def lease(fields: Mapping[str, Any], now: datetime) -> list[Parsed]:
    ip = _address(fields.get("ip") or fields.get("srcip"))
    if ip is None:
        return []
    try:
        return [
            ObservationIn(
                kind="dhcp_lease",
                observed_at=_observed(fields, now),
                ip=ip,
                mac=clean_mac(fields.get("mac")),
                hostname=clean_hostname(fields.get("hostname")),
            )
        ]
    except ValueError:  # loopback or multicast: not a device
        return []


def build(fields: Mapping[str, Any], message: SyslogMessage, now: datetime) -> list[Parsed]:
    if str(fields.get("logid") or "") in DHCP_LEASE_LOGIDS:
        return lease(fields, now)
    found = classify(fields)
    if found is None:
        return []
    category, type_, severity = found
    attributes: dict[str, Any] = {}
    for key in ATTRIBUTES:
        value = _text(fields.get(key))
        if value is not None:
            attributes[key] = value
    # Event-log messages name users ("User alice failed..."); their fixed ``logdesc`` is
    # kept instead. UTM messages are fixed texts.
    if fields.get("type") == "utm":
        msg = _text(fields.get("msg"))
        if msg is not None:
            attributes["msg"] = msg
    if "cve" in attributes:  # IPS names one or several ("CVE-2021-44228,CVE-2021-45046")
        cves = [c for c in (normalize_cve(v) for v in re.split(r"[,; ]+", attributes["cve"])) if c]
        if cves:
            attributes["cve"] = cves[0]
        else:
            del attributes["cve"]
    if "url" in attributes:  # query strings carry tokens and addresses
        attributes["url"] = attributes["url"].split("?", 1)[0] or "/"
    if "devname" not in attributes and message.hostname:
        attributes["devname"] = _text(message.hostname)
    if fields.get("action") in ("dropped", "blocked", "block", "clear_session", "reset"):
        attributes["blocked"] = True
    if message.truncated:
        attributes["truncated"] = True
    actor = _address(fields.get("remip") if fields.get("subtype") == "vpn" else None)
    actor = actor or _address(fields.get("srcip"))
    if actor is None:  # admin lockouts name the address only in ``ui`` (CEF: ``sproc``)
        found_ui = _UI_ADDRESS.match(str(fields.get("ui") or ""))
        actor = _address(found_ui.group(1)) if found_ui else None
    host = fields.get("hostname")
    target = None if host is None or _address(host) else _text(host)
    if category == "authentication":
        # the administrator login is the one success kept (VPN successes are filtered);
        # every other sign-in event is a failure or a lockout
        attributes["outcome"] = "success" if fields.get("logid") == ADMIN_LOGIN_OK else "failure"
    if type_ == "fortigate.config_changed":
        attributes["change"] = "policy_changed"
    if target is None and (category == "authentication" or type_ == "fortigate.config_changed"):
        # a VPN or admin sign-in is a sign-in to the FortiGate itself: its name is the
        # service attacked, so attempts from many addresses meet in one group
        target = attributes.get("devname")
    personal: dict[str, str] = {}
    user = fields.get("user")
    if user not in (None, "", "N/A"):
        personal["username"] = str(user)[:256]
    return [
        EventIn(
            category=category,
            type=type_[:80],
            observed_at=_observed(fields, now),
            severity=severity,
            actor=actor,
            # UTM detections name the address reached; events (VPN, admin) name the
            # FortiGate itself, which is no peer (ADR 0040).
            destination=_address(fields.get("dstip")) if fields.get("type") == "utm" else None,
            target=target,
            attributes=attributes,
            personal=personal,
        )
    ]


class FortiGateCollector(CollectorPlugin):
    name: ClassVar[str] = "fortigate"
    version: ClassVar[str] = "1"
    mode: ClassVar[Literal["push", "pull", "syslog"]] = "syslog"
    source_class: ClassVar[str] = "firewall"
    device_product: ClassVar[tuple[str, str] | None] = ("Fortinet", "FortiOS")
    normalized_attributes: ClassVar[frozenset[str] | None] = frozenset({"cve", "outcome", "user"})
    default_store_raw: ClassVar[bool] = False
    title: ClassVar[str] = "Fortinet FortiGate"
    short_title = "FortiGate"
    tagline: ClassVar[str] = "IPS, AV, DoS, web attacks, logins, DHCP"
    summary: ClassVar[str] = (
        "IPS, antivirus, DoS, web attacks and failed logins from a FortiGate over syslog, "
        "and its DHCP leases for the inventory; traffic logs are counted, not stored."
    )

    def default_freshness_s(self, options: Mapping[str, Any]) -> int:
        return FRESHNESS_S

    def parse_syslog(
        self, message: SyslogMessage, options: Mapping[str, Any] = NO_OPTIONS
    ) -> list[Parsed]:
        return build(fields_of(message), message, datetime.now(UTC))

    def setup(self, url: str, token: str, options: Mapping[str, Any]) -> list[SetupStep]:
        return [
            SetupStep(
                title="Send FortiGate logs to seetact",
                kind="command",
                content=(
                    "config log syslogd setting\n"
                    "    set status enable\n"
                    "    set server <seetact address>\n"
                    "    set port 5514\n"
                    "    set mode reliable\n"
                    "    set format default\n"
                    "end"
                ),
            ),
            SetupStep(
                title="Allow the sender",
                kind="note",
                content=(
                    "Add the FortiGate's address (as seetact sees it) to this source's "
                    "senders. Keep event, IPS, antivirus and anomaly logging on; seetact "
                    "drops traffic logs itself and only counts them."
                ),
            ),
        ]
