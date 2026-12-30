# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""OPNsense over syslog (ADR 0032): IDS alerts and failed logins in, traffic counted out.

OPNsense forwards the logs of many programs to a remote syslog server. The
program name in the syslog header picks the reader:

- ``suricata``: EVE JSON alerts, when *Enable eve syslog output* is on
  (Services → Intrusion Detection). Other EVE records are traffic.
- ``audit``: Web GUI login failures, configuration changes, reboots and
  power-offs, and pages denied to a logged-in user.
- ``sshd`` and ``sshd-session`` (the name since OpenSSH 9.8): unknown users, failed
  passwords, and the PAM errors OPNsense's keyboard-interactive logins write.
- ``lockout_handler``: an address OPNsense blocked after repeated failures.
- ``openvpn_server<N>``: username/password failures, with the client address.

DHCP leases become inventory observations (ADR 0035): address, MAC address
and the hostname the client asked for. They update the asset list only and
count as filtered. Read from ``dnsmasq-dhcp``/``dnsmasq`` (``DHCPACK(igb1)
192.0.2.10 aa:bb:cc:dd:ee:ff name``), ISC ``dhcpd`` (``DHCPACK on 192.0.2.10
to aa:bb:cc:dd:ee:ff (name) via igb1``) and ``kea-dhcp4`` (``DHCP4_LEASE_ALLOC
[hwtype=1 aa:bb:cc:dd:ee:ff] ... lease 192.0.2.10 has been allocated``).

Everything else (``filterlog`` packet logs, unbound, configd…) is filtered and
counted (ADR 0013). A line of a program read here that matches none of its known
messages, or of a program not listed in ``ROUTINE_PROGRAMS``, counts as *not
recognised* instead: a new OPNsense release may have changed its wording.

The message texts come from the OPNsense core sources (``authgui.inc``,
``Config.php``, ``lockout_handler``…) and OpenSSH. Each is matched whole, and
the address is the last one on the line: OPNsense appends the real client
address after the username, so a username that contains "from 192.0.2.1" does
not change the actor. A username with a line break can still split a remote
syslog line in two (see docs/integrations/opnsense.md).
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Mapping, Sequence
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
    redact_ips,
)
from teufelsberg.plugins.eve import NETWORK_TACTICS, alert_event
from teufelsberg.plugins.firewall import FIREWALL_ATTRIBUTES, sign_in_facts
from teufelsberg.plugins.formats import parse_json
from teufelsberg.plugins.ssh import ssh_routine

FRESHNESS_S = 6 * 3600
MAX_TEXT = 200

_GUI_FAIL = re.compile(r"Web GUI authentication error for '(?P<user>.*)' from (?P<ip>\S+)$")
# "user name@address (who acts for them) changed…": the address is there when a browser
# or the API made the change (Config.php in OPNsense's sources)
_CONFIG = re.compile(
    r"^user (?P<user>.+?)(?: \([^()]{1,128}\))? changed configuration to \S+ in (?P<where>\S+)"
)
_FIRMWARE = re.compile(r"^\[Firmware\] User (?P<user>.+) executed a (?P<what>reboot|poweroff)$")
_ACL = re.compile(r"^uri (?P<uri>\S+) not accessible for user (?P<user>.+)$")
_LOCKOUT = re.compile(
    r"^lockout (?P<ip>\S+) \[using table (?P<table>[\w-]+)\] after (?P<n>\d+) attempts"
)
_SSH_INVALID = re.compile(r"^Invalid user (?P<user>.*) from (?P<ip>\S+) port \d+")
_SSH_FAILED = re.compile(r"^Failed (?P<method>password) for (?P<user>.*) from (?P<ip>\S+) port \d+")
# OpenSSH writes this line for every failed PAM login (auth-pam.c), with the client's
# address last. "Failed keyboard-interactive/pam" repeats some of them: it is not read.
_SSH_PAM = re.compile(
    r"^(?:error: )?PAM: .{1,100}? for (?P<illegal>illegal user )?(?P<user>.*) "
    r"from (?P<ip>\S+?)(?: \[preauth\])?$"
)
SSH_PROGRAMS = frozenset({"sshd", "sshd-session", "sshd-auth"})
_OVPN_FAIL = re.compile(
    r"^(?:\S+/)?(?P<ip>[0-9A-Fa-f.:]+?)(?::\d+)? TLS Auth Error: "
    r"Auth Username/Password verification failed for peer"
)


_DNSMASQ_ACK = re.compile(
    r"^(?:\d+ )?DHCPACK\([^)\s]{1,32}\) (?P<ip>[0-9A-Fa-f.:]+) (?P<mac>[0-9A-Fa-f:-]{11,23})"
    r"(?: (?P<host>\S+))?$"
)
_DHCPD_ACK = re.compile(
    r"^DHCPACK on (?P<ip>[0-9.]+) to (?P<mac>[0-9A-Fa-f:]{11,17})(?: \((?P<host>[^)]*)\))? via \S+"
)
_KEA_ALLOC = re.compile(
    r"^(?:.{0,120} )?DHCP4_LEASE_ALLOC \[hwtype=\d+ (?P<mac>[0-9A-Fa-f:]{11,17})\].*?"
    r": lease (?P<ip>[0-9.]+) has been allocated"
)


def _address(value: str | None) -> str | None:
    if value is None:
        return None
    try:
        ip = ipaddress.ip_address(value.strip().strip("[]"))
    except ValueError:
        return None
    return None if ip.is_unspecified else ip.compressed


def _text(value: str | None) -> str | None:
    if value is None:
        return None
    text = redact_ips(value).strip()
    return text[:MAX_TEXT] or None


def _event(
    category: str,
    type_: str,
    severity: int,
    now: datetime,
    *,
    ip: str | None = None,
    user: str | None = None,
    attributes: dict[str, Any] | None = None,
) -> EventIn:
    return EventIn(
        category=category,
        type=f"opnsense.{type_}",
        observed_at=now,
        severity=severity,
        actor=_address(ip),
        attributes={k: v for k, v in (attributes or {}).items() if v is not None},
        personal={"username": user[:256]} if user else {},
    )


def _suricata(text: str, now: datetime) -> list[EventIn]:
    if not text.lstrip().startswith("{"):
        return []  # Suricata's own status lines
    event = alert_event(parse_json(text), now)
    return [event] if event is not None else []


def _audit(text: str, now: datetime) -> list[EventIn]:
    if found := _GUI_FAIL.search(text):
        return [
            _event(
                "authentication", "gui_login_failed", 40, now, ip=found["ip"], user=found["user"]
            )
        ]
    if found := _CONFIG.match(text):
        where = _text(found["where"].split("?", 1)[0])
        name, _, address = found["user"].rpartition("@")
        ip = _address(address) if name else None
        user = name if ip is not None else found["user"]
        attributes = {"page": where}
        return [
            _event("system", "config_changed", 20, now, ip=ip, user=user, attributes=attributes)
        ]
    if found := _FIRMWARE.match(text):
        what = "device_rebooted" if found["what"] == "reboot" else "device_shutdown"
        return [_event("system", what, 40, now, user=found["user"])]
    if found := _ACL.match(text):
        page = _text(found["uri"].split("?", 1)[0])
        return [
            _event(
                "authentication",
                "page_denied",
                20,
                now,
                user=found["user"],
                attributes={"page": page, "outcome": "denied"},
            )
        ]
    # successful logins, expired sessions… and "user X could not authenticate for sshd":
    # it has no address, and sshd's own line about the same attempt has it
    return []


def _sshd(text: str, now: datetime) -> list[EventIn]:
    if found := _SSH_INVALID.match(text):
        return [
            _event(
                "authentication", "ssh_invalid_user", 30, now, ip=found["ip"], user=found["user"]
            )
        ]
    if found := _SSH_PAM.match(text):
        kind = "ssh_invalid_user" if found["illegal"] else "ssh_login_failed"
        return [
            _event(
                "authentication",
                kind,
                30,
                now,
                ip=found["ip"],
                user=found["user"],
                attributes={"method": "keyboard-interactive/pam"},
            )
        ]
    found = _SSH_FAILED.match(text)
    if found and not found["user"].startswith("invalid user "):  # already counted above
        attributes = {"method": found["method"]}
        return [
            _event(
                "authentication",
                "ssh_login_failed",
                30,
                now,
                ip=found["ip"],
                user=found["user"],
                attributes=attributes,
            )
        ]
    return []


def _lockout(text: str, now: datetime) -> list[EventIn]:
    if found := _LOCKOUT.match(text):
        attributes = {"table": found["table"], "attempts": int(found["n"])}
        return [_event("authentication", "lockout", 60, now, ip=found["ip"], attributes=attributes)]
    return []


def _openvpn(text: str, now: datetime) -> list[EventIn]:
    if found := _OVPN_FAIL.match(text):
        return [_event("authentication", "openvpn_auth_failed", 30, now, ip=found["ip"])]
    return []


def _lease(pattern: re.Pattern[str]) -> Callable[[str, datetime], Sequence[Parsed]]:
    def read(text: str, now: datetime) -> list[Parsed]:
        found = pattern.search(text.strip())
        ip = _address(found["ip"]) if found else None
        if found is None or ip is None:
            return []
        host = found.groupdict().get("host")
        try:
            return [
                ObservationIn(
                    kind="dhcp_lease",
                    observed_at=now,
                    ip=ip,
                    mac=clean_mac(found["mac"]),
                    hostname=clean_hostname(host) if host and host != "*" else None,
                )
            ]
        except ValueError:  # loopback or multicast: not a device
            return []

    return read


def reader(app_name: str | None) -> Callable[[str, datetime], Sequence[Parsed]] | None:
    name = (app_name or "").lower()
    if name in ("dnsmasq-dhcp", "dnsmasq"):
        return _lease(_DNSMASQ_ACK)
    if name == "dhcpd":
        return _lease(_DHCPD_ACK)
    if name in ("kea-dhcp4", "kea-dhcp4-server"):
        return _lease(_KEA_ALLOC)
    if name == "suricata":
        return _suricata
    if name == "audit":
        return _audit
    if name in SSH_PROGRAMS:
        return _sshd
    if name == "lockout_handler":
        return _lockout
    if re.fullmatch(r"openvpn_(server|client)\d+", name):
        return _openvpn
    return None


# Programs whose lines are never security events seetact reads (traffic, services,
# scheduled jobs). ``sudo`` and ``su`` are left out on purpose.
ROUTINE_PROGRAMS = frozenset(
    {
        *("api", "charon", "configctl", "configd", "cron", "devd", "dhclient", "dhcp6c"),
        *("dhcpd", "dnsmasq", "dnsmasq-dhcp", "dnsmasq-tftp", "dpinger", "filterlog"),
        *("flowd_aggregate", "hostwatch", "kea-ctrl-agent", "kea-dhcp4", "kea-dhcp4-server"),
        *("kea-dhcp6", "kernel", "lighttpd", "monit", "mpd5", "ntpd", "opnsense", "pkg"),
        *("pkg-static", "ppp", "radvd", "rtsold", "suricata", "syslog-ng", "unbound"),
    }
)
_AUDIT_ROUTINE = re.compile(
    r"Successful login for user|User logged out for user|Session timed out for user"
    r"|^user .+ (?:authenticated successfully|could not authenticate) for "
)
_OVPN_SIGN_IN = re.compile(r"auth\S* .*(?:fail|error|denied)|(?:fail|error|denied).* auth", re.I)


def unread(program: str | None, text: str) -> bool:
    """Whether a line that gave no event is one this plugin does not understand."""
    name = (program or "").rsplit("/", 1)[-1].lower().removesuffix(".py")
    if name == "audit":
        return _AUDIT_ROUTINE.search(text) is None
    if name in SSH_PROGRAMS:
        return not ssh_routine(text)
    if re.fullmatch(r"openvpn(_(server|client)\d+)?", name):  # says a lot about each tunnel
        return _OVPN_SIGN_IN.search(text) is not None
    return name not in ROUTINE_PROGRAMS


class OPNsenseCollector(CollectorPlugin):
    name: ClassVar[str] = "opnsense"
    version: ClassVar[str] = "1"
    mode: ClassVar[Literal["push", "pull", "syslog"]] = "syslog"
    source_class: ClassVar[str] = "firewall"
    device_product: ClassVar[tuple[str, str] | None] = ("OPNsense", "OPNsense")
    # usernames (pseudonyms) feed attributes.user, which the core derives
    normalized_attributes: ClassVar[frozenset[str] | None] = frozenset(
        {"cve", "attack_tactic", "actor_request", *FIREWALL_ATTRIBUTES}
    )
    reported_tactics: ClassVar[frozenset[str]] = NETWORK_TACTICS
    default_store_raw: ClassVar[bool] = False
    title: ClassVar[str] = "OPNsense"
    tagline: ClassVar[str] = "IDS alerts, logins, config changes, DHCP"
    summary: ClassVar[str] = (
        "Intrusion detection alerts, failed logins and configuration changes from an "
        "OPNsense firewall over syslog, and its DHCP leases for the inventory; packet logs "
        "are counted, not stored."
    )

    def default_freshness_s(self, options: Mapping[str, Any]) -> int:
        return FRESHNESS_S

    def parse_syslog(
        self, message: SyslogMessage, options: Mapping[str, Any] = NO_OPTIONS
    ) -> list[Parsed]:
        if message.app_name is None:
            raise PayloadError("a message without a program name", code="no_program")
        read = reader(message.app_name)
        if read is None:
            return []
        device = _text(message.hostname)
        events: list[Parsed] = []
        for event in read(message.message, datetime.now(UTC)):
            if isinstance(event, EventIn):
                if device is not None:
                    event.attributes.setdefault("device", device)
                if message.truncated:
                    event.attributes["truncated"] = True
                target = sign_in_facts(event.category, event.type, event.attributes)
                if event.target is None and target is not None:
                    event = event.model_copy(update={"target": target[:255]})
            events.append(event)
        return events

    def unread(self, message: SyslogMessage, options: Mapping[str, Any] = NO_OPTIONS) -> bool:
        return unread(message.app_name, message.message)

    def setup(self, url: str, token: str, options: Mapping[str, Any]) -> list[SetupStep]:
        return [
            SetupStep(
                title="Send OPNsense logs to seetact",
                kind="note",
                content=(
                    "System → Settings → Logging → Remote: add a destination with transport "
                    "TCP(4) or TLS(4), the seetact address and port 5514 (or 6514 for TLS), "
                    "and tick 'rfc5424'. Leave applications and levels empty to send everything: "
                    "seetact keeps the security events and counts the rest."
                ),
            ),
            SetupStep(
                title="Send intrusion detection alerts",
                kind="note",
                content=(
                    "Services → Intrusion Detection → Administration: tick 'Enable eve syslog "
                    "output' (advanced mode). seetact reads the EVE alerts only; the classic "
                    "'Enable syslog alerts' lines are counted as filtered."
                ),
            ),
            SetupStep(
                title="Allow the sender",
                kind="note",
                content=(
                    "Add the firewall's address (as seetact sees it) to this source's "
                    "senders, or its client certificate when you use TLS."
                ),
            ),
        ]
