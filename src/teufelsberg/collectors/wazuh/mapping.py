# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Wazuh alert → Teufelsberg event.

Alert shape: the JSON Wazuh 4.x writes to ``alerts.json`` and hands to integrations
(``alert_format: json``). Rule ids, groups and levels follow the 4.14.9 ruleset.
Detection stays in Wazuh (ADR 0025): this maps what it found, it does not re-judge it.

- **Target** is the agent's address when it has a fixed one, so the asset meets what
  firewalls and IDS report (ADR 0019, ``asset``); otherwise the agent's name.
- **Actor** is the remote address the alert names (``data.srcip``, Windows
  ``ipAddress``), when it is a real address.
- **Usernames** never go to attributes: a failed attempt's name is an attempted name,
  stored as a pseudonym (``EventIn.personal``); the account of a successful sign-in or
  of a privilege change is an account the response may act on (``EventIn.identity``,
  ADR 0034).
- **ATT&CK tactic:** from ``rule.mitre`` when Wazuh gives one, else from our table of
  Windows event ids. When several are listed, the earliest in ATT&CK order is kept, so
  a tag never makes an event look later than it is. Authentication alerts never carry
  a tactic: Wazuh tags failed logons T1531 (impact), which would read as a late tactic.
- **Raw lines** (``full_log``) are not kept; text is IP-redacted and capped.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from teufelsberg.plugins.api import EventIn, redact_ips
from teufelsberg.plugins.rmm import tool_for
from teufelsberg.plugins.transfer import tool_for as transfer_tool_for

MAX_TEXT = 200
MAX_GROUPS = 12

# ATT&CK enterprise tactics in kill-chain order (names as the engine uses them).
TACTIC_ORDER = (
    "reconnaissance",
    "resource-development",
    "initial-access",
    "execution",
    "persistence",
    "privilege-escalation",
    "defense-evasion",
    "credential-access",
    "discovery",
    "lateral-movement",
    "collection",
    "command-and-control",
    "exfiltration",
    "impact",
)

# Windows event ids whose tactic is clear, for rules that carry no MITRE tag (78% of
# Wazuh's Windows rules). Sign-ins are left out on purpose: a logon is not an attack.
WINDOWS_EVENT_TACTICS: dict[str, str] = {
    "104": "defense-evasion",  # a log was cleared
    "1102": "defense-evasion",  # the security log was cleared
    "4697": "persistence",  # a service was installed
    "4698": "persistence",  # a scheduled task was created
    "4720": "persistence",  # a user account was created
    "4728": "persistence",  # member added to a global security group
    "4732": "persistence",  # member added to a local security group
    "4756": "persistence",  # member added to a universal security group
    "5001": "defense-evasion",  # Defender real-time protection disabled
    "7045": "persistence",  # a service was installed
}

# Rules that report a security sensor silenced or tampered with (sensor_state).
SENSOR_RULES: dict[str, str] = {
    "504": "disabled",  # Wazuh agent disconnected
    "506": "disabled",  # Wazuh agent stopped
    "62152": "disabled",  # Defender: real-time protection disabled
    "62157": "disabled",  # Defender: scanning for malware disabled
    "62159": "disabled",  # Defender: scanning for viruses disabled
    "67005": "disabled",  # Windows Defender Firewall disabled
    **{str(i): "disabled" for i in range(92008, 92016) if i != 92014},  # Defender via PowerShell
}
# Rules below level 7 the integration must still forward: a service installed (7045),
# which may be a remote-access tool, and seetact's rules for a data-transfer tool
# started (teufelsberg_rules.xml, level 5).
CHANGE_RULES = frozenset({"61138", "100730", "100731", "100732"})
SERVICE_EVENTS = frozenset({"7045", "4697"})
PROCESS_EVENTS = frozenset({"1", "4688"})  # Sysmon process creation, Windows 4688
TAMPER_GROUPS = frozenset({"logs_cleared", "log_clearing", "log_clearing_auditlog"})

AUTH_SUCCESS = frozenset({"authentication_success"})
AUTH_FAILURE = frozenset({"authentication_failed", "authentication_failures", "invalid_login"})
MALWARE = frozenset({"virus", "malware", "rootcheck", "virustotal", "yara"})
NETWORK = frozenset({"attack", "attacks", "ids", "web_scan", "recon", "sysmon_event3", "web"})

# Admin groups by well-known SID (names are localised): Administrators, and the domain's
# Domain, Schema and Enterprise Admins.
ADMIN_SIDS = re.compile(r"^S-1-5-32-544$|^S-1-5-21-[\d-]+-(512|518|519)$")
GROUP_ADD_EVENTS = frozenset({"4728", "4732", "4756"})
ADMIN_RULES = frozenset({"60154"})  # Administrators group changed

# Windows SIDs that name no person: the null SID, SYSTEM, LOCAL and NETWORK SERVICE.
NOT_A_PERSON_SIDS = frozenset({"S-1-0-0", "S-1-5-18", "S-1-5-19", "S-1-5-20"})
_SID = re.compile(r"^S-1-\d+(-\d+){1,14}$")

_AGENT_GONE = re.compile(r"Agent (?:disconnected|stopped): '([^']{1,255})'")
_CN = re.compile(r"^CN=((?:[^,\\]|\\.){1,256})", re.I)


class Rule(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str = Field(min_length=1, max_length=20, pattern=r"^\d+$")
    level: int = Field(ge=0, le=16)
    description: str = Field(default="", max_length=2000)
    groups: list[str] = Field(default_factory=list, max_length=100)
    mitre: dict[str, Any] = Field(default_factory=dict)


class Agent(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str | None = Field(default=None, max_length=20)
    name: str | None = Field(default=None, max_length=255)
    ip: str | None = Field(default=None, max_length=64)


class Alert(BaseModel):
    model_config = ConfigDict(extra="ignore")
    rule: Rule
    timestamp: str | None = Field(default=None, max_length=40)
    agent: Agent = Field(default_factory=Agent)
    data: dict[str, Any] = Field(default_factory=dict)
    decoder: dict[str, Any] = Field(default_factory=dict)
    full_log: str | None = Field(default=None, max_length=65536)


def _clean(value: Any) -> str:
    return redact_ips(str(value))[:MAX_TEXT]


def _ip(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    if address.is_loopback or address.is_unspecified:
        return None
    return address.compressed


def _time(alert: Alert) -> datetime:
    if alert.timestamp:
        try:
            return datetime.strptime(alert.timestamp, "%Y-%m-%dT%H:%M:%S.%f%z").astimezone(UTC)
        except ValueError:
            pass
    return datetime.now(UTC)


def _win(alert: Alert) -> tuple[str | None, dict[str, Any]]:
    win = alert.data.get("win")
    if not isinstance(win, dict):
        return None, {}
    system = win.get("system") if isinstance(win.get("system"), dict) else {}
    eventdata = win.get("eventdata") if isinstance(win.get("eventdata"), dict) else {}
    event_id = system.get("eventID") if isinstance(system, dict) else None
    return (str(event_id)[:10] if event_id is not None else None), eventdata or {}


def _name(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    value = value.strip()
    if not value or value in ("-", "SYSTEM") or value.endswith("$"):  # machine accounts
        return None
    cn = _CN.match(value)
    return (cn.group(1) if cn else value)[:256]


def _sid(value: Any) -> str | None:
    if not isinstance(value, str) or value in NOT_A_PERSON_SIDS or not _SID.match(value):
        return None
    return value


def _account_sid(event_id: str | None, eventdata: dict[str, Any]) -> str | None:
    """The SID of the account an event is about: the same in every event, where the
    name is not (a group change names the member by its distinguished name)."""
    if event_id in GROUP_ADD_EVENTS:
        return _sid(eventdata.get("memberSid"))
    if event_id == "4720":
        return _sid(eventdata.get("targetSid"))  # the new account
    return _sid(eventdata.get("targetUserSid"))


def _tactic(alert: Alert, groups: set[str], event_id: str | None) -> str | None:
    if groups & (AUTH_SUCCESS | AUTH_FAILURE):
        return None
    listed = alert.rule.mitre.get("tactic")
    names = []
    if isinstance(listed, list):
        for t in listed[:14]:
            if isinstance(t, str):
                name = t.strip().lower().replace(" ", "-")
                if name in TACTIC_ORDER:
                    names.append(name)
    if names:
        return min(names, key=TACTIC_ORDER.index)
    return WINDOWS_EVENT_TACTICS.get(event_id or "")


def _target(alert: Alert, attributes: dict[str, Any]) -> str | None:
    if alert.rule.id in ("504", "506") and alert.agent.id == "000":
        # the manager reports another agent: "<name>-<address>" in the message
        found = _AGENT_GONE.search(alert.full_log or "")
        if found:
            name, _, tail = found.group(1).rpartition("-")
            address = _ip(tail)
            attributes["agent_name"] = _clean(name if address else found.group(1))
            return address or _clean(found.group(1))
    if alert.agent.name:
        attributes["agent_name"] = _clean(alert.agent.name)
    return _ip(alert.agent.ip) or (_clean(alert.agent.name) if alert.agent.name else None)


def to_event(alert: Alert) -> EventIn:
    rule = alert.rule
    groups = {g for g in rule.groups if isinstance(g, str)}
    event_id, eventdata = _win(alert)
    attributes: dict[str, Any] = {
        "rule_id": rule.id,
        "level": rule.level,
        "description": _clean(rule.description),
        "groups": sorted(_clean(g)[:40] for g in groups)[:MAX_GROUPS],
    }
    if event_id:
        attributes["windows_event_id"] = event_id
    personal: dict[str, str] = {}
    identity: dict[str, str] = {}
    user = _name(eventdata.get("targetUserName")) or _name(alert.data.get("dstuser"))
    user = user or _name(alert.data.get("srcuser"))

    if groups & AUTH_SUCCESS:
        category = "authentication"
        attributes["outcome"] = "success"
        if user:
            identity["account"] = user
    elif groups & AUTH_FAILURE:
        category = "authentication"
        attributes["outcome"] = "failure"
        if user:
            personal["username"] = user
    elif groups & MALWARE:
        category = "malware"
    elif groups & NETWORK:
        category = "network"
    else:
        category = "system"

    if rule.id in SENSOR_RULES:
        attributes["sensor_state"] = SENSOR_RULES[rule.id]
    elif groups & TAMPER_GROUPS:
        attributes["sensor_state"] = "tampered"

    if rule.id in ADMIN_RULES or (
        event_id in GROUP_ADD_EVENTS and ADMIN_SIDS.match(str(eventdata.get("targetSid", "")))
    ):
        attributes["change"] = "role_assigned"
        member = _name(eventdata.get("memberName"))
        if member:
            identity["account"] = member
    elif event_id in SERVICE_EVENTS:
        tool = tool_for(eventdata.get("serviceName"), eventdata.get("imagePath"))
        if tool:
            attributes["change"] = "remote_access_installed"
            attributes["remote_access_tool"] = _clean(tool)
    elif event_id in PROCESS_EVENTS and (
        tool_name := transfer_tool_for(
            eventdata.get("image") or eventdata.get("newProcessName"),
            eventdata.get("originalFileName"),
        )
    ):
        attributes["transfer_tool"] = True
        attributes["transfer_tool_name"] = _clean(tool_name)
    elif "adduser" in groups or event_id == "4720":
        attributes["change"] = "account_created"
        if user:
            identity["account"] = user

    sid = _account_sid(event_id, eventdata)
    if sid:  # a pseudonym only: groups one account across events (``attributes.user``)
        personal["account_sid"] = sid

    tactic = _tactic(alert, groups, event_id)
    if tactic is None and attributes.get("transfer_tool"):
        tactic = "exfiltration"
    if tactic:
        attributes["attack_tactic"] = tactic

    actor = _ip(alert.data.get("srcip")) or _ip(eventdata.get("ipAddress"))
    target = _target(alert, attributes)
    return EventIn(
        category=category,
        type=f"wazuh.{rule.id}",
        observed_at=_time(alert),
        severity=round(min(rule.level, 15) * 100 / 15),
        actor=actor,
        target=target,
        attributes=attributes,
        personal=personal,
        identity=identity,
    )
