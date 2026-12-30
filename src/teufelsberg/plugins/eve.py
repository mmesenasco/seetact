# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Suricata EVE alerts for plugins (ADR 0014): one mapping, shared by every preset.

Suricata reports its detections as EVE JSON records (``event_type: alert``),
whether it runs on OPNsense, pfSense or on its own. ``alert_event`` turns one
record into an event; every other record type (flows, DNS, TLS, stats…) is
traffic, not a detection, and returns None so the core counts it as filtered.

The record is attacker-influenced (signature text quotes traffic, HTTP fields
are client-controlled): text is IP-redacted and clipped, URLs lose their query
string, and the user agent is not kept.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from teufelsberg.plugins.api import (
    ATTACK_TACTICS,
    CVE_IN_TEXT,
    EventIn,
    normalize_cve,
    redact_ips,
    type_part,
)

MAX_TEXT = 200
# Suricata priorities: 1 is the most severe. Rules without one count as 3.
PRIORITY_SEVERITY = {1: 70, 2: 50, 3: 30, 4: 10}
# Industrial protocols Suricata parses (app_proto values): an alert on one is marked
# ``ot`` so correlation and scoring can tell IT from OT (ADR 0022).
OT_PROTOCOLS = frozenset({"modbus", "dnp3", "enip"})
DIRECTIONS = frozenset({"to_server", "to_client"})
# Rules that match on the sender's address alone, whatever it sends: Emerging Threats
# writes them every day from address lists. Known by their published id blocks
# (community.emergingthreats.net/t/signature-id-allocation-ranges/491) or by name.
REPUTATION_SIDS = (
    range(2400000, 2401000),  # Spamhaus DROP
    range(2402000, 2402300),  # DShield
    range(2403300, 2404000),  # CINS
    range(2520000, 2525000),  # Tor exit nodes and relays
)
REPUTATION_NAMES = ("ET DROP ", "ET CINS ", "ET COMPROMISED ", "ET TOR Known Tor ")
REPUTATION = "reputation"
REPUTATION_SEVERITY = 10
# The same rules, when the listed address *answers* a connection opened from inside
CONTACT = "reputation_contact"
CONTACT_SEVERITY = 20


def _text(value: Any) -> str | None:
    if value is None or isinstance(value, (dict, list)):
        return None
    text = redact_ips(str(value)).strip()
    return text[:MAX_TEXT] or None


def _address(value: Any) -> str | None:
    try:
        ip = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None
    return None if ip.is_unspecified else ip.compressed


def _host(value: Any) -> str | None:
    if not isinstance(value, str) or _address(value):
        return None
    return _text(value)


def _int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _section(record: Mapping[str, Any], key: str) -> Mapping[str, Any]:
    value = record.get(key)
    return value if isinstance(value, Mapping) else {}


def _observed(value: Any, now: datetime) -> datetime:
    if not isinstance(value, str):
        return now
    try:
        stamp = datetime.fromisoformat(value.strip())
    except ValueError:
        return now
    return stamp if stamp.tzinfo is not None else stamp.replace(tzinfo=UTC)


ADDRESS_SEVERITY = {REPUTATION: REPUTATION_SEVERITY, CONTACT: CONTACT_SEVERITY}
MAX_CVES = 10

# ATT&CK tactic ids, as Emerging Threats rules write them in metadata.mitre_tactic_id.
TACTIC_IDS = {
    "TA0043": "reconnaissance",
    "TA0042": "resource-development",
    "TA0001": "initial-access",
    "TA0002": "execution",
    "TA0003": "persistence",
    "TA0004": "privilege-escalation",
    "TA0005": "defense-evasion",
    "TA0006": "credential-access",
    "TA0007": "discovery",
    "TA0008": "lateral-movement",
    "TA0009": "collection",
    "TA0011": "command-and-control",
    "TA0010": "exfiltration",
    "TA0040": "impact",
}
# Tactics a network sensor can name: what traffic shows. Persistence, privilege
# escalation, defense evasion, collection and resource development happen on hosts or
# outside the site; a rule that names one is still read, but a sensor does not watch
# them (the live display's ``reported_tactics``).
NETWORK_TACTICS = frozenset(
    {
        "reconnaissance",
        "initial-access",
        "execution",
        "credential-access",
        "discovery",
        "lateral-movement",
        "command-and-control",
        "exfiltration",
        "impact",
    }
)
MAX_TACTIC_VALUES = 14


def _tactic(alert: Mapping[str, Any]) -> str | None:
    """The ATT&CK tactic the alert's rule names in its metadata (Emerging Threats:
    ``mitre_tactic_id: [TA0011]``, ``mitre_tactic_name: [Command_And_Control]``). When it
    names several, the earliest in ATT&CK order, so a tag never makes an event look later
    in an attack than it is (as for Wazuh)."""
    metadata = alert.get("metadata")
    if not isinstance(metadata, Mapping):
        return None
    found: set[str] = set()
    ids = metadata.get("mitre_tactic_id")
    for value in ids[:MAX_TACTIC_VALUES] if isinstance(ids, list) else []:
        if isinstance(value, str) and value.strip().upper() in TACTIC_IDS:
            found.add(TACTIC_IDS[value.strip().upper()])
    names = metadata.get("mitre_tactic_name")
    for value in names[:MAX_TACTIC_VALUES] if isinstance(names, list) else []:
        if isinstance(value, str):
            name = value.strip().lower().replace("_", "-").replace(" ", "-")
            if name in ATTACK_TACTICS:
                found.add(name)
    return min(found, key=ATTACK_TACTICS.index) if found else None


def _cves(alert: Mapping[str, Any]) -> list[str]:
    """The CVEs an alert's rule names: its ``metadata.cve`` (ET rules write
    ``CVE_2021_44228``), else the ones written in the signature."""
    found: list[str] = []
    metadata = alert.get("metadata")
    values = metadata.get("cve") if isinstance(metadata, Mapping) else None
    for value in values if isinstance(values, list) else []:
        cve = normalize_cve(value)
        if cve and cve not in found:
            found.append(cve)
    if not found:
        signature = str(alert.get("signature") or "")[:500]
        for year, number in CVE_IN_TEXT.findall(signature):
            cve = f"CVE-{year}-{number}"
            if cve not in found:
                found.append(cve)
    return found[:MAX_CVES]


def _ends(
    record: Mapping[str, Any], alert: Mapping[str, Any]
) -> tuple[str | None, str | None, int | None]:
    """(actor, destination, destination port) of an alert.

    1. Suricata's ``alert.source``/``alert.target``, filled when the rule says which end
       is the target (``target:src_ip``/``target:dest_ip``), win.
    2. On a response (``direction: to_client``) the packet goes from server to client:
       the actor is whoever opened the flow (``flow.src_ip``, else ``dest_ip``).
    3. Otherwise, and on Suricata 6 without ``direction``: ``src_ip`` to ``dest_ip``.
    """
    source, target = _section(alert, "source"), _section(alert, "target")
    if _address(source.get("ip")) and _address(target.get("ip")):
        return _address(source.get("ip")), _address(target.get("ip")), _int(target.get("port"))
    if record.get("direction") == "to_client":
        flow = _section(record, "flow")
        actor = _address(flow.get("src_ip")) or _address(record.get("dest_ip"))
        destination = _address(flow.get("dest_ip")) or _address(record.get("src_ip"))
        port = _int(flow.get("dest_port"))
        return actor, destination, port if port is not None else _int(record.get("src_port"))
    return (
        _address(record.get("src_ip")),
        _address(record.get("dest_ip")),
        _int(record.get("dest_port")),
    )


def _actor_request(record: Mapping[str, Any], actor: str | None) -> bool:
    """The alert is on a request, sent by the actor, on a connection the actor opened.
    A rule that names the ends itself can make the server the actor, so the ends of the
    connection decide. Not said when the record does not say its direction."""
    if actor is None or record.get("direction") != "to_server":
        return False
    sender = _address(record.get("src_ip"))
    opened_by = _address(_section(record, "flow").get("src_ip")) or sender
    return sender == actor == opened_by


def address_rule(record: Mapping[str, Any], alert: Mapping[str, Any]) -> str | None:
    """What an alert of an address-list rule says: ``REPUTATION``, a listed address
    knocked; ``CONTACT``, a listed address answered a connection, so the one that opened
    it is the actor and the listed one the destination. None for any other rule, and when
    the record does not say its direction: that alert keeps its class."""
    kind = {"to_server": REPUTATION, "to_client": CONTACT}.get(str(record.get("direction")))
    return kind if kind is not None and _on_address_only(alert) else None


def _on_address_only(alert: Mapping[str, Any]) -> bool:
    if _int(alert.get("gid")) not in (1, None):
        return False
    sid = _int(alert.get("signature_id"))
    if sid is not None and any(sid in block for block in REPUTATION_SIDS):
        return True
    return str(alert.get("signature") or "").startswith(REPUTATION_NAMES)


def alert_event(
    record: Mapping[str, Any], now: datetime, *, prefix: str = "suricata"
) -> EventIn | None:
    """The event for one EVE alert, or None for any other EVE record."""
    alert = record.get("alert")
    if record.get("event_type") != "alert" or not isinstance(alert, Mapping):
        return None
    priority = _int(alert.get("severity"))
    attributes: dict[str, Any] = {}
    for key in ("signature", "category", "action"):
        value = _text(alert.get(key))
        if value is not None:
            attributes[key] = value
    for key in ("gid", "signature_id", "rev"):
        number = _int(alert.get(key))
        if number is not None:
            attributes[key] = number
    for key in ("proto", "app_proto", "in_iface"):
        value = _text(record.get(key))
        if value is not None:
            attributes[key] = value
    actor, destination, dest_port = _ends(record, alert)
    if dest_port is not None:
        attributes["dest_port"] = dest_port
    if record.get("direction") in DIRECTIONS:
        attributes["direction"] = record["direction"]
    if _actor_request(record, actor):
        attributes["actor_request"] = True
    if str(record.get("app_proto") or "").lower() in OT_PROTOCOLS:
        attributes["ot"] = True
    if alert.get("action") in ("blocked", "drop"):
        attributes["blocked"] = True
    tactic = _tactic(alert)
    if tactic is not None:
        attributes["attack_tactic"] = tactic
    cves = _cves(alert)
    if cves:
        attributes["cve"] = cves[0]  # the one rules and the inventory read
        if len(cves) > 1:
            attributes["cves"] = cves
    listed = address_rule(record, alert)
    http = _section(record, "http")
    tls = _section(record, "tls")
    url = _text(http.get("url"))
    if url is not None:
        attributes["url"] = url.split("?", 1)[0] or "/"
    return EventIn(
        category="network",
        # One type per rule class (classification.config: a few dozen), never per
        # signature: the signature and its id stay in the attributes (docs/events.md).
        type=f"{prefix}.{listed or type_part(alert.get('category'), 'alert')}",
        observed_at=_observed(record.get("timestamp"), now),
        severity=ADDRESS_SEVERITY.get(listed or "", PRIORITY_SEVERITY.get(priority or 3, 10)),
        actor=actor,
        destination=destination,  # the core keeps the external one
        target=_host(http.get("hostname")) or _host(tls.get("sni")),
        attributes=attributes,
    )
