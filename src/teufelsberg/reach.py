# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""How far an event says someone got (ADR 0076).

``knock``: tried from outside, no sign of an effect. ``aimed``: the attempt has to do
with this site. ``inside``: a sign inside the network, or a sign-in that should not have
worked. ``advancing``: someone moves or does damage. None: code cannot place it.

An event is a knock only when code can say so. In doubt it has no reach, and nothing
reads None as harmless (silence is not safety). Worked out when read, never stored, from
what the core and the plugins already set; no source text decides it except the class
names of Suricata's own classification file.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any, Literal

Reach = Literal["knock", "aimed", "inside", "advancing"]
ORDER: tuple[Reach, ...] = ("knock", "aimed", "inside", "advancing")

# What only happens after someone is in
ADVANCING_TACTICS = frozenset({"lateral-movement", "collection", "exfiltration", "impact"})
# What a sensor at the perimeter can honestly say of an attempt from outside. Any other
# tactic on such an event may mean that it worked.
ATTEMPT_TACTICS = frozenset(
    {
        "reconnaissance",
        "resource-development",
        "initial-access",
        "credential-access",
        "discovery",
    }
)
# What a sensor may also call a request someone outside sent on a connection they opened:
# the rule names what the exploit is for, not what happened. Command and control,
# collection and exfiltration are not here: such a request may reach what is already in.
REQUEST_TACTICS = ATTEMPT_TACTICS | {
    "execution",
    "persistence",
    "privilege-escalation",
    "defense-evasion",
    "lateral-movement",
    "impact",
}
# Suricata's class for malware of any kind, also given to the requests of infected
# machines that look for others (Mirai and the like).
TROJAN_CLASS = "suricata.a_network_trojan_was_detected"
# Sources that see a machine or an account from inside
INSIDE_CLASSES = frozenset({"endpoint", "backup", "hypervisor"})
PERIMETER_CLASSES = frozenset({"ids", "firewall", "edge-detection", "cdn"})
FAILED = frozenset({"failure", "denied"})

# From this severity (medium and above) an alert about an own machine is a sign
MIN_INSIDE = 50

# Suricata's classes (classification.config) that say something worked, or that a
# machine is infected, as ``type_part`` writes them
SUCCESS_CLASS = "suricata.successful_"
INFECTION_CLASSES = frozenset(
    {
        TROJAN_CLASS,
        "suricata.malware_command_and_control_activity_detected",
        "suricata.domain_observed_used_for_c2_detected",
        "suricata.exploit_kit_activity_detected",
        "suricata.crypto_currency_mining_activity_detected",
    }
)

# What each correlation rule of the library says when it fires. Every rule is here:
# a test fails when one is added without a place.
RULES: dict[str, Reach] = {
    "corr.access_after_probing": "inside",
    "corr.actor_many_assets": "inside",
    "corr.admin_failures_then_change": "inside",
    "corr.admin_granted_then_signin": "inside",
    "corr.authentication_failure_burst": "aimed",
    "corr.backup_tampered_after_intrusion": "advancing",
    "corr.burst_then_success": "inside",
    "corr.deception_and_internal_evidence": "inside",
    "corr.detection_then_c2": "advancing",
    "corr.distributed_failures_on_target": "aimed",
    "corr.exploit_on_known_vulnerable_asset": "aimed",
    "corr.exploit_then_execution": "inside",
    "corr.firewall_changed_from_outside": "inside",
    "corr.hypervisor_opened_after_intrusion": "advancing",
    "corr.ioc_seen_internally": "inside",
    "corr.mail_rule_forward_and_hide": "inside",
    "corr.many_vms_powered_off": "advancing",
    "corr.mfa_denials_burst": "aimed",
    "corr.mfa_fatigue_then_success": "inside",
    "corr.new_account_then_remote_signin": "inside",
    "corr.origin_maybe_reached_around_cdn": "aimed",
    "corr.origin_reached_around_cdn": "aimed",
    "corr.outside_signin_then_execution": "inside",
    "corr.privilege_change_after_risky_signin": "inside",
    "corr.remote_access_after_outside_signin": "inside",
    "corr.sensor_disabled_then_activity": "inside",
    "corr.tactic_progression_on_asset": "inside",
    "corr.transfer_tool_after_intrusion": "advancing",
    "corr.vms_powered_off_after_access": "advancing",
}
# An outside address on many machines, or an outside address on a decoy and seen by
# another sensor, is still outside.
OUTSIDE_ALLOWED: dict[str, Reach] = {
    "corr.actor_many_assets": "aimed",
    "corr.deception_and_internal_evidence": "aimed",
}


def reach(event: Mapping[str, Any]) -> Reach | None:
    """The reach of an event as the API returns it."""
    a: Mapping[str, Any] = event.get("attributes") or {}
    category = str(event.get("category") or "")
    kind = str(event.get("type") or "")
    klass = event.get("source_class")
    tactic = a.get("attack_tactic")
    from_inside = event.get("actor_internal") is True
    outside = bool(event.get("actor")) and not from_inside

    if category == "correlation":
        if outside and kind in OUTSIDE_ALLOWED:
            return OUTSIDE_ALLOWED[kind]
        return RULES.get(kind)
    if category in ("vulnerability", "self"):
        return None  # what could happen, or seetact itself: nobody got anywhere

    if klass in INSIDE_CLASSES or from_inside:
        if tactic in ADVANCING_TACTICS:
            return "advancing"
        if category == "malware" and event.get("outcome") != "blocked":
            return "inside"
        if a.get("sensor_state") == "tampered":
            return "inside"
    if a.get("decoy_credential") is True or a.get("c2_connection") is True:
        return "inside"
    if category == "honeypot":
        return "inside" if from_inside else "aimed"
    if category == "authentication" and a.get("outcome") == "success":
        return "inside" if a.get("ioc_match") is True and outside else None
    if from_inside:
        # an alert about one of the site's own machines. A mistyped password is not one,
        # nor is an informational rule or a filtered web page.
        alert = category == "network" and klass in PERIMETER_CLASSES
        return "inside" if alert and int(event.get("severity") or 0) >= MIN_INSIDE else None
    if kind.startswith(SUCCESS_CLASS):
        return "inside"
    request = outside and a.get("actor_request") is True
    if not outside or klass in INSIDE_CLASSES:
        return None
    if kind in INFECTION_CLASSES and not (request and kind == TROJAN_CLASS):
        return None
    if a.get("known_exploited") is True:
        return "aimed"
    if tactic is not None and tactic not in (REQUEST_TACTICS if request else ATTEMPT_TACTICS):
        return None
    if category == "network" and klass in PERIMETER_CLASSES:
        return "knock"
    if category == "authentication" and a.get("outcome") in FAILED:
        return "knock"
    return None


def is_request(actor: str | None, internal: bool | None, attributes: Any) -> bool:
    """A request that an outside address sent, on a connection it opened."""
    asked = isinstance(attributes, Mapping) and attributes.get("actor_request") is True
    return asked and bool(actor) and internal is not True


def only_requests(events: Iterable[Mapping[str, Any]]) -> list[str]:
    """The types whose events, all of them, are requests from outside: what the rule
    calls them is what the sender looks like, not what a machine of the site did."""
    found: dict[str, bool] = {}
    for e in events:
        asked = is_request(e.get("actor"), e.get("actor_internal"), e.get("attributes"))
        kind = str(e.get("type") or "")
        found[kind] = found.get(kind, True) and asked
    return [kind for kind, asked in found.items() if kind and asked]


def requests_across(members: Iterable[Mapping[str, Any]]) -> list[str]:
    """The same over several episodes: a type counts when it does in each that has it."""
    found: dict[str, bool] = {}
    for m in members:
        asked = set(m.get("request_types") or [])
        for kind in m.get("types") or []:
            found[kind] = found.get(kind, True) and kind in asked
    return [kind for kind, asked in found.items() if asked]


def furthest(values: Iterable[str | None]) -> Reach | None:
    """The highest reach of several events; None when none has one."""
    found = {v for v in values if v}
    return next((r for r in reversed(ORDER) if r in found), None)
