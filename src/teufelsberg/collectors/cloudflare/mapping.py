# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Cloudflare security events → seetact events.

One record of the GraphQL Analytics dataset ``firewallEventsAdaptive`` is one request a
Cloudflare security product acted on. The actor is the client address Cloudflare saw
(``clientIP``), the target the host the request named (``clientRequestHTTPHost``, a name
of the zone; the core keeps it only when the site recognises it, ADR 0022).

What Cloudflare did becomes the outcome (``outcome.py``): a block, a closed connection or
a failed challenge is *blocked*; a challenge issued is *unknown*, since a challenge can be
solved; ``log`` and a solved challenge are *not blocked*. Exemptions the zone's owner
configured (``allow``, ``bypass``, ``skip``) and repeat visits with a clearance cookie
(``…Bypassed``) are not attacks and are dropped here.

The product (``source``) chooses the type, from a closed set with one sentence each in
``explain.py``. Text from Cloudflare (the rule's description, the path) is third-party
input: control characters removed, addresses redacted, cut short. The query string and
the user agent are never read.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import UTC, datetime
from typing import Any

from teufelsberg.plugins.api import EventIn, redact_ips

MAX_TEXT = 160
MAX_PATH = 200
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]+")
_SPACE = re.compile(r"\s+")
_RULE_ID = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
_RAY = re.compile(r"^[0-9a-fA-F]{8,32}$")

# what Cloudflare did → blocked (True), not blocked (False), unknown (None)
BLOCKED = frozenset({"block", "connectionclose", "challengefailed", "jschallengefailed"})
CHALLENGED = frozenset({"challenge", "jschallenge", "managedchallenge"})
PASSED = frozenset(
    {
        "log",
        "challengesolved",
        "jschallengesolved",
        "managedchallengeinteractivesolved",
        "managedchallengenoninteractivesolved",
    }
)
KNOWN_ACTIONS = BLOCKED | CHALLENGED | PASSED

# Cloudflare's product (``source``, compared without case or punctuation) → event type
GROUPS: dict[str, str] = {
    "waf": "waf_managed",
    "firewallmanaged": "waf_managed",
    "firewallcustom": "waf_custom",
    "firewallrules": "waf_custom",
    "ip": "waf_custom",
    "iprange": "waf_custom",
    "asn": "waf_custom",
    "country": "waf_custom",
    "zonelockdown": "waf_custom",
    "uablock": "waf_custom",
    "validation": "waf_custom",
    "ratelimit": "rate_limit",
    "ratelimitrules": "rate_limit",
    "bic": "bot",
    "hot": "bot",
    "botfight": "bot",
    "botmanagement": "bot",
    "securitylevel": "bot",
    "l7ddos": "ddos",
    "apishield": "api_shield",
    "apishieldschemavalidation": "api_shield",
    "apishieldtokenvalidation": "api_shield",
    "apishieldsequencemitigation": "api_shield",
    "apishieldvolumetricabusedetection": "api_shield",
    "dlp": "other",
}
# event type → base severity (an attack rule weighs more than a bot check)
TYPES: dict[str, int] = {
    "cloudflare.waf_managed": 50,
    "cloudflare.waf_custom": 40,
    "cloudflare.rate_limit": 40,
    "cloudflare.bot": 30,
    "cloudflare.ddos": 50,
    "cloudflare.api_shield": 40,
    "cloudflare.other": 30,
}


def _key(value: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(value or "").lower())[:64]


def _text(value: Any, limit: int = MAX_TEXT) -> str | None:
    if not isinstance(value, str):
        return None
    s = _SPACE.sub(" ", _CONTROL.sub(" ", redact_ips(value))).strip()
    return s[:limit] or None


def _ip(value: Any) -> str | None:
    try:
        return ipaddress.ip_address(str(value).strip()).compressed
    except ValueError:
        return None


def _when(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        when = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return when if when.tzinfo else when.replace(tzinfo=UTC)


def event_key(record: dict[str, Any]) -> str:
    """One request can match several rules: the ray and the rule together name a record."""
    return f"{str(record.get('rayName') or '')[:32]}|{str(record.get('ruleId') or '')[:64]}"


def event_type(source: Any) -> str:
    return "cloudflare." + GROUPS.get(_key(source), "other")


def to_event(record: dict[str, Any]) -> EventIn | None:
    """The event for one record, or None for one that is not an attack or cannot be read."""
    action = _key(record.get("action"))
    if action not in KNOWN_ACTIONS:
        return None  # allow, bypass, skip, clearance cookies, and anything new
    actor = _ip(record.get("clientIP"))
    when = _when(record.get("datetime"))
    if actor is None or when is None:
        return None
    kind = event_type(record.get("source"))
    severity = TYPES[kind]
    attributes: dict[str, Any] = {"cf_action": action, "cf_source": _key(record.get("source"))}
    if action in BLOCKED:
        attributes["blocked"] = True
        severity -= 10
    elif action in PASSED:
        attributes["blocked"] = False  # it reached the origin
        severity += 15
    rule = str(record.get("ruleId") or "")
    if _RULE_ID.match(rule):
        attributes["rule_id"] = rule
    ray = str(record.get("rayName") or "")
    if _RAY.match(ray):
        attributes["ray_id"] = ray.lower()
    description = _text(record.get("description"))
    if description:
        attributes["description"] = description
    path = _text(record.get("clientRequestPath"), MAX_PATH)
    if path:
        attributes["path"] = path.partition("?")[0]
    host = str(record.get("clientRequestHTTPHost") or "").strip().lower().rstrip(".")
    return EventIn(
        category="network",
        type=kind,
        observed_at=when,
        severity=max(0, min(100, severity)),
        actor=actor,
        target=host[:255] or None,
        attributes=attributes,
    )
