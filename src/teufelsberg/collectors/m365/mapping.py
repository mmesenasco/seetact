# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Office 365 audit records → Teufelsberg events, for an allow-list of operations.

ADR 0039 point 2: only the operations below become events; every other record is
dropped here, before ingestion (ADR 0013). Field names follow the Office 365
Management Activity API schema: the common schema (``Operation``, ``UserId``,
``ClientIP``, ``CreationTime``), the Entra STS logon schema (``ErrorCode``), the Entra
base schema (``ModifiedProperties``, ``Target``, ``ActorIpAddress``) and the Exchange
admin schema (``Parameters`` as name and value pairs).

Accounts (ADR 0034): the account a successful sign-in, an MFA denial (the password was
right) or a change is about goes to ``identity["upn"]``; a failed attempt's name, which
may not exist, goes to ``personal["username"]``.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import UTC, datetime
from typing import Any

from teufelsberg.plugins.api import EventIn, redact_ips

TARGET = "microsoft-365"
MAX_TEXT = 200

# Entra sign-in error codes (AADSTS) with a meaning of their own.
MFA_DENIED = frozenset({"500121"})  # strong authentication failed: denied or not answered
MFA_REQUIRED = frozenset({"50074", "50076", "50079", "50072"})  # an MFA prompt, not a failure
SUCCESS_CODES = frozenset({"", "0"})

FORWARD_PARAMS = frozenset({"forwardto", "forwardasattachmentto", "redirectto"})
MAILBOX_FORWARD_PARAMS = frozenset({"forwardingsmtpaddress", "forwardingaddress"})
# Folders attackers move replies to so the owner does not see them.
HIDING_FOLDERS = re.compile(r"rss|conversation history|archive|junk|deleted items", re.I)

ENTRA_CHANGES: dict[str, tuple[str, int]] = {
    "Add member to role.": ("role_assigned", 60),
    "Add user.": ("account_created", 40),
    "Consent to application.": ("app_consent", 50),
    "Disable Strong Authentication.": ("mfa_disabled", 60),
}
EXCHANGE_RULE_OPS = frozenset({"New-InboxRule", "Set-InboxRule", "UpdateInboxRules"})
ALLOWED_OPERATIONS = frozenset(
    {"UserLoggedIn", "UserLoginFailed", "Update user.", "Set-Mailbox"}
    | set(ENTRA_CHANGES)
    | EXCHANGE_RULE_OPS
)


def _clean(value: Any) -> str:
    return redact_ips(str(value))[:MAX_TEXT]


def _ip(value: Any) -> str | None:
    """``203.0.113.5``, ``203.0.113.5:4433``, ``[2001:db8::1]:443`` or a bare IPv6."""
    if not isinstance(value, str) or not value:
        return None
    text = value.strip()
    if text.startswith("["):
        text = text[1 : text.find("]")] if "]" in text else text[1:]
    elif text.count(":") == 1:
        text = text.split(":", 1)[0]
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return None
    return None if address.is_loopback or address.is_unspecified else address.compressed


def _time(record: dict[str, Any]) -> datetime:
    value = str(record.get("CreationTime", ""))[:26].rstrip("Z")
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(value, fmt).replace(tzinfo=UTC)
        except ValueError:
            continue
    return datetime.now(UTC)


def _account(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    return text[:256] if text and "@" in text and len(text) <= 256 else None


def _pairs(items: Any) -> dict[str, str]:
    """Name/value pairs (``Parameters``, ``ExtendedProperties``) as a lower-cased dict."""
    out: dict[str, str] = {}
    if isinstance(items, list):
        for item in items[:100]:
            if isinstance(item, dict) and isinstance(item.get("Name"), str):
                out[item["Name"].lower()] = str(item.get("Value", ""))[:2000]
    return out


def _target_upn(record: dict[str, Any]) -> str | None:
    """The account an Entra change is about: a UPN in ``Target``, else ``ObjectId``."""
    targets = record.get("Target")
    if isinstance(targets, list):
        for t in targets[:20]:
            if isinstance(t, dict) and t.get("Type") in (5, "5", "UPN"):
                found = _account(t.get("ID"))
                if found:
                    return found
    return _account(record.get("ObjectId"))


def _true(value: str) -> bool:
    return value.strip().lower() in ("true", "1", "$true")


def _mail_rule_change(record: dict[str, Any]) -> str | None:
    """``mail_forwarding_created``, ``mail_rule_hiding``, both, or None for this rule."""
    params = _pairs(record.get("Parameters"))
    props = _pairs(record.get("OperationProperties"))  # UpdateInboxRules (Outlook)
    forwards = any(params.get(p) for p in FORWARD_PARAMS)
    hides = _true(params.get("deletemessage", "")) or bool(
        HIDING_FOLDERS.search(params.get("movetofolder", ""))
    )
    actions = props.get("ruleactions", "")
    forwards = forwards or bool(re.search(r"forward|redirect", actions, re.I))
    hides = hides or bool(re.search(r"delete", actions, re.I))
    if forwards and hides:
        return "mail_forward_and_hide"
    if forwards:
        return "mail_forwarding_created"
    if hides:
        return "mail_rule_hiding"
    return None


def to_event(record: dict[str, Any]) -> EventIn | None:
    """The event for an allowed operation, or None (the record is dropped)."""
    op = record.get("Operation")
    if not isinstance(op, str) or op not in ALLOWED_OPERATIONS:
        return None
    user = _account(record.get("UserId"))
    actor = _ip(record.get("ClientIP")) or _ip(record.get("ActorIpAddress"))
    attributes: dict[str, Any] = {"operation": _clean(op)}
    personal: dict[str, str] = {}
    identity: dict[str, str] = {}
    category, type_, severity = "system", "", 0

    if op == "UserLoggedIn":
        category, type_, severity = "authentication", "m365.signin.success", 10
        attributes["outcome"] = "success"
        if user:
            identity["upn"] = user
    elif op == "UserLoginFailed":
        code = str(record.get("ErrorCode", "")).strip()[:12]
        attributes["error_code"] = code
        category = "authentication"
        if code in MFA_DENIED:
            type_, severity = "m365.signin.mfa_denied", 40
            attributes["outcome"] = "failure"
            attributes["mfa"] = "denied"
            if user:  # the password was right: a real account under attack
                identity["upn"] = user
        elif code in MFA_REQUIRED:
            type_, severity = "m365.signin.mfa_required", 5
            attributes["mfa"] = "required"
            if user:
                identity["upn"] = user
        elif code in SUCCESS_CODES:
            return None  # an HTTP-level "failure" with no logon error: nothing happened
        else:
            type_, severity = "m365.signin.failure", 25
            attributes["outcome"] = "failure"
            if user:
                personal["username"] = user
    elif op in ENTRA_CHANGES:
        change, severity = ENTRA_CHANGES[op]
        type_ = "m365.directory." + change
        attributes["change"] = change
        account = (user if change == "app_consent" else _target_upn(record)) or user
        if account:
            identity["upn"] = account
    elif op == "Update user.":
        changed = record.get("ModifiedProperties")
        names = [
            str(m.get("Name", ""))
            for m in (changed if isinstance(changed, list) else [])[:50]
            if isinstance(m, dict)
        ]
        if not any("StrongAuthentication" in n for n in names):
            return None
        type_, severity = "m365.directory.mfa_method_changed", 40
        attributes["change"] = "mfa_method_changed"
        account = _target_upn(record) or user
        if account:
            identity["upn"] = account
    elif op in EXCHANGE_RULE_OPS:
        rule_change = _mail_rule_change(record)
        if rule_change is None:
            return None
        severity = {"mail_forward_and_hide": 70, "mail_forwarding_created": 60}.get(rule_change, 50)
        type_ = "m365.mail." + rule_change
        attributes["change"] = rule_change
        if user:
            identity["upn"] = user
    elif op == "Set-Mailbox":
        params = _pairs(record.get("Parameters"))
        if not any(params.get(p) for p in MAILBOX_FORWARD_PARAMS):
            return None
        type_, severity = "m365.mail.mailbox_forwarding", 65
        attributes["change"] = "mail_forwarding_created"
        account = _account(record.get("ObjectId")) or user
        if account:
            identity["upn"] = account

    return EventIn(
        category=category,
        type=type_,
        observed_at=_time(record),
        severity=severity,
        actor=actor,
        target=TARGET,
        attributes=attributes,
        personal=personal,
        identity=identity,
    )
