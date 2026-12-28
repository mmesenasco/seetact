# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Nextcloud over syslog: sign-ins, accounts, admin rights and shares that leave the
organisation, from the audit log (the ``admin_audit`` app).

Nextcloud writes one JSON object per line (``reqId``, ``time``, ``remoteAddr``, ``user``,
``app``, ``message``, ``userAgent``, ``version`` and, from version 36, ``data.operation``,
a stable identifier of the action). With ``log_type_audit`` set to ``syslog`` the line
arrives as the body of a syslog message; with rsyslog reading ``audit.log`` it is the
whole message. Only the actions below become events, matched on ``data.operation``
when it is there and on the message the app has written since version 31 otherwise:

- sign-ins: failed, successful, a second factor refused;
- accounts: created, a password changed, added to the ``admin`` group;
- shares that leave the organisation: a public link, an e-mail recipient, a user or a
  group on another server;
- an app enabled;
- the core's brute-force protection noticing an address (``Bruteforce attempt from``).

Everything else, file operations first, is counted and dropped: seetact is not a
SIEM (ADR 0013). The core's own ``Login failed: ... (Remote IP: ...)`` repeats the audit
line for the same attempt and is dropped too, so a failure counts once. Names of
accounts go to ``personal`` (attempted names) or ``identity`` (accounts that exist),
never to the attributes; file paths and share tokens are never kept.
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any, ClassVar, Literal

from teufelsberg.plugins.api import (
    NO_OPTIONS,
    CollectorPlugin,
    EventIn,
    SetupStep,
    SyslogMessage,
    clean_hostname,
)

# Every sign-in, every client sync and the background jobs write to the audit log: a
# day without a line means the forwarding stopped.
FRESHNESS_S = 24 * 3600
MAX_NAME = 256  # an account name as Nextcloud allows it
ADMIN_GROUP = "admin"

LOGIN_FAILED = re.compile(r'^Login failed: "(.{1,256})"$', re.S)
LOGIN_OK = re.compile(r'^Login successful: "(.{1,256})"$', re.S)
TWO_FACTOR_FAILED = re.compile(r"^Failed two factor attempt by user (.{1,256}?) \(")
USER_CREATED = re.compile(r'^User created: "(.{1,256})"$', re.S)
PASSWORD_CHANGED = re.compile(r'^Password of user "(.{1,256})" has been changed$', re.S)
GROUP_ADDED = re.compile(r'^User "(.{1,256})" added to group "(.{1,256})"$', re.S)
APP_ENABLED = re.compile(r'^App "([A-Za-z0-9_.-]{1,64})" enabled$')
# "The file "x" with ID "1" has been shared via link with permissions "1" (Share ID: 2)"
SHARED = re.compile(
    r"^The (file|folder) \".*\" with ID \"\d{1,20}\" has been shared "
    r"(via link|to the email recipient|to the remote user|to the remote group)\b",
    re.S,
)
SHARE_KINDS = {
    "via link": "public_link",
    "to the email recipient": "email",
    "to the remote user": "remote_user",
    "to the remote group": "remote_group",
}
BRUTEFORCE = re.compile(
    r'^Bruteforce attempt from "([0-9A-Fa-f.:]{2,45})" '
    r'detected for action "([a-zA-Z0-9_.:-]{1,64})"'
)

# Version 36: data.operation, the stable identifier of the action (admin_audit's
# ``Operation`` enum); the message is still read for the names.
OPERATIONS = {
    "auth.login.failed": "signin_failed",
    "auth.login.succeeded": "signin_ok",
    "auth.twofactor.failed": "two_factor_failed",
    "users.user.created": "user_created",
    "users.user.password_changed": "password_changed",
    "groups.member.added": "group_added",
    "apps.app.enabled": "app_enabled",
    "sharing.share.created": "shared",
}


def _ip(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    return None if address.is_loopback or address.is_unspecified else address.compressed


def _entry(message: SyslogMessage) -> dict[str, Any] | None:
    """The JSON line inside the syslog message, or None when it is not one."""
    text = message.message
    start = text.find("{")
    if start < 0:
        return None
    try:
        entry = json.loads(text[start:])
    except ValueError:
        return None
    if not isinstance(entry, dict) or not isinstance(entry.get("message"), str):
        return None
    return entry


def _operation(entry: Mapping[str, Any]) -> str | None:
    data = entry.get("data")
    value = data.get("operation") if isinstance(data, Mapping) else None
    return value if isinstance(value, str) and len(value) <= 80 else None


def _name(value: str) -> str | None:
    name = value.strip()
    return name if 0 < len(name) <= MAX_NAME else None


def _version(entry: Mapping[str, Any]) -> str | None:
    value = entry.get("version")
    if isinstance(value, str) and re.fullmatch(r"\d{1,3}(\.\d{1,4}){0,3}", value):
        return value
    return None


def build(message: SyslogMessage) -> list[EventIn]:
    entry = _entry(message)
    if entry is None:
        return []
    app = entry.get("app")
    text = str(entry["message"])[:4096]
    actor = _ip(entry.get("remoteAddr"))
    target = (
        (_ip(message.hostname) or clean_hostname(message.hostname)) if message.hostname else None
    )
    attributes: dict[str, Any] = {}
    version = _version(entry)
    if version:
        attributes["nextcloud_version"] = version

    def event(kind: str, category: str, severity: int, **kw: Any) -> list[EventIn]:
        return [
            EventIn(
                category=category,
                type=f"nextcloud.{kind}",
                observed_at=datetime.now(UTC),
                severity=severity,
                actor=kw.pop("actor", actor),
                target=target,
                attributes={**attributes, **kw.pop("attributes", {})},
                **kw,
            )
        ]

    if app == "core":
        found = BRUTEFORCE.match(text)
        if found:
            return event(
                "bruteforce_detected",
                "authentication",
                40,
                actor=_ip(found.group(1)),
                attributes={"action": found.group(2)},
            )
        return []  # the core's own login line repeats the audit's: dropped
    if app != "admin_audit":
        return []
    operation = _operation(entry)
    kind = OPERATIONS.get(operation) if operation else None
    if operation and kind is None:
        return []  # an action seetact does not watch (files, versions, tags...)

    if kind in (None, "signin_failed") and (found := LOGIN_FAILED.match(text)):
        name = _name(found.group(1))
        return event(
            "signin.failure",
            "authentication",
            25,
            attributes={"outcome": "failure"},
            personal={"username": name} if name else {},
        )
    if kind in (None, "signin_ok") and (found := LOGIN_OK.match(text)):
        name = _name(found.group(1))
        return event(
            "signin.success",
            "authentication",
            10,
            attributes={"outcome": "success"},
            identity={"account": name} if name else {},
        )
    if kind in (None, "two_factor_failed") and (found := TWO_FACTOR_FAILED.match(text)):
        name = _name(found.group(1))
        # the password was right: a real account under attack
        return event(
            "signin.mfa_denied",
            "authentication",
            40,
            attributes={"outcome": "failure", "mfa": "denied"},
            identity={"account": name} if name else {},
        )
    if kind in (None, "user_created") and (found := USER_CREATED.match(text)):
        name = _name(found.group(1))
        return event(
            "directory.account_created",
            "system",
            40,
            attributes={"change": "account_created"},
            identity={"account": name} if name else {},
        )
    if kind in (None, "password_changed") and (found := PASSWORD_CHANGED.match(text)):
        name = _name(found.group(1))
        return event(
            "directory.password_changed",
            "system",
            20,
            attributes={"change": "password_changed"},
            identity={"account": name} if name else {},
        )
    if kind in (None, "group_added") and (found := GROUP_ADDED.match(text)):
        if found.group(2) != ADMIN_GROUP:
            return []  # membership of an ordinary group: not a change of rights
        name = _name(found.group(1))
        return event(
            "directory.role_assigned",
            "system",
            60,
            attributes={"change": "role_assigned", "role": ADMIN_GROUP},
            identity={"account": name} if name else {},
        )
    if kind in (None, "app_enabled") and (found := APP_ENABLED.match(text)):
        return event(
            "app_enabled", "system", 20, attributes={"change": "app_enabled", "app": found.group(1)}
        )
    if kind in (None, "shared") and (found := SHARED.match(text)):
        user = entry.get("user")
        name = _name(user) if isinstance(user, str) and user != "--" else None
        return event(
            "sharing.external_share",
            "system",
            15,
            attributes={
                "change": "external_share",
                "share": SHARE_KINDS[found.group(2)],
                "item": found.group(1),
            },
            identity={"account": name} if name else {},
        )
    return []  # filtered: not a security event


class NextcloudCollector(CollectorPlugin):
    name: ClassVar[str] = "nextcloud"
    version: ClassVar[str] = "1"
    mode: ClassVar[Literal["push", "pull", "syslog"]] = "syslog"
    source_class: ClassVar[str] = "identity"  # sign-ins and accounts, as Microsoft 365
    normalized_attributes: ClassVar[frozenset[str] | None] = frozenset(
        {"change", "mfa", "outcome", "user"}
    )
    default_store_raw: ClassVar[bool] = False
    title: ClassVar[str] = "Nextcloud"
    tagline: ClassVar[str] = "Sign-ins, new admins, shares that leave"
    summary: ClassVar[str] = (
        "Failed and successful sign-ins, refused second factors, new accounts and admins, "
        "and shares outside the organisation, from Nextcloud's audit log over syslog."
    )

    def default_freshness_s(self, options: Mapping[str, Any]) -> int:
        return FRESHNESS_S

    def parse_syslog(
        self, message: SyslogMessage, options: Mapping[str, Any] = NO_OPTIONS
    ) -> list[EventIn]:
        return build(message)

    def setup(self, url: str, token: str, options: Mapping[str, Any]) -> list[SetupStep]:
        return [
            SetupStep(
                title="Turn on Nextcloud's audit log",
                kind="command",
                content="occ app:enable admin_audit",
            ),
            SetupStep(
                title="Write it to syslog (config.php)",
                kind="file_snippet",
                filename="config/config.php",
                content=(
                    "'log_type_audit' => 'syslog',\n"
                    "'syslog_tag_audit' => 'Nextcloud',\n"
                    "'logfile_audit' => '',"
                ),
            ),
            SetupStep(
                title="Forward it to seetact (rsyslog on the Nextcloud host)",
                kind="file_snippet",
                filename="/etc/rsyslog.d/60-seetact.conf",
                content=(
                    ':programname, isequal, "Nextcloud" action(type="omfwd" '
                    'target="<seetact>" port="5514" protocol="tcp" '
                    'TCP_Framing="octet-counted" template="RSYSLOG_SyslogProtocol23Format")'
                ),
            ),
            SetupStep(
                title="Allow the sender",
                kind="note",
                content=(
                    "Add the address of the Nextcloud host (as seetact sees it) to this "
                    "source's senders. In a container, write the audit log to a file instead "
                    "and let rsyslog read it: docs/integrations/nextcloud.md."
                ),
            ),
        ]
