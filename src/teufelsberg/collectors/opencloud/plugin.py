# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""OpenCloud over syslog: sign-ins, accounts, admin rights and public links, from the
audit stream of OpenCloud 9.3 and later.

The audit service writes one JSON record per line to stdout (``AUDIT_OUTPUT_STDOUT``):
``event.name`` (``opencloud.<object>.<action>``), ``schema_version`` (``1.x``: changes
are additive only), ``outcome`` (``success``, ``failure``, ``denied``), ``actor.*``,
``client.address``, ``target.*``, ``change.before``/``change.after``, and no free text.
A log agent (Docker's syslog driver, rsyslog) sends the lines to seetact. Only these
records become events; everything else, file operations first, is counted and dropped
(seetact is not a SIEM, ADR 0013):

- ``opencloud.auth.login``: failed and successful sign-ins;
- ``opencloud.user.create``, ``opencloud.user.password.change`` and ``.reset``;
- ``opencloud.app_role.assign`` to the Admin or Space Admin role (the built-in roles'
  fixed IDs);
- ``opencloud.public_link.create`` and ``opencloud.ocm.share.create``: data reachable
  from outside;
- an administrative action refused (``outcome: denied`` on identity and
  administration events), such as a user trying to give themselves the admin role.

The legacy audit log (``AUDIT_LOG_TO_FILE``, before 9.3) has another format and is not
read. Accounts are named by their ID (``target.id``), the same in every record, so a
role given and a sign-in that follows meet on one account; a name tried in a failed
sign-in goes to ``personal``. Paths, file names and link IDs are never kept.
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

# Sign-ins and file activity reach the audit stream all day: a day of silence means
# the forwarding (or the audit service) stopped.
FRESHNESS_S = 24 * 3600
MAX_NAME = 256
SCHEMA = re.compile(r"^1\.\d{1,3}$")
NAME = re.compile(r"^opencloud\.[a-z_.]{1,80}$")
ENUM = re.compile(r"^[a-z_]{1,40}$")
# The built-in roles of OpenCloud's settings service (services/settings/pkg/store/defaults).
ROLES = {
    "71881883-1768-46bd-a24d-a356a2afdf7f": ("admin", 60),
    "2aadd357-682c-406b-8874-293091995fdd": ("space_admin", 50),
}
# Identity and administration events: a refusal is someone trying what they may not.
ADMIN_PREFIXES = (
    "opencloud.user.",
    "opencloud.group.",
    "opencloud.app_role.",
    "opencloud.settings.",
    "opencloud.config.",
    "opencloud.sharing_role.",
)


def _ip(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    return None if address.is_loopback or address.is_unspecified else address.compressed


def _text(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    return text if 0 < len(text) <= MAX_NAME else None


def _record(message: SyslogMessage) -> dict[str, Any] | None:
    text = message.message
    start = text.find("{")
    if start < 0:
        return None
    try:
        record = json.loads(text[start:])
    except ValueError:
        return None
    if not isinstance(record, dict):
        return None
    name, schema = record.get("event.name"), record.get("schema_version")
    if not isinstance(name, str) or not NAME.match(name):
        return None
    if not isinstance(schema, str) or not SCHEMA.match(schema):
        return None  # another major version may mean other fields: not guessed
    return record


def build(message: SyslogMessage) -> list[EventIn]:
    record = _record(message)
    if record is None:
        return []
    name = str(record["event.name"])
    outcome = record.get("outcome")
    actor = _ip(record.get("client.address"))
    target = (
        (_ip(message.hostname) or clean_hostname(message.hostname)) if message.hostname else None
    )
    account = _text(record.get("target.id"))
    attributes: dict[str, Any] = {}
    method = record.get("auth.method")
    if isinstance(method, str) and ENUM.match(method):
        attributes["auth_method"] = method
    reason = record.get("outcome.reason")
    if isinstance(reason, str) and ENUM.match(reason):
        attributes["reason"] = reason

    def event(kind: str, category: str, severity: int, **kw: Any) -> list[EventIn]:
        return [
            EventIn(
                category=category,
                type=f"opencloud.{kind}",
                observed_at=datetime.now(UTC),
                severity=severity,
                actor=actor,
                target=target,
                attributes={**attributes, **kw.pop("attributes", {})},
                **kw,
            )
        ]

    if name == "opencloud.auth.login":
        if outcome == "failure":
            tried = _text(record.get("actor.name"))
            return event(
                "signin.failure",
                "authentication",
                25,
                attributes={"outcome": "failure"},
                personal={"username": tried} if tried else {},
            )
        if outcome == "success":
            return event(
                "signin.success",
                "authentication",
                10,
                attributes={"outcome": "success"},
                identity={"account": account} if account else {},
            )
        return []
    if outcome == "denied" and name.startswith(ADMIN_PREFIXES):
        who = _text(record.get("actor.id")) or _text(record.get("actor.name"))
        return event(
            "admin_action_denied",
            "system",
            40,
            attributes={"outcome": "denied", "action": name.removeprefix("opencloud.")},
            identity={"account": who} if who else {},
        )
    if outcome != "success":
        return []
    if name == "opencloud.user.create":
        return event(
            "directory.account_created",
            "system",
            40,
            attributes={"change": "account_created"},
            identity={"account": account} if account else {},
        )
    if name in ("opencloud.user.password.change", "opencloud.user.password.reset"):
        return event(
            "directory.password_changed",
            "system",
            20 if name.endswith(".change") else 30,
            attributes={"change": "password_changed", "by": name.rsplit(".", 1)[1]},
            identity={"account": account} if account else {},
        )
    if name == "opencloud.app_role.assign":
        after = record.get("change.after")
        role = after.get("app_role") if isinstance(after, Mapping) else None
        found = ROLES.get(role) if isinstance(role, str) else None
        if found is None:
            return []  # an ordinary user role: not a change of rights
        label, severity = found
        return event(
            "directory.role_assigned",
            "system",
            severity,
            attributes={"change": "role_assigned", "role": label},
            identity={"account": account} if account else {},
        )
    if name in ("opencloud.public_link.create", "opencloud.ocm.share.create"):
        who = _text(record.get("actor.id"))
        after = record.get("change.after")
        password = after.get("password") if isinstance(after, Mapping) else None
        extra: dict[str, Any] = {
            "change": "external_share",
            "share": "public_link" if name.endswith("public_link.create") else "remote_user",
        }
        if isinstance(password, bool):
            extra["password"] = password
        return event(
            "sharing.external_share",
            "system",
            15,
            attributes=extra,
            identity={"account": who} if who else {},
        )
    return []  # filtered: not a security event


class OpenCloudCollector(CollectorPlugin):
    name: ClassVar[str] = "opencloud"
    version: ClassVar[str] = "1"
    mode: ClassVar[Literal["push", "pull", "syslog"]] = "syslog"
    source_class: ClassVar[str] = "identity"  # sign-ins and accounts, as Microsoft 365
    normalized_attributes: ClassVar[frozenset[str] | None] = frozenset(
        {"change", "outcome", "user"}
    )
    default_store_raw: ClassVar[bool] = False
    title: ClassVar[str] = "OpenCloud"
    tagline: ClassVar[str] = "Sign-ins, new admins, public links"
    summary: ClassVar[str] = (
        "Failed and successful sign-ins, new accounts and admins, changed passwords, "
        "public links and refused admin actions, from OpenCloud's audit stream (9.3 and "
        "later) over syslog."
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
                title="Turn on the audit stream (OpenCloud 9.3 or later)",
                kind="file_snippet",
                filename=".env",
                content=(
                    "OC_AUDIT_ENABLED=true\nOC_ADD_RUN_SERVICES=audit\nAUDIT_OUTPUT_STDOUT=true"
                ),
            ),
            SetupStep(
                title="Send OpenCloud's output to seetact (Docker Compose)",
                kind="file_snippet",
                filename="docker-compose.yml",
                content=(
                    "  opencloud:\n"
                    "    logging:\n"
                    "      driver: syslog\n"
                    "      options:\n"
                    '        syslog-address: "tcp://<seetact>:5514"\n'
                    "        syslog-format: rfc5424\n"
                    "        tag: opencloud-audit"
                ),
            ),
            SetupStep(
                title="Allow the sender",
                kind="note",
                content=(
                    "Add the address of the Docker host (as seetact sees it) to this "
                    "source's senders. Behind a reverse proxy, list it in "
                    "PROXY_TRUSTED_PROXIES, or every sign-in seems to come from the proxy: "
                    "docs/integrations/opencloud.md."
                ),
            ),
        ]
