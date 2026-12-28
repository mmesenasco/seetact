# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Veeam Backup & Replication over syslog: backup tampering and malware in backups.

Veeam forwards its events as RFC 5424 syslog, application ``Veeam_MP``, with the event
id as ``instanceId`` in the structured data and the event's parameters next to it
(Veeam Backup & Replication Event Reference, versions 12 and 13). Only the events in
:data:`EVENTS` become Teufelsberg events; job sessions, restore points created and the
rest are filtered and counted.

A restore point removed by ``SYSTEM`` is the retention policy at work, not a person:
it is filtered. Detection stays in Veeam (ADR 0025).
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
    PayloadError,
    SetupStep,
    SyslogMessage,
    clean_hostname,
    redact_ips,
)

# Veeam sends job and session events every day: a backup server silent for a day and
# a half has stopped forwarding.
FRESHNESS_S = 36 * 3600
MAX_TEXT = 200

# instanceId -> (type suffix, change or None, severity)
EVENTS: dict[str, tuple[str, str | None, int]] = {
    "10050": ("restore_point_deleted", "backup_tampered", 60),
    "23090": ("job_deleted", "backup_tampered", 55),
    "32120": ("job_objects_deleted", "backup_tampered", 50),
    "28200": ("repository_deleted", "backup_tampered", 70),
    "28980": ("object_storage_deleted", "backup_tampered", 65),
    "29900": ("archive_storage_deleted", "backup_tampered", 65),
    "31800": ("encryption_password_deleted", "backup_tampered", 60),
    "23220": ("kms_server_deleted", "backup_tampered", 60),
    "42401": ("four_eyes_disabled", "backup_protection_disabled", 70),
    "42260": ("malware_exclusions_added", "backup_protection_disabled", 55),
    "41600": ("malware_detected", None, 80),
}
SYSTEM_USERS = frozenset({"system", "nt authority\\system"})

_PARAM = re.compile(r'([A-Za-z][A-Za-z0-9_]{0,63})="((?:[^"\\]|\\.)*)"')
_INSTANCE = re.compile(r"\binstanceId=\"?(\d{1,8})")
_BY_USER = re.compile(r"\bby (?:user )?(.{1,256}?)\.?\s*$")
_FULL_NAME = re.compile(r'fullName=\\?"((?:[^"\\]|\\.){1,256}?)\\?"')


def _clean(value: Any) -> str:
    return redact_ips(str(value))[:MAX_TEXT]


def _host(value: str | None) -> str | None:
    if not value:
        return None
    try:
        return ipaddress.ip_address(value.strip("[]")).compressed
    except ValueError:
        return clean_hostname(value)


def _unescape(value: str) -> str:
    return re.sub(r"\\(.)", r"\1", value)


def parse_veeam(text: str) -> dict[str, str]:
    """``instanceId`` and the ``Name="value"`` parameters of a Veeam message."""
    found = _INSTANCE.search(text)
    if not found:
        raise PayloadError("not a Veeam Backup & Replication event", code="not_veeam")
    params = {k: _unescape(v) for k, v in _PARAM.findall(text)}
    params["instanceId"] = found.group(1)
    return params


def _group(pattern: re.Pattern[str], text: str) -> str | None:
    found = pattern.search(text)
    return found.group(1) if found else None


def _user(params: dict[str, str]) -> str | None:
    """Who did it: ``UserName``, else ``UserFullInfo``'s full name, else the description."""
    full_name = _group(_FULL_NAME, params.get("UserFullInfo", ""))
    for candidate in (
        params.get("UserName"),
        _unescape(full_name) if full_name else None,  # quoted once more inside the value
        _group(_BY_USER, params.get("Description", "")),
    ):
        if candidate and candidate.strip():
            return candidate.strip()[:256]
    return None


def build(params: dict[str, str], message: SyslogMessage, now: datetime) -> list[EventIn]:
    known = EVENTS.get(params["instanceId"])
    if known is None:
        return []  # filtered: not a security event
    suffix, change, severity = known
    user = _user(params)
    if suffix == "restore_point_deleted" and (user or "").lower() in SYSTEM_USERS:
        return []  # retention removed it: the backup working as configured
    attributes: dict[str, Any] = {"event_id": params["instanceId"]}
    if change:
        attributes["change"] = change
    category = "system"
    if suffix == "malware_detected":
        category = "malware"
        attributes["attack_tactic"] = "impact"  # data encrypted or wiped inside a backup
    # Not the description: it names the user ("... by user X"), who goes to identity.
    for key in ("VmName", "JobName", "RepositoryName"):
        if params.get(key):
            attributes[key.lower()] = _clean(params[key])
    identity = {"account": user} if user and user.lower() not in SYSTEM_USERS else {}
    target = _host(params.get("VbrHostName")) or _host(message.hostname)
    return [
        EventIn(
            category=category,
            type=f"veeam.{suffix}",
            observed_at=now,
            severity=severity,
            target=target,
            attributes=attributes,
            identity=identity,
        )
    ]


class VeeamCollector(CollectorPlugin):
    name: ClassVar[str] = "veeam"
    version: ClassVar[str] = "1"
    mode: ClassVar[Literal["push", "pull", "syslog"]] = "syslog"
    source_class: ClassVar[str] = "backup"
    device_product: ClassVar[tuple[str, str] | None] = ("Veeam", "Backup & Replication")
    normalized_attributes: ClassVar[frozenset[str] | None] = frozenset(
        {"change", "attack_tactic", "user"}
    )
    reported_tactics: ClassVar[frozenset[str]] = frozenset({"impact"})
    default_store_raw: ClassVar[bool] = False
    title: ClassVar[str] = "Veeam Backup & Replication"
    short_title = "Veeam"
    tagline: ClassVar[str] = "Deleted backups, protections off, malware"
    summary: ClassVar[str] = (
        "Backups, jobs or repositories deleted by a person, protections switched off, and "
        "malware found in backups, from Veeam over syslog."
    )

    def default_freshness_s(self, options: Mapping[str, Any]) -> int:
        return FRESHNESS_S

    def parse_syslog(
        self, message: SyslogMessage, options: Mapping[str, Any] = NO_OPTIONS
    ) -> list[EventIn]:
        text = f"{message.structured_data or ''} {message.message}"
        return build(parse_veeam(text), message, datetime.now(UTC))

    def setup(self, url: str, token: str, options: Mapping[str, Any]) -> list[SetupStep]:
        return [
            SetupStep(
                title="Forward Veeam events to seetact",
                kind="note",
                content=(
                    "In the Veeam Backup & Replication console: Options → Event Forwarding → "
                    "Syslog servers → Add: the seetact address, port 5514, protocol TCP "
                    "(or TLS on port 6514 with a certificate). Veeam sends RFC 5424 messages "
                    "with the event id; seetact keeps only the security events."
                ),
            ),
            SetupStep(
                title="Allow the sender",
                kind="note",
                content=(
                    "Add the backup server's address (as seetact sees it) to this "
                    "source's senders, or its certificate when you use TLS."
                ),
            ),
        ]
