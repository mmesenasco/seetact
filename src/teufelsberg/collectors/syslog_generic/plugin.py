# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Generic syslog collector (ADR 0032): CEF, LEEF, JSON or key=value, with a mapping.

The body of each message is parsed into fields, then the webhook mapping (see
``teufelsberg.plugins.mapping``) turns them into an event. The fields are:

- CEF: ``cef_version``, ``vendor``, ``product``, ``device_version``,
  ``signature_id``, ``name``, ``severity`` and every extension key;
- LEEF: ``leef_version``, ``vendor``, ``product``, ``device_version``,
  ``event_id`` and every attribute;
- JSON: the object as sent;
- key=value: every pair (values may be quoted).

The syslog header is available under ``syslog`` (``hostname``, ``app_name``,
``msgid``, ``severity``, ``facility``). ``match`` keeps only the messages whose
fields have one of the listed values: everything else is counted as *filtered*,
because traffic logs are not security events (ADR 0013).
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any, ClassVar, Literal

from pydantic import Field, field_validator

from teufelsberg.i18n import N_
from teufelsberg.plugins.api import (
    NO_OPTIONS,
    CollectorPlugin,
    EventIn,
    PayloadError,
    SetupStep,
    SyslogMessage,
)
from teufelsberg.plugins.formats import PARSERS
from teufelsberg.plugins.mapping import WebhookOptions, build_event, check_path, parse_path, resolve

DEFAULT_FRESHNESS_S = 24 * 3600


class SyslogOptions(WebhookOptions):
    format: Literal["cef", "leef", "json", "kv"] = Field(
        title=N_("Message format"),
        description=N_("How each syslog message is written: CEF, LEEF, JSON or key=value pairs."),
    )
    match: dict[str, list[str]] = Field(default_factory=dict, max_length=8)

    @field_validator("match")
    @classmethod
    def _match(cls, value: dict[str, list[str]]) -> dict[str, list[str]]:
        for path, allowed in value.items():
            check_path(path)
            if not allowed or len(allowed) > 100:
                raise ValueError("each match lists 1 to 100 values")
        return value


def fields_of(message: SyslogMessage, fmt: str) -> dict[str, Any]:
    fields = PARSERS[fmt](message.message)
    fields["syslog"] = {
        "hostname": message.hostname,
        "app_name": message.app_name,
        "msgid": message.msgid,
        "severity": message.severity,
        "facility": message.facility,
    }
    return fields


def matches(fields: Mapping[str, Any], match: Mapping[str, list[str]]) -> bool:
    for path, allowed in match.items():
        value = resolve(fields, parse_path(path))
        if value is None or str(value) not in allowed:
            return False
    return True


class SyslogGenericCollector(CollectorPlugin):
    name: ClassVar[str] = "syslog-generic"
    version: ClassVar[str] = "1"
    mode: ClassVar[Literal["push", "pull", "syslog"]] = "syslog"
    default_store_raw: ClassVar[bool] = False
    normalized_attributes: ClassVar[frozenset[str] | None] = None  # the mapping decides
    title: ClassVar[str] = "Any device that sends syslog"
    short_title = "Syslog"
    tagline: ClassVar[str] = "Any device: CEF, LEEF, JSON or key=value"
    summary: ClassVar[str] = (
        "CEF, LEEF, JSON or key=value messages over syslog, with a field mapping and a "
        "filter that keeps only security events."
    )
    options_model = SyslogOptions

    def default_freshness_s(self, options: Mapping[str, Any]) -> int:
        return DEFAULT_FRESHNESS_S

    def parse_syslog(
        self, message: SyslogMessage, options: Mapping[str, Any] = NO_OPTIONS
    ) -> list[EventIn]:
        if "format" not in options:
            raise PayloadError("the source has no mapping", code="no_mapping")
        fields = fields_of(message, options["format"])
        if not matches(fields, options.get("match", {})):
            return []  # not a security event: counted as filtered
        event = build_event(fields, options, datetime.now(UTC))
        if message.truncated:
            event.attributes["truncated"] = True
        return [event]

    def setup(self, url: str, token: str, options: Mapping[str, Any]) -> list[SetupStep]:
        return [
            SetupStep(
                title="Send syslog to seetact",
                kind="note",
                content=(
                    "Point the device's syslog output at this server: TCP port 5514, or TLS "
                    "port 6514 with a client certificate. The sender's address or certificate "
                    "must be listed in the source's senders."
                ),
            )
        ]
