# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Suricata over syslog (ADR 0032): EVE alerts in, every other EVE record counted out.

Suricata writes EVE JSON straight to syslog when its ``eve-log`` output uses
``filetype: syslog``; a Suricata that already writes ``eve.json`` can have the
file forwarded by rsyslog instead. Either way each syslog message carries one
EVE record. Alerts become events through the shared mapping
(``teufelsberg.plugins.eve``), with the same ``suricata.<sid>`` types as the
Suricata built into OPNsense, so correlation rules serve both. Alerts on
industrial protocols (Modbus, DNP3, EtherNet/IP) are marked ``ot``.

Flows, DNS, TLS, HTTP, anomaly and stats records are traffic or telemetry and
are filtered and counted (ADR 0013). ``stats`` records still matter: their
arrival keeps the source fresh on a quiet network.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any, ClassVar, Literal

from teufelsberg.plugins.api import (
    NO_OPTIONS,
    CollectorPlugin,
    EventIn,
    SetupStep,
    SyslogMessage,
    redact_ips,
)
from teufelsberg.plugins.eve import NETWORK_TACTICS, alert_event
from teufelsberg.plugins.formats import parse_json

FRESHNESS_S = 30 * 60  # stats records every 5 minutes, as the guide recommends

EVE_SNIPPET = """\
outputs:
  - eve-log:
      enabled: yes
      filetype: syslog
      identity: "suricata"
      facility: local5
      level: Info
      types:
        - alert:
            metadata: yes
        - stats:
            totals: yes
            threads: no
            deltas: no

stats:
  enabled: yes
  interval: 300
"""


class SuricataCollector(CollectorPlugin):
    name: ClassVar[str] = "suricata"
    version: ClassVar[str] = "1"
    mode: ClassVar[Literal["push", "pull", "syslog"]] = "syslog"
    source_class: ClassVar[str] = "ids"
    normalized_attributes: ClassVar[frozenset[str] | None] = frozenset(
        {"cve", "attack_tactic", "actor_request"}
    )
    reported_tactics: ClassVar[frozenset[str]] = NETWORK_TACTICS
    default_store_raw: ClassVar[bool] = False
    title: ClassVar[str] = "Suricata"
    tagline: ClassVar[str] = "EVE alerts, industrial protocols included"
    summary: ClassVar[str] = (
        "Intrusion detection alerts from Suricata's EVE output over syslog, industrial "
        "protocols included; flows and other records are counted, not stored."
    )

    def default_freshness_s(self, options: Mapping[str, Any]) -> int:
        return FRESHNESS_S

    def parse_syslog(
        self, message: SyslogMessage, options: Mapping[str, Any] = NO_OPTIONS
    ) -> list[EventIn]:
        if not message.message.lstrip().startswith("{"):
            return []  # Suricata's own status lines, or the classic fast-log alerts
        event = alert_event(parse_json(message.message), datetime.now(UTC))
        if event is None:
            return []
        if message.hostname:
            event.attributes.setdefault("sensor", redact_ips(message.hostname)[:200])
        if message.truncated:
            event.attributes["truncated"] = True
        return [event]

    def setup(self, url: str, token: str, options: Mapping[str, Any]) -> list[SetupStep]:
        return [
            SetupStep(
                title="Send EVE alerts to syslog",
                kind="file_snippet",
                filename="suricata.yaml",
                content=EVE_SNIPPET,
            ),
            SetupStep(
                title="Forward syslog to seetact",
                kind="file_snippet",
                filename="/etc/rsyslog.d/60-teufelsberg.conf",
                content=(
                    'local5.* action(type="omfwd" target="<seetact address>" port="5514"\n'
                    '                protocol="tcp" TCP_Framing="octet-counted"\n'
                    '                template="RSYSLOG_SyslogProtocol23Format")\n'
                ),
            ),
            SetupStep(
                title="Allow the sender",
                kind="note",
                content=(
                    "Add the sensor's address (as seetact sees it) to this source's "
                    "senders, or its client certificate when you forward over TLS."
                ),
            ),
        ]
