# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Wazuh collector: alerts pushed by the ``custom-teufelsberg`` integration.

``wazuh-integratord`` runs the script once per alert and the script POSTs the alert
JSON, unchanged, with the source token. Push only: Teufelsberg holds no Wazuh API or
indexer credentials (least privilege). Wazuh's syslog output was not used because the
documented configuration offers no TCP or TLS, and UDP syslog cannot be authenticated
(ADR 0032).
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from importlib import resources
from typing import Any, ClassVar, Literal

from pydantic import ValidationError

from teufelsberg.collectors.wazuh.mapping import CHANGE_RULES, SENSOR_RULES, Alert, to_event
from teufelsberg.plugins.api import (
    ATTACK_TACTICS,
    NO_OPTIONS,
    CollectorPlugin,
    EventIn,
    PayloadError,
    PluginContext,
    SetupStep,
)

SCRIPT_NAME = "custom-teufelsberg"
RULES_NAME = "teufelsberg_rules.xml"
INSTALL_PATH = f"/var/ossec/integrations/{SCRIPT_NAME}"
MAX_ALERTS_PER_REQUEST = 100
# The authentication alerts every Windows or Linux host sends keep a working manager
# busy; a day without a single alert means the integration has stopped.
FRESHNESS_S = 24 * 3600
AUTH_GROUPS = "authentication_success,authentication_failed,authentication_failures,"


def script_text() -> str:
    return (resources.files(__package__) / SCRIPT_NAME).read_text(encoding="utf-8")


def rules_text() -> str:
    """Wazuh rules for what its base ruleset does not detect (inhibit system recovery)."""
    return (resources.files(__package__) / RULES_NAME).read_text(encoding="utf-8")


def _alerts(body: bytes) -> list[Any]:
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise PayloadError("body is not a Wazuh alert", code="not_wazuh") from exc
    items = data if isinstance(data, list) else [data]
    if len(items) > MAX_ALERTS_PER_REQUEST:
        raise PayloadError("too many alerts in one request", code="too_many_alerts")
    return items


class WazuhCollector(CollectorPlugin):
    name: ClassVar[str] = "wazuh"
    version: ClassVar[str] = "1"
    mode: ClassVar[Literal["push", "pull"]] = "push"
    source_class: ClassVar[str] = "endpoint"
    normalized_attributes: ClassVar[frozenset[str] | None] = frozenset(
        {"outcome", "sensor_state", "change", "attack_tactic", "user", "transfer_tool"}
    )
    reported_tactics: ClassVar[frozenset[str]] = frozenset(ATTACK_TACTICS)
    title: ClassVar[str] = "Wazuh"
    tagline: ClassVar[str] = "Agent alerts from servers and PCs"
    summary: ClassVar[str] = (
        "Alerts from Wazuh agents on your servers and PCs: sign-ins, Windows changes, "
        "malware, disabled protections."
    )
    # Raw alerts carry full log lines with names and paths: kept only on opt-in.
    default_store_raw: ClassVar[bool] = False

    def default_freshness_s(self, options: Mapping[str, Any]) -> int:
        return FRESHNESS_S

    def parse_push(self, body: bytes, options: Mapping[str, Any] = NO_OPTIONS) -> list[EventIn]:
        try:
            alerts = [Alert.model_validate(item) for item in _alerts(body)]
        except ValidationError as exc:
            raise PayloadError(
                f"not a Wazuh alert: {exc.error_count()} error(s)", code="not_wazuh"
            ) from exc
        return [to_event(a) for a in alerts]

    def setup(self, url: str, token: str, options: Mapping[str, Any]) -> list[SetupStep]:
        def block(filter_line: str) -> str:
            return (
                "<integration>\n"
                f"  <name>{SCRIPT_NAME}</name>\n"
                f"  <hook_url>{url}</hook_url>\n"
                f"  <api_key>{token}</api_key>\n"
                f"  {filter_line}\n"
                "  <alert_format>json</alert_format>\n"
                "</integration>"
            )

        sensor_rules = ",".join(sorted({*SENSOR_RULES, *CHANGE_RULES}, key=int))
        blocks = "\n".join(
            [
                "<!-- seetact: alerts of level 7 and above -->",
                block("<level>7</level>"),
                "<!-- seetact: sign-ins, successful and failed, at any level -->",
                block(f"<group>{AUTH_GROUPS}</group>"),
                "<!-- seetact: protections disabled, agents gone, services and transfer tools -->",
                block(f"<rule_id>{sensor_rules}</rule_id>"),
            ]
        )
        return [
            SetupStep(
                title=f"Save this script on the Wazuh manager as {INSTALL_PATH}",
                kind="file_snippet",
                filename=SCRIPT_NAME,
                content=script_text(),
            ),
            SetupStep(
                title="Make it executable by Wazuh",
                kind="command",
                content=(f"chmod 750 {INSTALL_PATH} && chown root:wazuh {INSTALL_PATH}"),
            ),
            SetupStep(
                title="Add these blocks to /var/ossec/etc/ossec.conf, inside <ossec_config>",
                kind="file_snippet",
                filename="ossec.conf",
                content=blocks,
            ),
            SetupStep(
                title=f"Recommended: save these rules as /var/ossec/etc/rules/{RULES_NAME}",
                kind="file_snippet",
                filename=RULES_NAME,
                content=rules_text(),
            ),
            SetupStep(
                title="Restart the manager",
                kind="command",
                content="systemctl restart wazuh-manager",
            ),
            SetupStep(
                title="If something does not arrive",
                kind="note",
                content=(
                    "The script reports refusals in /var/ossec/logs/integrations.log, "
                    "never the token. An alert matching two blocks arrives twice and "
                    "is merged by deduplication. For a private CA, add "
                    '<options>{"ca_file": "/path/to/ca.pem"}</options> to each block.'
                ),
            ),
        ]

    async def run(self, ctx: PluginContext) -> None:
        return None
