# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""CrowdSec collector: alerts pushed by the LAPI HTTP notification plugin (no credentials held).

Options:
- ``lapi_url`` and ``bouncer_key_file`` (optional): enable the read-only liveness probe,
  so a silent CrowdSec is told apart from a quiet one, and the question about an active
  ban when a person opens an event (``teufelsberg.bans``).
- ``liveness_interval_s`` (default 60).
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any, ClassVar, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from teufelsberg.collectors.crowdsec.liveness import LapiLivenessClient
from teufelsberg.collectors.crowdsec.mapping import Alert, to_event
from teufelsberg.i18n import N_
from teufelsberg.plugins.api import (
    MAIN,
    NO_OPTIONS,
    CollectorPlugin,
    EventIn,
    FileRef,
    PayloadError,
    PluginContext,
    SetupStep,
)

PUSH_ONLY_FRESHNESS_S = 24 * 3600
WITH_LIVENESS_FRESHNESS_S = 300
MAX_ALERTS_PER_REQUEST = 1000
OWN_SCENARIOS = "seetact/"  # the scenarios of seetact's CrowdSec responder


class CrowdSecOptions(BaseModel):
    """Liveness probe settings: both ``lapi_url`` and ``bouncer_key_file``, or neither."""

    model_config = ConfigDict(extra="forbid")
    lapi_url: str | None = Field(
        default=None,
        pattern=r"^https?://",
        max_length=2048,
        title=N_("Local API address"),
        description=N_(
            "The CrowdSec Local API, for example http://crowdsec:8080. With a bouncer key, "
            "seetact checks that CrowdSec is running and, on an event's page, says whether "
            "it has a ban on the address; set both or neither."
        ),
        json_schema_extra=MAIN,
    )
    bouncer_key_file: FileRef | None = Field(
        default=None,
        title=N_("Bouncer key"),
        description=N_(
            "A key from cscli bouncers add. It can only read bans: seetact asks whether the "
            "Local API runs, and whether it has a ban on an event's address."
        ),
    )
    liveness_interval_s: float = Field(
        default=60,
        ge=10,
        le=3600,
        title=N_("Check that CrowdSec runs every"),
        description=N_("How often the Local API is asked whether it is running."),
    )

    @model_validator(mode="after")
    def _both_or_neither(self) -> CrowdSecOptions:
        if (self.lapi_url is None) != (self.bouncer_key_file is None):
            raise ValueError("the liveness probe needs both lapi_url and bouncer_key_file")
        return self


def _liveness_configured(options: Mapping[str, Any]) -> bool:
    return bool(options.get("lapi_url") and options.get("bouncer_key_file"))


class CrowdSecCollector(CollectorPlugin):
    name: ClassVar[str] = "crowdsec"
    version: ClassVar[str] = "1"
    mode: ClassVar[Literal["push", "pull"]] = "push"
    source_class: ClassVar[str] = "edge-detection"
    normalized_attributes: ClassVar[frozenset[str] | None] = frozenset({"cve"})
    targets_from_requests: ClassVar[bool] = True  # target_fqdn is the requested Host
    title: ClassVar[str] = "CrowdSec"
    tagline: ClassVar[str] = "Attacks on proxy, web and SSH, with bans"
    summary: ClassVar[str] = (
        "Attack detection on your reverse proxy, web servers and SSH, pushed by its notifier."
    )
    default_store_raw: ClassVar[bool] = True
    options_model: ClassVar[type[BaseModel]] = CrowdSecOptions

    def default_freshness_s(self, options: Mapping[str, Any]) -> int:
        return WITH_LIVENESS_FRESHNESS_S if _liveness_configured(options) else PUSH_ONLY_FRESHNESS_S

    def liveness_signal(self, options: Mapping[str, Any]) -> bool:
        return _liveness_configured(options)

    def parse_push(self, body: bytes, options: Mapping[str, Any] = NO_OPTIONS) -> list[EventIn]:
        try:
            data = json.loads(body)
        except ValueError as exc:
            raise PayloadError("body is not JSON", code="not_json") from exc
        alerts = data if isinstance(data, list) else [data]
        if len(alerts) > MAX_ALERTS_PER_REQUEST:
            raise PayloadError("too many alerts in one request", code="too_many_alerts")
        try:
            parsed = [Alert.model_validate(a) for a in alerts]
        except ValidationError as exc:
            raise PayloadError(
                f"not a CrowdSec alert list: {exc.error_count()} error(s)",
                code="not_crowdsec_alerts",
            ) from exc
        # seetact's own bans (its responder, ADR 0072) come back here when CrowdSec
        # notifies every alert: they are seetact's actions, not detections
        try:
            return [to_event(a) for a in parsed if not a.scenario.startswith(OWN_SCENARIOS)]
        except ValidationError as exc:
            raise PayloadError(
                f"not a CrowdSec alert list: {exc.error_count()} error(s)",
                code="not_crowdsec_alerts",
            ) from exc

    def setup(self, url: str, token: str, options: Mapping[str, Any]) -> list[SetupStep]:
        notification = (
            "type: http\n"
            "name: http_seetact\n"
            "log_level: info\n"
            "format: |\n"
            "  {{.|toJson}}\n"
            f"url: {url}\n"
            "method: POST\n"
            "headers:\n"
            f'  Authorization: "Bearer {token}"\n'
            "  Content-Type: application/json\n"
            "group_wait: 30s\n"
            "group_threshold: 20\n"
            "max_retry: 5\n"
            "timeout: 10s\n"
        )
        return [
            SetupStep(
                title="On the LAPI host: create the notification",
                kind="file_snippet",
                filename="/etc/crowdsec/notifications/http_seetact.yaml",
                content=notification,
            ),
            SetupStep(
                title="Add it to the profiles in profiles.yaml",
                kind="file_snippet",
                filename="/etc/crowdsec/profiles.yaml",
                content="notifications:\n  - http_seetact",
            ),
            SetupStep(
                title="Restart CrowdSec, then test",
                kind="command",
                content="cscli notifications test http_seetact",
            ),
        ]

    async def run(self, ctx: PluginContext) -> None:
        if not _liveness_configured(ctx.options):
            return
        client = LapiLivenessClient(str(ctx.options["lapi_url"]), ctx.secret("bouncer_key_file"))
        interval = float(ctx.options.get("liveness_interval_s", 60))
        while True:
            if await client.check():
                await ctx.heartbeat()
            else:
                await ctx.report_error("LAPI liveness probe failed", code="liveness_failed")
            if await ctx.pause(interval):
                return
