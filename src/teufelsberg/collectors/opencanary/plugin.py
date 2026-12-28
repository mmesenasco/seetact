# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""OpenCanary collector: log records pushed by OpenCanary's ``WebhookHandler``.

The handler sends ``data`` with ``%(message)s`` replaced by the JSON log record:
as a JSON body when a header value is ``application/json``, otherwise form-encoded.
Both are accepted, as is a body that is the record itself (or a list of records).
"""

from __future__ import annotations

import json
import urllib.parse
from collections.abc import Mapping
from typing import Any, ClassVar, Literal

from pydantic import ValidationError

from teufelsberg.collectors.opencanary.mapping import Record, is_sign_of_life, to_event
from teufelsberg.plugins.api import (
    NO_OPTIONS,
    CollectorPlugin,
    EventIn,
    PayloadError,
    PluginContext,
    SetupStep,
)

# A honeypot is silent when nothing happens, and OpenCanary sends no periodic heartbeat
# (only a startup message). Without a liveness probe, a week without any push marks
# the source stale: silence must not read as safety for ever.
PUSH_ONLY_FRESHNESS_S = 7 * 24 * 3600
MAX_RECORDS_PER_REQUEST = 100


def _loads(text: str) -> Any:
    try:
        return json.loads(text)
    except ValueError as exc:
        raise PayloadError("body is not an OpenCanary record", code="not_opencanary") from exc


def _records(body: bytes) -> list[Any]:
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PayloadError("body is not UTF-8", code="not_opencanary") from exc
    stripped = text.lstrip()
    if stripped.startswith(("{", "[")):
        data = _loads(stripped)
    else:  # form-encoded: message=<record>
        form = urllib.parse.parse_qs(text, max_num_fields=4)
        if "message" not in form:
            raise PayloadError("no message field", code="not_opencanary")
        data = {"message": form["message"][0]}
    if isinstance(data, dict) and "message" in data:
        data = data["message"]
        if isinstance(data, str):
            data = _loads(data)
    items = data if isinstance(data, list) else [data]
    if len(items) > MAX_RECORDS_PER_REQUEST:
        raise PayloadError("too many records in one request", code="too_many_records")
    return items


class OpenCanaryCollector(CollectorPlugin):
    name: ClassVar[str] = "opencanary"
    version: ClassVar[str] = "1"
    mode: ClassVar[Literal["push", "pull"]] = "push"
    source_class: ClassVar[str] = "deception"
    normalized_attributes: ClassVar[frozenset[str] | None] = frozenset({"decoy_credential", "user"})
    title: ClassVar[str] = "OpenCanary"
    tagline: ClassVar[str] = "Logins and probes on decoy services"
    summary: ClassVar[str] = (
        "Decoy services that nobody should touch: any login or probe is a strong signal."
    )
    # Raw bodies hold attempted passwords: never kept unless the operator opts in.
    default_store_raw: ClassVar[bool] = False

    def default_freshness_s(self, options: Mapping[str, Any]) -> int:
        return PUSH_ONLY_FRESHNESS_S

    def parse_push(self, body: bytes, options: Mapping[str, Any] = NO_OPTIONS) -> list[EventIn]:
        try:
            records = [Record.model_validate(item) for item in _records(body)]
        except ValidationError as exc:
            raise PayloadError(
                f"not an OpenCanary record: {exc.error_count()} error(s)", code="not_opencanary"
            ) from exc
        # Startup and ping messages only prove the canary is alive: the authenticated
        # push itself already counts as a sign of life, so they produce no event.
        return [to_event(r) for r in records if not is_sign_of_life(r)]

    def setup(self, url: str, token: str, options: Mapping[str, Any]) -> list[SetupStep]:
        handler = {
            "teufelsberg": {
                "class": "opencanary.logger.WebhookHandler",
                "url": url,
                "method": "POST",
                "data": {"message": "%(message)s"},
                # Teufelsberg answers 202; the handler treats any other code as an error.
                "status_code": 202,
                "headers": {
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json",
                },
            }
        }
        block = json.dumps(handler, indent=4)[1:-1].strip("\n")
        steps = [
            SetupStep(
                title="Add this handler to opencanary.conf",
                kind="file_snippet",
                filename="opencanary.conf",
                content=block,
            ),
            SetupStep(
                title="Where it goes",
                kind="note",
                content=(
                    'Inside "logger" > "kwargs" > "handlers", next to the handlers you '
                    "already have (a comma between two handlers, none after the last). "
                    "Then restart OpenCanary: its startup message marks the source ok."
                ),
            ),
        ]
        if url.lower().startswith("https://"):
            # The handler passes extra keys to requests: "verify" names the certificate
            # to trust. Without it a certificate seetact made itself is refused, and the
            # handler drops the record with no retry.
            steps.append(
                SetupStep(
                    title="If seetact uses a certificate it made itself",
                    kind="note",
                    content=(
                        "Save seetact's certificate (Download the certificate, on this "
                        "page) where OpenCanary can read it, and add one line to the "
                        'handler: "verify": "/etc/opencanaryd/seetact.crt" (your path). '
                        "Give OpenCanary the new file whenever seetact makes a new "
                        "certificate."
                    ),
                )
            )
        return steps

    async def run(self, ctx: PluginContext) -> None:
        return None
