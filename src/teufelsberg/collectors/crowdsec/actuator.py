# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""CrowdSec responder (ADR 0072, point 5): bans an address or a range through the Local API.

A machine dedicated to seetact (``cscli machines add seetact --password ...``) logs in
and creates an alert that carries one decision: type ``ban``, scope ``Ip`` or ``Range``,
the duration the person chose, scenario ``seetact/<action>`` and origin ``cscli``. The
decision's id is the reference: the undo deletes it. A bouncer key can only read
decisions, so the write credential is the machine's password, apart from the bouncer
key of the liveness probe.

- **Idempotence.** The alert's message carries the proposal's key; before creating one,
  the responder looks for its own alert with that key and reuses its decision.
- **CrowdSec decides last.** An alert that comes back without a decision (an allowlist,
  a profile) is ``not_applied``: seetact never works around it.
- **No redirects** are followed with the password or the token; answers are capped in
  size and validated. The collector ignores seetact's own alerts when CrowdSec pushes
  them back, so a ban never feeds the level.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any, ClassVar

import httpx2
from pydantic import BaseModel, ConfigDict, Field

from teufelsberg.i18n import N_
from teufelsberg.plugins.actuators import (
    ActionLimits,
    ActionRequest,
    ActionResult,
    ActuatorContext,
    ActuatorError,
    ActuatorPlugin,
    CheckResult,
    unreachable_code,
)
from teufelsberg.plugins.api import MAIN, FileRef, SetupStep

SCENARIO_PREFIX = "seetact/"
MAX_ANSWER = 256 * 1024
SCOPES = {"ip": "Ip", "range": "Range"}
HOURS = 3600


class CrowdSecActuatorOptions(BaseModel):
    model_config = ConfigDict(extra="forbid")
    lapi_url: str = Field(
        pattern=r"^https?://",
        max_length=2048,
        title=N_("Local API address"),
        description=N_("The CrowdSec Local API, for example http://crowdsec:8080."),
        json_schema_extra=MAIN,
    )
    machine_id: str = Field(
        default="seetact",
        pattern=r"^[A-Za-z0-9._-]{1,64}$",
        title=N_("Machine name"),
        description=N_("The machine registered for seetact with cscli machines add."),
        json_schema_extra=MAIN,
    )
    password_file: FileRef = Field(
        title=N_("Machine password"),
        description=N_("The password of that machine, which may create and delete decisions."),
    )
    timeout_s: float = Field(
        default=10,
        ge=1,
        le=60,
        title=N_("Wait for the Local API at most"),
        description=N_("How long seetact waits for the Local API, in seconds."),
    )


def _duration(seconds: int) -> str:
    """CrowdSec's duration format: 4h0m0s."""
    return f"{seconds // 3600}h{seconds % 3600 // 60}m{seconds % 60}s"


def _message(request: ActionRequest) -> str:
    return f"{request.reason} (seetact proposal {request.key})"


class CrowdSecActuator(ActuatorPlugin):
    name: ClassVar[str] = "crowdsec"
    version: ClassVar[str] = "1"
    title: ClassVar[str] = "CrowdSec"
    summary: ClassVar[str] = N_(
        "Bans an address or a range through the CrowdSec Local API, for a limited time."
    )
    actions: ClassVar[dict[str, ActionLimits]] = {
        "block_address": ActionLimits(4 * HOURS, 24 * HOURS),
        "block_network": ActionLimits(4 * HOURS, 24 * HOURS),
    }
    options_model: ClassVar[type[BaseModel]] = CrowdSecActuatorOptions
    # tests replace it with a fake Local API
    transport: ClassVar[httpx2.AsyncBaseTransport | None] = None

    # --- the calls ------------------------------------------------------------------------

    def _client(self, ctx: ActuatorContext) -> httpx2.AsyncClient:
        return httpx2.AsyncClient(
            base_url=str(ctx.options["lapi_url"]).rstrip("/"),
            transport=self.transport,
            timeout=float(ctx.options.get("timeout_s", 10)),
            follow_redirects=False,  # never carry the password or the token elsewhere
            verify=True,
        )

    async def _call(
        self,
        client: httpx2.AsyncClient,
        method: str,
        path: str,
        *,
        token: str | None = None,
        body: Any = None,
        params: dict[str, str] | None = None,
        missing_ok: bool = False,
    ) -> Any:
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        try:
            async with client.stream(
                method, path, json=body, params=params, headers=headers
            ) as resp:
                chunks: list[bytes] = []
                size = 0
                async for chunk in resp.aiter_bytes():
                    size += len(chunk)
                    if size > MAX_ANSWER:
                        raise ActuatorError("the Local API answer is too large", code="bad_answer")
                    chunks.append(chunk)
                status = resp.status_code
        except httpx2.TimeoutException:
            raise ActuatorError("the Local API did not answer in time", code="timeout") from None
        except httpx2.HTTPError as exc:
            code = unreachable_code(exc)
            raise ActuatorError(f"cannot reach the Local API ({code})", code=code) from None
        if missing_ok and status == 404:
            return None
        if status in (401, 403):
            raise ActuatorError("the Local API refused the machine", code="unauthorized")
        if 300 <= status < 400:
            raise ActuatorError("the Local API answered with a redirect", code="refused")
        if status >= 500:
            raise ActuatorError(f"the Local API failed ({status})", code="server_error")
        if status >= 400:
            raise ActuatorError(f"the Local API refused the request ({status})", code="refused")
        raw = b"".join(chunks)
        if not raw:
            return None
        try:
            return json.loads(raw)
        except ValueError:
            raise ActuatorError("the Local API answer is not JSON", code="bad_answer") from None

    async def _login(self, ctx: ActuatorContext, client: httpx2.AsyncClient) -> str:
        answer = await self._call(
            client,
            "POST",
            "/v1/watchers/login",
            body={
                "machine_id": str(ctx.options["machine_id"]),
                "password": ctx.secret("password_file"),
            },
        )
        token = answer.get("token") if isinstance(answer, dict) else None
        if not isinstance(token, str) or not token or len(token) > 8192:
            raise ActuatorError("no token in the login answer", code="bad_answer")
        return token

    @staticmethod
    def _decision_ids(alert: Any) -> list[str]:
        if not isinstance(alert, dict):
            return []
        decisions = alert.get("decisions")
        if not isinstance(decisions, list):
            return []
        return [
            str(d["id"])
            for d in decisions
            if isinstance(d, dict) and isinstance(d.get("id"), int | str) and str(d["id"])
        ][:10]

    async def _existing(
        self, client: httpx2.AsyncClient, token: str, request: ActionRequest
    ) -> str | None:
        """The decision of this proposal's alert, if an earlier run created it."""
        found = await self._call(
            client,
            "GET",
            "/v1/alerts",
            token=token,
            params={
                "scenario": SCENARIO_PREFIX + request.action,
                "value": request.value,
                "has_active_decision": "true",
                "limit": "20",
            },
        )
        if not isinstance(found, list):
            return None
        mine = f"seetact proposal {request.key})"
        for alert in found[:20]:
            if isinstance(alert, dict) and str(alert.get("message", "")).endswith(mine):
                ids = self._decision_ids(alert)
                if ids:
                    return ids[0]
        return None

    # --- the plugin -----------------------------------------------------------------------

    async def execute(self, ctx: ActuatorContext, request: ActionRequest) -> ActionResult:
        scope = SCOPES.get(request.scope)
        if scope is None or request.action not in self.actions:
            raise ActuatorError("CrowdSec bans addresses and ranges only", code="unsupported")
        async with self._client(ctx) as client:
            token = await self._login(ctx, client)
            existing = await self._existing(client, token, request)
            if existing is not None:
                return ActionResult(ref=existing)
            now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
            scenario = SCENARIO_PREFIX + request.action
            alert = {
                "scenario": scenario,
                "scenario_hash": "",
                "scenario_version": "1",
                "message": _message(request),
                "events": [],
                "events_count": 1,
                "capacity": 0,
                "leakspeed": "0",
                "simulated": False,
                "start_at": now,
                "stop_at": now,
                "source": {"scope": scope, "value": request.value},
                "decisions": [
                    {
                        "duration": _duration(request.duration_s),
                        "origin": "cscli",
                        "scenario": scenario,
                        "scope": scope,
                        "type": "ban",
                        "value": request.value,
                    }
                ],
            }
            created = await self._call(client, "POST", "/v1/alerts", token=token, body=[alert])
            if not isinstance(created, list) or not created or not str(created[0]).isdigit():
                raise ActuatorError("no alert id in the answer", code="bad_answer")
            stored = await self._call(client, "GET", f"/v1/alerts/{created[0]}", token=token)
            ids = self._decision_ids(stored)
            if not ids:  # an allowlist or a profile kept the decision out
                ctx.log.warning("crowdsec_no_decision", alert=str(created[0]))
                raise ActuatorError("CrowdSec kept no decision", code="not_applied")
            return ActionResult(ref=ids[0])

    async def undo(self, ctx: ActuatorContext, request: ActionRequest, ref: str | None) -> None:
        if not ref or not ref.isdigit():
            raise ActuatorError("no decision to delete", code="no_reference")
        async with self._client(ctx) as client:
            token = await self._login(ctx, client)
            # a decision already gone (expired, deleted by hand) counts as undone
            await self._call(client, "DELETE", f"/v1/decisions/{ref}", token=token, missing_ok=True)

    async def check(self, ctx: ActuatorContext) -> CheckResult:
        async with self._client(ctx) as client:
            token = await self._login(ctx, client)
            await self._call(
                client,
                "GET",
                "/v1/alerts",
                token=token,
                params={"scenario": SCENARIO_PREFIX + "block_address", "limit": "1"},
            )
        return CheckResult(ok=True)

    def setup(self, options: Any) -> list[SetupStep]:
        machine = str((options or {}).get("machine_id") or "seetact")
        return [
            SetupStep(
                title="On the Local API host: register a machine for seetact",
                kind="command",
                content=(
                    "PASSWORD=$(openssl rand -base64 32)\n"
                    f'cscli machines add {machine} --password "$PASSWORD" -f /dev/null\n'
                    'echo "$PASSWORD"'
                ),
            ),
            SetupStep(
                title="In seetact: store the password as the responder's credential",
                kind="command",
                content="seetact actuator credential set NAME password_file   # value on stdin",
            ),
            SetupStep(
                title="Check, then enable it (in dry run first if you like)",
                kind="command",
                content="seetact actuator check NAME",
            ),
        ]
