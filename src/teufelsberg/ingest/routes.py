# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Push ingestion endpoint: ``POST /ingest/{source}``.

Authenticated with the source's own shared secret (ADR 0006), never with API
tokens (ADR 0015). Order: source + IP allowlist → secret → hard limit → body
cap → plugin parse → pipeline. Rejections are audited, throttled per source
and reason, with a global ceiling, so a flood cannot flood the evidence chain.

Evidence never holds attacker-chosen text: an unknown source name is recorded
as ``unknown`` (one throttle key for all of them, so memory stays bounded),
and a parser error is recorded by its code only; its message goes to the
operational log, truncated and IP-redacted.
"""

from __future__ import annotations

import hmac
import ipaddress
import time
from datetime import UTC, datetime
from typing import Annotated, Any

import structlog
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse, Response

from teufelsberg.auth.scopes import SCOPE_ATTR
from teufelsberg.evidence.chain import GLOBAL_CHAIN
from teufelsberg.ingest.sources import SourceRuntime
from teufelsberg.ingest.tokens import INGEST_PREFIX, find_ingest_token, is_well_formed
from teufelsberg.plugins.api import PayloadError, redact_ips
from teufelsberg.runtime import Runtime, client_ip, get_runtime
from teufelsberg.vault import PII

router = APIRouter()
log = structlog.get_logger("teufelsberg.ingest")
AUDIT_INTERVAL_S = 60.0
GLOBAL_AUDITS_PER_MIN = 30
UNKNOWN_SOURCE = "unknown"


class RejectionThrottle:
    """At most one audit entry per (source, reason) per minute, and at most
    GLOBAL_AUDITS_PER_MIN entries per minute overall. Each entry carries the
    number suppressed for its key since the previous one."""

    def __init__(self) -> None:
        self._last: dict[tuple[str, str], float] = {}
        self._suppressed: dict[tuple[str, str], int] = {}
        self._recent: list[float] = []

    def should_audit(self, key: tuple[str, str]) -> tuple[bool, int]:
        now = time.monotonic()
        self._recent = [t for t in self._recent if now - t < AUDIT_INTERVAL_S]
        due = now - self._last.get(key, -AUDIT_INTERVAL_S) >= AUDIT_INTERVAL_S
        if due and len(self._recent) < GLOBAL_AUDITS_PER_MIN:
            self._last[key] = now
            self._recent.append(now)
            return True, self._suppressed.pop(key, 0)
        self._suppressed[key] = self._suppressed.get(key, 0) + 1
        return False, 0

    def suppressed_total(self) -> int:
        return sum(self._suppressed.values())


async def audit_rejection(
    runtime: Runtime,
    request: Request,
    source: str,
    reason: str,
    src: SourceRuntime | None,
    extra: dict[str, Any] | None = None,
) -> None:
    # Only configured names are recorded: a made-up name is attacker text.
    name = src.name if src else UNKNOWN_SOURCE
    ok, suppressed = runtime.ingest_throttle.should_audit((name, reason))
    if not ok:
        return
    await runtime.writer.append_audit(
        chain_id=src.site_id if src else GLOBAL_CHAIN,
        site_id=src.site_id if src else None,
        actor_type="system",
        actor_id="ingest",
        action="ingest.rejected",
        subject=f"source:{name}",
        details={
            "source": name,
            "reason": reason,
            "suppressed_since_last": suppressed,
            "client_ip": PII("ip", client_ip(request)),
            **(extra or {}),
        },
    )


async def _reject(
    runtime: Runtime,
    request: Request,
    source: str,
    reason: str,
    status: int,
    src: SourceRuntime | None = None,
    extra: dict[str, Any] | None = None,
) -> HTTPException:
    await audit_rejection(runtime, request, source, reason, src, extra)
    if src is not None:  # shown by the onboarding status; never for unknown names
        await runtime.rejections.record(src.id, reason, client_ip(request), datetime.now(UTC))
    headers = {"WWW-Authenticate": "Bearer"} if status == 401 else None
    return HTTPException(status, detail=reason, headers=headers)


async def _authenticated(runtime: Runtime, src: SourceRuntime, supplied: str) -> bool:
    """The source's file secret (``secret_file``) or one of its active ingest tokens."""
    if not supplied:
        return False
    if src.secret is not None and hmac.compare_digest(supplied.encode(), src.secret.encode()):
        return True
    if not supplied.startswith(INGEST_PREFIX):
        return False
    async with runtime.sessionmaker.begin() as session:
        return await find_ingest_token(session, src.id, supplied, datetime.now(UTC)) is not None


async def require_source_secret(request: Request, source: str) -> SourceRuntime:
    runtime = get_runtime(request)
    src = runtime.sources.get(source)
    if src is None or src.plugin.mode != "push":
        raise await _reject(runtime, request, source, "unknown_source_or_auth", 401)
    if src.cfg.allowed_ips:
        try:
            ip = ipaddress.ip_address(client_ip(request))
            allowed = any(ip in net for net in src.cfg.allowed_ips)
        except ValueError:
            allowed = False
        if not allowed:
            raise await _reject(runtime, request, source, "ip_not_allowed", 403, src)
    header = request.headers.get("authorization", "")
    supplied = header[7:].strip() if header.lower().startswith("bearer ") else ""
    if not await _authenticated(runtime, src, supplied):
        # Same 401 either way; the evidence says whether the token was malformed (a copy
        # problem) or simply wrong, which is what an operator needs to fix it.
        malformed = supplied.startswith("tbi") and not is_well_formed(supplied)
        reason = "malformed_token" if malformed else "unknown_source_or_auth"
        raise await _reject(runtime, request, source, reason, 401, src)
    if not src.hard.hit(datetime.now(UTC)):
        raise await _reject(runtime, request, source, "hard_limit", 429, src)
    return src


setattr(require_source_secret, SCOPE_ATTR, "source-secret")


async def _read_capped(request: Request, cap: int) -> bytes | None:
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > cap:
        return None
    chunks: list[bytes] = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > cap:
            return None
        chunks.append(chunk)
    return b"".join(chunks)


@router.post("/ingest/{source}", status_code=202)
async def ingest(
    request: Request,
    source: str,
    src: Annotated[SourceRuntime, Depends(require_source_secret)],
) -> JSONResponse:
    runtime = get_runtime(request)
    body = await _read_capped(request, src.cfg.max_body_bytes)
    if body is None:
        raise await _reject(runtime, request, source, "body_too_large", 413, src)
    try:
        events = src.plugin.parse_push(body, src.options)
    except PayloadError as exc:
        log.info(
            "ingest_payload_rejected",
            source=src.name,
            error_code=exc.code,
            detail=redact_ips(str(exc))[:200],
        )
        raise await _reject(
            runtime, request, source, "invalid_payload", 422, src, {"error_code": exc.code}
        ) from exc
    now = datetime.now(UTC)
    result = await runtime.ingest.process(src, events, raw=body, received_at=now)
    accepted = result.accepted + result.deduplicated + result.aggregated
    await runtime.freshness.mark_alive(source, now, with_events=accepted > 0)
    runtime.rejections.forget(src.id)
    for reason, count in result.reasons.items():
        await audit_rejection(runtime, request, source, f"event_{reason}", src, {"events": count})
    return JSONResponse(result.public(), status_code=202)


HEARTBEAT_MAX_BODY = 1024


@router.post("/ingest/{source}/heartbeat", status_code=204)
async def heartbeat(
    request: Request,
    source: str,
    src: Annotated[SourceRuntime, Depends(require_source_secret)],
) -> Response:
    """A sign of life from next to the tool, with the source's own credentials: no event
    (ADR 0050). Same authentication, address check and request limit as the ingest."""
    runtime = get_runtime(request)
    if await _read_capped(request, HEARTBEAT_MAX_BODY) is None:
        raise await _reject(runtime, request, source, "body_too_large", 413, src)
    await runtime.freshness.mark_alive(source, datetime.now(UTC), heartbeat=True)
    runtime.rejections.forget(src.id)
    return Response(status_code=204)
