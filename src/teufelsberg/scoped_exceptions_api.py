# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Scoped exceptions for known actors (ADR 0038).

``GET /api/v1/sites/{site}/exceptions`` needs ``read``. Adding, renewing and
removing need ``admin``. Each change is audited on the site's chain
(``exception.added``, ``exception.renewed``, ``exception.removed``; the engine
service records ``exception.expired``), notified to the channels that want
``exception`` changes, and given to the level engine as an input, so replay
reproduces it. The audit holds the actor and the reason only as vault tokens.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from teufelsberg.auth.scopes import Principal, require_scope
from teufelsberg.auth.sites import site_id_for
from teufelsberg.db.models import Event, ScopedException, Source
from teufelsberg.engine.model import ExceptionAdded, ExceptionRemoved
from teufelsberg.evidence import chain
from teufelsberg.plugins.registry import available_plugins
from teufelsberg.runtime import Runtime, get_runtime
from teufelsberg.scoped_exceptions import (
    MAX_DURATION,
    InvalidException,
    audit_details,
    check_expiry,
    normalize_actor,
    normalize_types,
    view,
)

router = APIRouter(prefix="/api/v1")
ReadP = Annotated[Principal, Depends(require_scope("read"))]
OperateP = Annotated[Principal, Depends(require_scope("operate"))]

MAX_PER_SITE = 200  # bounds the engine state
NEVER_SCAN = 200  # recent events checked for types that only ever carry decoy credentials


class ExceptionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source: str = Field(min_length=1, max_length=100)
    actor: str = Field(min_length=1, max_length=64)
    types: list[str] = Field(max_length=20)
    target: str | None = Field(default=None, max_length=255)
    reason: str = Field(min_length=3, max_length=500)
    days: int = Field(ge=1, le=MAX_DURATION.days)


class RenewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    days: int = Field(ge=1, le=MAX_DURATION.days)


def _source_class(runtime: Runtime, source: Source) -> str:
    service = runtime.engine_service
    if service is not None and source.site_id in service.sites:
        view_ = service.sites[source.site_id].engine.state.sources.get(source.id)
        if view_ is not None:
            return view_.klass
    scoring = (source.definition or {}).get("scoring") or {}
    plugin = available_plugins().get(source.plugin_type)
    return str(scoring.get("source_class") or (plugin.source_class if plugin else "generic"))


async def _never_exceptable(
    runtime: Runtime, s: AsyncSession, source: Source, types: list[str]
) -> list[str]:
    """Types whose recent events on this source all carried a decoy credential or a late
    ATT&CK tactic: an exception for them could never apply (ADR 0038)."""
    late = runtime.engine_service.config.late_tactics if runtime.engine_service else frozenset()
    out = []
    for type_ in types:
        rows = (
            await s.scalars(
                select(Event.attributes)
                .where(Event.source_id == source.id, Event.type == type_)
                .order_by(Event.received_at.desc())
                .limit(NEVER_SCAN)
            )
        ).all()
        if rows and all(
            (a or {}).get("decoy_credential") is True or (a or {}).get("attack_tactic") in late
            for a in rows
        ):
            out.append(type_)
    return out


async def _notify_and_audit(
    runtime: Runtime,
    s: AsyncSession,
    p: Principal,
    site: str,
    action: str,
    row: ScopedException,
    source_name: str,
    now: datetime,
) -> None:
    await runtime.writer.append_audit_in(
        s,
        chain_id=row.site_id,
        site_id=row.site_id,
        actor_type="user",
        actor_id=p.user_id,
        action=f"exception.{action}",
        subject=f"exception:{row.id}",
        details=audit_details(row, source_name),
    )
    service = runtime.engine_service
    if service is not None and service.outbox is not None:
        for n in service.outbox.exception_rows(
            row.site_id,
            site,
            action,
            now,
            source=source_name,
            actor=row.actor,
            types=list(row.types),
            target=row.target,
            expires_at=row.expires_at,
        ):
            s.add(n)


def _added(row: ScopedException, at: datetime) -> ExceptionAdded:
    return ExceptionAdded(
        at=at,
        exception_id=row.id,
        source_id=row.source_id,
        actor=row.actor,
        types=tuple(row.types),
        until=row.expires_at,
        target=row.target,
    )


def _service(runtime: Runtime) -> Any:
    if runtime.engine_service is None:
        raise HTTPException(503, "the level engine is disabled")
    return runtime.engine_service


async def list_exceptions(runtime: Runtime, p: Principal, site: str) -> list[dict[str, Any]]:
    site_id = site_id_for(runtime, p, site)
    now = datetime.now(UTC)
    async with runtime.sessionmaker() as s:
        names = {r.id: r.config_ref for r in await s.scalars(select(Source))}
        rows = (
            await s.scalars(
                select(ScopedException)
                .where(ScopedException.site_id == site_id, ScopedException.expires_at > now)
                .order_by(ScopedException.expires_at, ScopedException.id)
            )
        ).all()
    return [view(r, names.get(r.source_id, r.source_id), now) for r in rows]


@router.get("/sites/{site}/exceptions")
async def get_exceptions(request: Request, p: ReadP, site: str) -> dict[str, Any]:
    """The exceptions in force, soonest expiry first, with their match counters."""
    return {"items": await list_exceptions(get_runtime(request), p, site)}


async def add_exception(
    runtime: Runtime, p: Principal, site: str, body: ExceptionRequest
) -> dict[str, Any]:
    site_id = site_id_for(runtime, p, site, "operate")
    service = _service(runtime)
    now = datetime.now(UTC)
    async with chain.chain_lock(site_id), runtime.sessionmaker.begin() as s:
        source = (
            await s.execute(
                select(Source).where(
                    Source.site_id == site_id,
                    Source.config_ref == body.source,
                    Source.managed(),
                )
            )
        ).scalar_one_or_none()
        if source is None:
            raise HTTPException(404, "source not found")
        try:
            actor = normalize_actor(body.actor, _source_class(runtime, source))
            types = normalize_types(body.types)
            expires_at = check_expiry(now + timedelta(days=body.days), now)
        except InvalidException as exc:
            raise HTTPException(422, str(exc)) from None
        never = await _never_exceptable(runtime, s, source, types)
        if never:
            raise HTTPException(
                422,
                "these event types only ever carried decoy credentials or late ATT&CK "
                f"tactics, which always count: {', '.join(never)}",
            )
        count = await s.scalar(
            select(func.count())
            .select_from(ScopedException)
            .where(ScopedException.site_id == site_id)
        )
        if (count or 0) >= MAX_PER_SITE:
            raise HTTPException(409, f"a site holds at most {MAX_PER_SITE} exceptions")
        row = ScopedException(
            site_id=site_id,
            source_id=source.id,
            actor=actor,
            types=types,
            target=(body.target or "").strip() or None,
            reason=body.reason.strip(),
            created_by=p.user_id,
            created_at=now,
            expires_at=expires_at,
            match_count=0,
        )
        s.add(row)
        await s.flush()
        await _notify_and_audit(runtime, s, p, site, "added", row, source.config_ref, now)
        result = view(row, source.config_ref, now)
        added = _added(row, now)
    await service.submit(site_id, added)
    return result


@router.post("/sites/{site}/exceptions", status_code=201)
async def post_exception(
    request: Request, p: OperateP, site: str, body: ExceptionRequest
) -> dict[str, Any]:
    """Expect one actor's events of these exact types on one source (and target)."""
    return await add_exception(get_runtime(request), p, site, body)


async def _existing(s: AsyncSession, site_id: str, exception_id: str) -> ScopedException:
    row = await s.get(ScopedException, exception_id)
    if row is None or row.site_id != site_id:
        raise HTTPException(404, "exception not found")
    return row


async def renew_exception(
    runtime: Runtime, p: Principal, site: str, exception_id: str, days: int
) -> dict[str, Any]:
    site_id = site_id_for(runtime, p, site, "operate")
    service = _service(runtime)
    now = datetime.now(UTC)
    async with chain.chain_lock(site_id), runtime.sessionmaker.begin() as s:
        row = await _existing(s, site_id, exception_id)
        source = await s.get(Source, row.source_id)
        name = source.config_ref if source else row.source_id
        try:
            row.expires_at = check_expiry(now + timedelta(days=days), now)
        except InvalidException as exc:
            raise HTTPException(422, str(exc)) from None
        row.renewed_at = now
        await _notify_and_audit(runtime, s, p, site, "renewed", row, name, now)
        result = view(row, name, now)
        renewed = _added(row, now)
    await service.submit(site_id, renewed)
    return result


@router.post("/sites/{site}/exceptions/{exception_id}/renew")
async def post_renew(
    request: Request, p: OperateP, site: str, exception_id: str, body: RenewRequest
) -> dict[str, Any]:
    """A new expiry, at most 180 days from now; the terms stay the same."""
    return await renew_exception(get_runtime(request), p, site, exception_id, body.days)


async def remove_exception(runtime: Runtime, p: Principal, site: str, exception_id: str) -> None:
    site_id = site_id_for(runtime, p, site, "operate")
    service = _service(runtime)
    now = datetime.now(UTC)
    async with chain.chain_lock(site_id), runtime.sessionmaker.begin() as s:
        row = await _existing(s, site_id, exception_id)
        source = await s.get(Source, row.source_id)
        name = source.config_ref if source else row.source_id
        await _notify_and_audit(runtime, s, p, site, "removed", row, name, now)
        await s.delete(row)  # the address goes with it (ADR 0038)
    await service.submit(site_id, ExceptionRemoved(at=now, exception_id=exception_id))


@router.delete("/sites/{site}/exceptions/{exception_id}", status_code=204)
async def delete_exception(request: Request, p: OperateP, site: str, exception_id: str) -> Response:
    """Remove an exception: the events it covered count again from now on."""
    await remove_exception(get_runtime(request), p, site, exception_id)
    return Response(status_code=204)
