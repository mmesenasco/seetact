# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Audit → Actions: the audit log, read (ADR 0012, 0062).

The audit chain is evidence and stays immutable; this module only reads it. An admin of
all sites sees every record, the instance's own included (sign-ins, settings); an admin
of some sites sees the records of those sites. Personal data in a record is already a
vault token (ADR 0012) and is shown as such.
"""

from __future__ import annotations

from datetime import UTC, date, datetime, time, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import Select, func, or_, select

from teufelsberg.audit_view import GROUPS, NOTABLE, ROUTINE, action_text, actor_text, group_of
from teufelsberg.auth.scopes import Principal, require_scope
from teufelsberg.auth.sites import site_id_for, visible_site_ids
from teufelsberg.db.models import AiTriage, AuditEntry, SystemLogEntry, User
from teufelsberg.runtime import Runtime, get_runtime

router = APIRouter(prefix="/api/v1")
# an admin of any site; the records are limited to their sites below (ADR 0062)
AdminP = Annotated[Principal, Depends(require_scope("admin", any_site=True))]

PAGE = 100
MAX_PAGE = 500
MAX_OFFSET = 10_000


def _filtered(
    runtime: Runtime,
    p: Principal,
    q: Select[Any],
    site: str | None,
) -> Select[Any]:
    if site:
        return q.where(AuditEntry.site_id == site_id_for(runtime, p, site, "admin"))
    if p.instance_admin:
        return q
    return q.where(AuditEntry.site_id.in_(visible_site_ids(runtime, p, "admin")))


async def actions(
    runtime: Runtime,
    p: Principal,
    *,
    site: str | None = None,
    group: str | None = None,
    actor: str | None = None,
    since: date | None = None,
    until: date | None = None,
    notable: bool = False,
    routine: bool = True,
    offset: int = 0,
    limit: int = PAGE,
) -> dict[str, Any]:
    if group is not None and group not in GROUPS:
        raise HTTPException(422, "unknown group")
    q = _filtered(runtime, p, select(AuditEntry), site)
    if group:
        q = q.where(
            or_(*(AuditEntry.action.startswith(x, autoescape=True) for x in GROUPS[group][1]))
        )
    if notable:
        q = q.where(AuditEntry.action.in_(sorted(NOTABLE)))
    if not routine:
        q = q.where(AuditEntry.action.not_in(sorted(ROUTINE)))
    if since:
        q = q.where(AuditEntry.at >= datetime.combine(since, time(), UTC))
    if until:
        q = q.where(AuditEntry.at < datetime.combine(until + timedelta(days=1), time(), UTC))
    async with runtime.sessionmaker() as s:
        if actor:
            user_id = await s.scalar(select(User.id).where(User.login == actor))
            if user_id is None:
                return {"actions": [], "offset": offset, "more": False}
            q = q.where(AuditEntry.actor_type == "user", AuditEntry.actor_id == user_id)
        q = q.order_by(AuditEntry.at.desc(), AuditEntry.id.desc()).offset(offset).limit(limit + 1)
        rows = list((await s.scalars(q)).all())
        more = len(rows) > limit
        rows = rows[:limit]
        ids = {r.actor_id for r in rows} | {
            r.subject.removeprefix("user:") for r in rows if r.subject.startswith("user:")
        }
        logins = dict((await s.execute(select(User.id, User.login).where(User.id.in_(ids)))).all())
    names = {site_id: name for name, site_id in runtime.site_ids.items()}
    return {
        "actions": [view(r, names, logins) for r in rows],
        "offset": offset,
        "more": more,
    }


def view(row: AuditEntry, names: dict[str, str], logins: dict[str, str]) -> dict[str, Any]:
    subject = row.subject
    if subject.startswith("user:") and (login := logins.get(subject.removeprefix("user:"))):
        subject_text = login
    else:
        subject_text = subject
    return {
        "id": row.id,
        "at": (row.at if row.at.tzinfo else row.at.replace(tzinfo=UTC)).isoformat(),
        "site": names.get(row.site_id) if row.site_id else None,
        "actor_type": row.actor_type,
        "actor": actor_text(row.actor_type, row.actor_id, logins),
        "action": row.action,
        "action_text": action_text(row.action),
        "group": group_of(row.action),
        "notable": row.action in NOTABLE,
        "subject": row.subject,
        "subject_text": subject_text,
        "details": row.details,
    }


@router.get("/audit/actions")
async def list_actions(
    request: Request,
    p: AdminP,
    site: str | None = None,
    group: str | None = None,
    actor: Annotated[str | None, Query(max_length=100)] = None,
    since: date | None = None,
    until: date | None = None,
    notable: bool = False,
    offset: Annotated[int, Query(ge=0, le=MAX_OFFSET)] = 0,
    limit: Annotated[int, Query(ge=1, le=MAX_PAGE)] = PAGE,
) -> dict[str, Any]:
    """The audit log, newest first, limited to the person's sites."""
    return await actions(
        get_runtime(request),
        p,
        site=site,
        group=group,
        actor=actor,
        since=since,
        until=until,
        notable=notable,
        offset=offset,
        limit=limit,
    )


# --- Audit → AI: every triage, second opinion and investigation ---------------------------

# an analyst reads it too: it is the record of their own requests (ADR 0047)
OperateP = Annotated[Principal, Depends(require_scope("operate", any_site=True))]
AI_ROLES = ("triage", "validator", "investigation", "response", "verify", "reporting")
AI_TRIGGERS = ("auto", "manual")
AI_STATUSES = ("ok", "failed", "skipped", "running")


def _ai_filtered(
    runtime: Runtime,
    p: Principal,
    q: Any,
    *,
    site: str | None,
    role: str | None,
    trigger: str | None,
    status: str | None,
    since: date | None,
    until: date | None,
) -> Any:
    if site:
        q = q.where(AiTriage.site_id == site_id_for(runtime, p, site, "operate"))
    else:
        q = q.where(AiTriage.site_id.in_(visible_site_ids(runtime, p, "operate")))
    for column, value, allowed in (
        (AiTriage.role, role, AI_ROLES),
        (AiTriage.trigger, trigger, AI_TRIGGERS),
        (AiTriage.status, status, AI_STATUSES),
    ):
        if value is not None:
            if value not in allowed:
                raise HTTPException(422, f"unknown value {value!r}")
            q = q.where(column == value)
    if since:
        q = q.where(AiTriage.created_at >= datetime.combine(since, time(), UTC))
    if until:
        q = q.where(AiTriage.created_at < datetime.combine(until + timedelta(days=1), time(), UTC))
    return q


async def ai_requests(
    runtime: Runtime,
    p: Principal,
    *,
    site: str | None = None,
    role: str | None = None,
    trigger: str | None = None,
    status: str | None = None,
    since: date | None = None,
    until: date | None = None,
    offset: int = 0,
    limit: int = PAGE,
) -> dict[str, Any]:
    def filtered(q: Any) -> Any:
        return _ai_filtered(
            runtime,
            p,
            q,
            site=site,
            role=role,
            trigger=trigger,
            status=status,
            since=since,
            until=until,
        )

    rows_q = filtered(select(AiTriage))
    totals_q = filtered(
        select(
            func.count(),
            func.coalesce(func.sum(AiTriage.input_tokens + AiTriage.output_tokens), 0),
            func.sum(AiTriage.cost_micros),
            func.count().filter(AiTriage.status == "failed"),
        ).select_from(AiTriage)
    )
    async with runtime.sessionmaker() as s:
        q = rows_q.order_by(AiTriage.created_at.desc(), AiTriage.id.desc())
        rows = list((await s.scalars(q.offset(offset).limit(limit + 1))).all())
        count, tokens, cost, failed = (await s.execute(totals_q)).one()
        more = len(rows) > limit
        rows = rows[:limit]
        people = {r.requested_by for r in rows if r.requested_by}
        logins = dict(
            (await s.execute(select(User.id, User.login).where(User.id.in_(people)))).all()
        )
    names = {site_id: name for name, site_id in runtime.site_ids.items()}
    return {
        "requests": [ai_view(r, names, logins) for r in rows],
        "totals": {
            "requests": int(count),
            "failed": int(failed),
            "tokens": int(tokens),
            "estimated_cost": int(cost) / 1_000_000 if cost is not None else None,
        },
        "offset": offset,
        "more": more,
    }


def ai_view(row: AiTriage, names: dict[str, str], logins: dict[str, str]) -> dict[str, Any]:
    answer = row.answer or {}
    if row.requested_by is None:
        by = None
    else:
        by = logins.get(row.requested_by) or actor_text("user", row.requested_by, {})
    at = row.created_at if row.created_at.tzinfo else row.created_at.replace(tzinfo=UTC)
    return {
        "id": row.id,
        "at": at.isoformat(),
        "site": names.get(row.site_id),
        "role": row.role,
        "trigger": row.trigger,
        "requested_by": by,
        "first_event_id": row.first_event_id,
        "events": len(row.event_ids or []),
        "status": row.status,
        "reason": row.reason,
        "hypothesis": answer.get("hypothesis"),
        "confidence": answer.get("confidence"),
        "verdict": row.verdict,
        "connection": row.connection,
        "model": row.model,
        "input_tokens": row.input_tokens,
        "output_tokens": row.output_tokens,
        "estimated_cost": row.cost_micros / 1_000_000 if row.cost_micros is not None else None,
        "latency_ms": row.latency_ms,
    }


@router.get("/audit/ai")
async def list_ai_requests(
    request: Request,
    p: OperateP,
    site: str | None = None,
    role: str | None = None,
    trigger: str | None = None,
    status: str | None = None,
    since: date | None = None,
    until: date | None = None,
    offset: Annotated[int, Query(ge=0, le=MAX_OFFSET)] = 0,
    limit: Annotated[int, Query(ge=1, le=MAX_PAGE)] = PAGE,
) -> dict[str, Any]:
    """Every triage, second opinion and investigation, newest first, with the totals of
    what the filters select; limited to the sites where the person works (operate)."""
    return await ai_requests(
        get_runtime(request),
        p,
        site=site,
        role=role,
        trigger=trigger,
        status=status,
        since=since,
        until=until,
        offset=offset,
        limit=limit,
    )


# --- Audit → System log: seetact's own warnings and errors (ADR 0067) --------------------

SYSTEM_LEVELS = ("warning", "error", "critical")


async def system_log(
    runtime: Runtime,
    p: Principal,
    *,
    site: str | None = None,
    level: str | None = None,
    code: str | None = None,
    since: date | None = None,
    until: date | None = None,
    offset: int = 0,
    limit: int = PAGE,
) -> dict[str, Any]:
    q = select(SystemLogEntry)
    if site:
        q = q.where(SystemLogEntry.site_id == site_id_for(runtime, p, site, "admin"))
    elif not p.instance_admin:
        q = q.where(SystemLogEntry.site_id.in_(visible_site_ids(runtime, p, "admin")))
    if level is not None:
        if level not in SYSTEM_LEVELS:
            raise HTTPException(422, "unknown level")
        q = q.where(SystemLogEntry.level == level)
    if code:
        q = q.where(SystemLogEntry.event.startswith(code, autoescape=True))
    if since:
        q = q.where(SystemLogEntry.last_at >= datetime.combine(since, time(), UTC))
    if until:
        q = q.where(
            SystemLogEntry.first_at < datetime.combine(until + timedelta(days=1), time(), UTC)
        )
    q = q.order_by(SystemLogEntry.last_at.desc(), SystemLogEntry.id.desc())
    async with runtime.sessionmaker() as s:
        rows = list((await s.scalars(q.offset(offset).limit(limit + 1))).all())
    names = {site_id: name for name, site_id in runtime.site_ids.items()}
    return {
        "records": [system_view(r, names) for r in rows[:limit]],
        "offset": offset,
        "more": len(rows) > limit,
    }


def _utc(at: datetime) -> str:
    return (at if at.tzinfo else at.replace(tzinfo=UTC)).isoformat()


def system_view(row: SystemLogEntry, names: dict[str, str]) -> dict[str, Any]:
    return {
        "id": row.id,
        "first_at": _utc(row.first_at),
        "last_at": _utc(row.last_at),
        "count": row.count,
        "site": names.get(row.site_id) if row.site_id else None,
        "level": row.level,
        "logger": row.logger,
        "event": row.event,
        "fields": row.fields,
    }


@router.get("/audit/system")
async def list_system_log(
    request: Request,
    p: AdminP,
    site: str | None = None,
    level: str | None = None,
    code: Annotated[str | None, Query(max_length=100)] = None,
    since: date | None = None,
    until: date | None = None,
    offset: Annotated[int, Query(ge=0, le=MAX_OFFSET)] = 0,
    limit: Annotated[int, Query(ge=1, le=MAX_PAGE)] = PAGE,
) -> dict[str, Any]:
    """seetact's own warnings and errors, newest first; an admin of some sites sees the
    records that name those sites."""
    return await system_log(
        get_runtime(request),
        p,
        site=site,
        level=level,
        code=code,
        since=since,
        until=until,
        offset=offset,
        limit=limit,
    )
