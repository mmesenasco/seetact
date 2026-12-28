# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Audit (a main section): what was done on seetact and by whom.

The Actions tab reads the audit log through the same function as its API
(``GET /api/v1/audit/actions``). An admin of all sites can check the hash chains from
here, with the same check as ``seetact verify``.
"""

from __future__ import annotations

from datetime import date
from typing import Annotated, Any
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import Response

from teufelsberg.audit_api import (
    AI_ROLES,
    AI_STATUSES,
    AI_TRIGGERS,
    MAX_OFFSET,
    PAGE,
    SYSTEM_LEVELS,
    actions,
    ai_requests,
    system_log,
)
from teufelsberg.audit_view import GROUPS
from teufelsberg.auth.scopes import Principal, require_scope
from teufelsberg.auth.sites import visible_sites
from teufelsberg.evidence.verify import verify_all
from teufelsberg.i18n import _
from teufelsberg.runtime import get_runtime
from teufelsberg.web import localtime
from teufelsberg.web.episodes import confidence_label, hypothesis_label, reason_label
from teufelsberg.web.sources import page_ctx
from teufelsberg.web.templating import render

router = APIRouter()
AdminP = Annotated[Principal, Depends(require_scope("admin", any_site=True))]
OperateP = Annotated[Principal, Depends(require_scope("operate", any_site=True))]


def _date(value: str | None) -> date | None:
    try:
        return date.fromisoformat(value) if value else None
    except ValueError:
        return None


@router.get("/audit")
async def audit_page(
    request: Request,
    p: AdminP,
    site: str | None = None,
    group: str | None = None,
    actor: Annotated[str | None, Query(max_length=100)] = None,
    since: str | None = None,
    until: str | None = None,
    notable: bool = False,
    routine: bool = False,
    offset: Annotated[int, Query(ge=0, le=MAX_OFFSET)] = 0,
    verify: bool = False,
) -> Response:
    runtime = get_runtime(request)
    f: dict[str, Any] = {
        "site": site or "",
        "group": group if group in GROUPS else "",
        "actor": actor or "",
        "since": since or "",
        "until": until or "",
        "notable": notable,
        "routine": routine,
    }
    page = await actions(
        runtime,
        p,
        site=site or None,
        group=f["group"] or None,
        actor=actor or None,
        since=_date(since),
        until=_date(until),
        notable=notable,
        routine=routine,
        offset=offset,
    )
    rows = []
    for a in page["actions"]:
        rows.append(
            {
                **a,
                "time": localtime.stamp_iso(a["at"]),
                "utc": localtime.utc_iso(a["at"]),
                "details_text": _details(a["details"]),
            }
        )
    query = {k: v for k, v in f.items() if v}
    checks = None
    if verify and p.instance_admin:
        checks = [r.as_dict() for r in await verify_all(runtime.sessionmaker)]
    return render(
        request,
        "audit.html",
        await page_ctx(
            request,
            p,
            section="audit",
            tab="actions",
            rows=rows,
            f=f,
            groups=[(key, _(label)) for key, (label, _x) in GROUPS.items()],
            sites=list(visible_sites(runtime, p, "admin")),
            first_url="/audit?" + urlencode(query) if offset else None,
            next_url="/audit?" + urlencode({**query, "offset": offset + PAGE})
            if page["more"] and offset + PAGE <= MAX_OFFSET
            else None,
            verify_url="/audit?" + urlencode({**query, "verify": 1}),
            checks=checks,
            checks_ok=checks is not None and all(c["ok"] for c in checks),
            sees_instance=p.instance_admin,
        ),
    )


def _details(details: dict[str, Any]) -> str:
    """The record's details, one ``key: value`` per line (values as stored)."""
    lines = []
    for key in sorted(details):
        value = details[key]
        if isinstance(value, list):
            value = ", ".join(str(v) for v in value)
        lines.append(f"{key}: {value}")
    return "\n".join(lines)


def role_text(role: str) -> str:
    return {
        "triage": _("Triage"),
        "validator": _("Second opinion"),
        "investigation": _("Investigation"),
        "response": _("Proposed actions"),
    }.get(role, role)


def status_text(status: str) -> str:
    return {
        "ok": _("answered"),
        "failed": _("failed"),
        "skipped": _("not run"),
        "running": _("running"),
    }.get(status, status)


def verdict_text(verdict: str | None) -> str:
    return {
        "agrees": _("agrees with the triage"),
        "partly": _("agrees on what happened, not on what to do"),
        "disagrees": _("disagrees with the triage"),
    }.get(verdict or "", "")


def _choice(value: str | None, allowed: tuple[str, ...]) -> str | None:
    return value if value in allowed else None


@router.get("/audit/ai")
async def audit_ai_page(
    request: Request,
    p: OperateP,
    site: str | None = None,
    role: str | None = None,
    trigger: str | None = None,
    status: str | None = None,
    since: str | None = None,
    until: str | None = None,
    offset: Annotated[int, Query(ge=0, le=MAX_OFFSET)] = 0,
) -> Response:
    runtime = get_runtime(request)
    f: dict[str, Any] = {
        "site": site or "",
        "role": _choice(role, AI_ROLES) or "",
        "trigger": _choice(trigger, AI_TRIGGERS) or "",
        "status": _choice(status, AI_STATUSES) or "",
        "since": since or "",
        "until": until or "",
    }
    page = await ai_requests(
        runtime,
        p,
        site=site or None,
        role=f["role"] or None,
        trigger=f["trigger"] or None,
        status=f["status"] or None,
        since=_date(since),
        until=_date(until),
        offset=offset,
    )
    rows = [
        {
            **r,
            "time": localtime.stamp_iso(r["at"]),
            "utc": localtime.utc_iso(r["at"]),
            "role_text": role_text(r["role"]),
            "status_text": status_text(r["status"]),
            "hypothesis_text": hypothesis_label(str(r["hypothesis"])) if r["hypothesis"] else "",
            "confidence_text": confidence_label(str(r["confidence"])) if r["confidence"] else "",
            "verdict_text": verdict_text(r["verdict"]),
            "reason_text": reason_label(r["reason"]) if r["reason"] else "",
            "tokens": r["input_tokens"] + r["output_tokens"],
        }
        for r in page["requests"]
    ]
    query = {k: v for k, v in f.items() if v}
    return render(
        request,
        "audit_ai.html",
        await page_ctx(
            request,
            p,
            section="audit",
            tab="ai",
            rows=rows,
            totals=page["totals"],
            f=f,
            roles=[(r, role_text(r)) for r in AI_ROLES],
            statuses=[(x, status_text(x)) for x in AI_STATUSES],
            sites=list(visible_sites(runtime, p, "operate")),
            first_url="/audit/ai?" + urlencode(query) if offset else None,
            next_url="/audit/ai?" + urlencode({**query, "offset": offset + PAGE})
            if page["more"] and offset + PAGE <= MAX_OFFSET
            else None,
        ),
    )


def level_text(level: str) -> str:
    return {"warning": _("warning"), "error": _("error"), "critical": _("critical")}.get(
        level, level
    )


@router.get("/audit/system")
async def audit_system_page(
    request: Request,
    p: AdminP,
    site: str | None = None,
    level: str | None = None,
    code: Annotated[str | None, Query(max_length=100)] = None,
    since: str | None = None,
    until: str | None = None,
    offset: Annotated[int, Query(ge=0, le=MAX_OFFSET)] = 0,
) -> Response:
    runtime = get_runtime(request)
    f: dict[str, Any] = {
        "site": site or "",
        "level": _choice(level, SYSTEM_LEVELS) or "",
        "code": code or "",
        "since": since or "",
        "until": until or "",
    }
    page = await system_log(
        runtime,
        p,
        site=site or None,
        level=f["level"] or None,
        code=code or None,
        since=_date(since),
        until=_date(until),
        offset=offset,
    )
    rows = [
        {
            **r,
            "time": localtime.stamp_iso(r["last_at"]),
            "utc": localtime.utc_iso(r["last_at"]),
            "first_time": localtime.stamp_iso(r["first_at"]),
            "level_text": level_text(r["level"]),
            "fields_text": _details(r["fields"]),
        }
        for r in page["records"]
    ]
    query = {k: v for k, v in f.items() if v}
    return render(
        request,
        "audit_system.html",
        await page_ctx(
            request,
            p,
            section="audit",
            tab="system",
            rows=rows,
            f=f,
            levels=[(x, level_text(x)) for x in SYSTEM_LEVELS],
            sites=list(visible_sites(runtime, p, "admin")),
            days=runtime.settings_store.retention().system_log_days,
            first_url="/audit/system?" + urlencode(query) if offset else None,
            next_url="/audit/system?" + urlencode({**query, "offset": offset + PAGE})
            if page["more"] and offset + PAGE <= MAX_OFFSET
            else None,
            sees_instance=p.instance_admin,
        ),
    )
