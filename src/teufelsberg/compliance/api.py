# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The regulatory workflow's API (ADR 0073). Every route declares its scope (ADR 0015)
and checks the person's sites (ADR 0062): another site's case answers 404."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from teufelsberg import branding, case_report_api, cases
from teufelsberg.auth.scopes import Principal, require_scope
from teufelsberg.auth.sites import ensure_site, site_id_for, visible_site_ids
from teufelsberg.compliance import nis2, service
from teufelsberg.runtime import Runtime, get_runtime

router = APIRouter(prefix="/api/v1")
ReadP = Annotated[Principal, Depends(require_scope("read"))]
OperateP = Annotated[Principal, Depends(require_scope("operate"))]
SiteAdminP = Annotated[Principal, Depends(require_scope("admin", any_site=True))]

DISCLAIMER = (
    "seetact supports compliance; it does not guarantee it. Whether an incident is "
    "significant, and what is submitted to a CSIRT or an authority, are decisions of your "
    "organisation. seetact never submits these drafts."
)


class Refused(HTTPException):
    """An HTTP error that keeps the workflow's code, for the pages."""

    def __init__(self, exc: service.ComplianceError) -> None:
        super().__init__(exc.status, exc.detail)
        self.code = exc.code


def fail(exc: service.ComplianceError) -> HTTPException:
    return Refused(exc)


async def case_site(runtime: Runtime, p: Principal, case_id: str, scope: str = "read") -> str:
    async with runtime.sessionmaker() as s:
        try:
            site_id = (await cases.get(s, visible_site_ids(runtime, p), case_id)).site_id
        except cases.CaseError as exc:
            raise HTTPException(exc.status, str(exc)) from None
    ensure_site(p, site_id, scope, missing="case not found")
    return site_id


class SiteIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool
    country: str = Field(default="it", max_length=2)
    revision: int = Field(ge=0)


class MarkIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    significant: bool
    revision: int = Field(ge=0)


class DraftIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    fields: dict[str, str] = Field(max_length=20)
    revision: int = Field(ge=0)


class SubmittedIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    at: datetime | None = None


@router.get("/sites/{site}/regulatory")
async def get_site(request: Request, p: ReadP, site: str) -> dict[str, Any]:
    """Whether the site uses the regulatory workflow, and the national references."""
    runtime = get_runtime(request)
    site_id = site_id_for(runtime, p, site)
    out = service.site_view(await service.site_setting(runtime, site_id))
    out["references"] = service.references(out["country"])
    out["disclaimer"] = DISCLAIMER
    return out


@router.put("/sites/{site}/regulatory")
async def put_site(request: Request, p: SiteAdminP, site: str, body: SiteIn) -> dict[str, Any]:
    """Turn the regulatory workflow on or off for a site (an admin of the site)."""
    runtime = get_runtime(request)
    site_id_for(runtime, p, site, "admin")
    try:
        row = await service.set_site(
            runtime,
            site,
            enable=body.enabled,
            country=body.country,
            revision=body.revision,
            user_id=p.user_id,
        )
    except service.ComplianceError as exc:
        raise fail(exc) from None
    return service.site_view(row)


async def case_state(runtime: Runtime, p: Principal, case_id: str) -> dict[str, Any]:
    site_id = await case_site(runtime, p, case_id)
    out = await service.case_view(runtime, case_id)
    out["enabled"] = await service.enabled(runtime, site_id)
    out["can_operate"] = p.can("operate", site_id)
    out["disclaimer"] = DISCLAIMER
    return out


@router.get("/cases/{case_id}/regulatory")
async def get_case(request: Request, p: ReadP, case_id: str) -> dict[str, Any]:
    """The significance mark, where the clocks run from and each stage's deadline."""
    return await case_state(get_runtime(request), p, case_id)


async def set_mark(runtime: Runtime, p: Principal, case_id: str, body: MarkIn) -> dict[str, Any]:
    await case_site(runtime, p, case_id, "operate")
    try:
        await service.mark(
            runtime,
            case_id,
            significant=body.significant,
            revision=body.revision,
            user_id=p.user_id,
        )
    except service.ComplianceError as exc:
        raise fail(exc) from None
    return await case_state(runtime, p, case_id)


@router.post("/cases/{case_id}/regulatory/significance")
async def post_mark(request: Request, p: OperateP, case_id: str, body: MarkIn) -> dict[str, Any]:
    """Mark the case potentially significant, which starts its clocks, or take it back:
    a person's decision, recorded in the audit."""
    return await set_mark(get_runtime(request), p, case_id, body)


async def draft_for(runtime: Runtime, p: Principal, case_id: str, kind: str) -> dict[str, Any]:
    site_id = await case_site(runtime, p, case_id)
    report = await case_report_api.report_for(runtime, p, case_id)
    names = {v: k for k, v in runtime.site_ids.items()}
    brand = branding.view(await branding.load(runtime, site_id), names.get(site_id, ""))
    try:
        out = await service.draft_view(runtime, case_id, kind, report, brand["organisation"])
    except service.ComplianceError as exc:
        raise fail(exc) from None
    out["can_operate"] = p.can("operate", site_id)
    return out


@router.get("/cases/{case_id}/regulatory/drafts/{kind}")
async def get_draft(request: Request, p: ReadP, case_id: str, kind: str) -> dict[str, Any]:
    """A draft as saved, or prefilled from the case report until someone saves it. It
    may hold personal data (addresses as indicators)."""
    return await draft_for(get_runtime(request), p, case_id, kind)


async def save(
    runtime: Runtime, p: Principal, case_id: str, kind: str, body: DraftIn
) -> dict[str, Any]:
    await case_site(runtime, p, case_id, "operate")
    current = await draft_for(runtime, p, case_id, kind)
    # the first save keeps the prefill for the fields it does not name
    fields = body.fields if current["saved"] else {**current["fields"], **body.fields}
    try:
        await service.save_draft(
            runtime, case_id, kind, fields=fields, revision=body.revision, user_id=p.user_id
        )
    except service.ComplianceError as exc:
        raise fail(exc) from None
    return await draft_for(runtime, p, case_id, kind)


@router.put("/cases/{case_id}/regulatory/drafts/{kind}")
async def put_draft(
    request: Request, p: OperateP, case_id: str, kind: str, body: DraftIn
) -> dict[str, Any]:
    """Save a draft; 409 when ``revision`` is stale. Audited with the fields changed."""
    return await save(get_runtime(request), p, case_id, kind, body)


async def submitted(
    runtime: Runtime, p: Principal, case_id: str, kind: str, body: SubmittedIn
) -> dict[str, Any]:
    await case_site(runtime, p, case_id, "operate")
    try:
        await service.record_submitted(runtime, case_id, kind, at=body.at, user_id=p.user_id)
    except service.ComplianceError as exc:
        raise fail(exc) from None
    return await case_state(runtime, p, case_id)


@router.post("/cases/{case_id}/regulatory/drafts/{kind}/submitted")
async def post_submitted(
    request: Request, p: OperateP, case_id: str, kind: str, body: SubmittedIn
) -> dict[str, Any]:
    """Record that a person submitted the draft outside seetact; its reminders stop."""
    if kind not in nis2.KINDS:
        raise HTTPException(404, "no such draft")
    return await submitted(get_runtime(request), p, case_id, kind, body)
