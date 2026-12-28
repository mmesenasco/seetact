# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The report of a case (ADR 0008, 0071): the API.

Reading needs ``read``; saving, finalising and reopening need ``operate`` on the case's
site. Another site's case answers 404 (ADR 0062).
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from teufelsberg import case_report, cases
from teufelsberg.auth.scopes import Principal, require_scope
from teufelsberg.auth.sites import ensure_site, visible_site_ids
from teufelsberg.cases_api import _fail, _names, case_detail
from teufelsberg.runtime import Runtime, get_runtime

router = APIRouter(prefix="/api/v1")
# who reads a case to assemble its facts for the AI role reporting: every site, read only
SYSTEM_READER = Principal(
    user_id="system",
    scopes=frozenset({"read"}),
    via="session",
    all_sites=frozenset({"read"}),
    sites=None,
)
ReadP = Annotated[Principal, Depends(require_scope("read"))]
OperateP = Annotated[Principal, Depends(require_scope("operate"))]


class ReportIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    revision: int = Field(ge=0)
    sections: dict[str, str] = Field(default_factory=dict, max_length=len(case_report.SECTIONS))


class RevisionIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    revision: int = Field(ge=0)


async def _site_of(runtime: Runtime, p: Principal, case_id: str) -> str:
    async with runtime.sessionmaker() as s:
        try:
            return (await cases.get(s, visible_site_ids(runtime, p), case_id)).site_id
        except cases.CaseError as exc:
            raise _fail(exc) from None


def _error(exc: case_report.ReportError) -> HTTPException:
    return HTTPException(exc.status, exc.detail)


def ai_state(runtime: Runtime, site_id: str, case_id: str) -> dict[str, bool]:
    """Whether the role reporting has a model this site may use, and is at work."""
    reporter = runtime.reporter
    return {
        "configured": bool(reporter is not None and reporter.models(site_id)),
        "running": bool(reporter is not None and case_id in reporter.pending),
    }


async def sections_for(runtime: Runtime, p: Principal, case_id: str) -> dict[str, Any]:
    """The report without its facts, for the case page: they cost a read of every episode."""
    site_id = await _site_of(runtime, p, case_id)
    out = case_report.view(await case_report.load(runtime, case_id), {})
    out["case_id"] = case_id
    out["ai"] = ai_state(runtime, site_id, case_id)
    return out


async def report_for(runtime: Runtime, p: Principal, case_id: str) -> dict[str, Any]:
    """The report: its state and sections, and its facts (kept ones when final)."""
    site_id = await _site_of(runtime, p, case_id)
    row = await case_report.load(runtime, case_id)
    names = await _names(
        runtime, {row.updated_by or "", row.finalised_by or ""} if row is not None else set()
    )
    out = case_report.view(row, names)
    if row is not None and row.state == "final" and row.snapshot is not None:
        out["facts"] = row.snapshot
    else:
        detail = await case_detail(runtime, p, case_id)
        out["facts"] = await case_report.facts(runtime, site_id, detail, datetime.now(UTC))
    out["case_id"] = case_id
    out["can_operate"] = p.can("operate", site_id)
    out["ai"] = ai_state(runtime, site_id, case_id)
    return out


@router.get("/cases/{case_id}/report")
async def get_report(request: Request, p: ReadP, case_id: str) -> dict[str, Any]:
    """The case's report: facts assembled by code, and the sections people wrote."""
    return await report_for(get_runtime(request), p, case_id)


async def save_report(
    runtime: Runtime, p: Principal, case_id: str, body: ReportIn
) -> dict[str, Any]:
    site_id = await _site_of(runtime, p, case_id)
    ensure_site(p, site_id, "operate", missing="case not found")
    try:
        await case_report.save(
            runtime, site_id, case_id, body.sections, body.revision, p.user_id, datetime.now(UTC)
        )
    except case_report.ReportError as exc:
        raise _error(exc) from None
    return await report_for(runtime, p, case_id)


@router.put("/cases/{case_id}/report")
async def put_report(request: Request, p: OperateP, case_id: str, body: ReportIn) -> dict[str, Any]:
    """Save the sections of a draft report (``what_happened``, ``impact``,
    ``what_was_done``, ``open_points``), with the revision read."""
    return await save_report(get_runtime(request), p, case_id, body)


async def finalise_report(
    runtime: Runtime, p: Principal, case_id: str, revision: int
) -> dict[str, Any]:
    site_id = await _site_of(runtime, p, case_id)
    ensure_site(p, site_id, "operate", missing="case not found")
    now = datetime.now(UTC)
    detail = await case_detail(runtime, p, case_id)
    snapshot = await case_report.facts(runtime, site_id, detail, now)
    try:
        await case_report.finalise(runtime, site_id, case_id, snapshot, revision, p.user_id, now)
    except case_report.ReportError as exc:
        raise _error(exc) from None
    return await report_for(runtime, p, case_id)


@router.post("/cases/{case_id}/report/finalise")
async def post_finalise(
    request: Request, p: OperateP, case_id: str, body: RevisionIn
) -> dict[str, Any]:
    """Make the report final: its facts are kept as they are now."""
    return await finalise_report(get_runtime(request), p, case_id, body.revision)


async def reopen_report(
    runtime: Runtime, p: Principal, case_id: str, revision: int
) -> dict[str, Any]:
    site_id = await _site_of(runtime, p, case_id)
    ensure_site(p, site_id, "operate", missing="case not found")
    try:
        await case_report.reopen(runtime, site_id, case_id, revision, p.user_id, datetime.now(UTC))
    except case_report.ReportError as exc:
        raise _error(exc) from None
    return await report_for(runtime, p, case_id)


@router.post("/cases/{case_id}/report/reopen")
async def post_reopen(
    request: Request, p: OperateP, case_id: str, body: RevisionIn
) -> dict[str, Any]:
    """Make a final report a draft again: its facts are read live again."""
    return await reopen_report(get_runtime(request), p, case_id, body.revision)


async def draft_report(runtime: Runtime, p: Principal, case_id: str) -> dict[str, Any]:
    """Ask the role reporting for a draft of the sections nobody has written."""
    site_id = await _site_of(runtime, p, case_id)
    ensure_site(p, site_id, "operate", missing="case not found")
    row = await case_report.load(runtime, case_id)
    if row is not None and row.state == "final":
        raise HTTPException(409, "the report is final; reopen it first")
    reporter, coordinator = runtime.reporter, runtime.coordinator
    if reporter is None or coordinator is None or not reporter.models(site_id):
        raise HTTPException(409, "no AI model is set for the role reporting")
    if case_id in reporter.pending:
        raise HTTPException(409, "a draft is already being written")
    task = await coordinator.report(site_id, case_id, "requested", requested_by=p.user_id)
    if task is None:
        raise HTTPException(409, "the draft could not be queued")
    return {"queued": True, "task": task.id}


@router.post("/cases/{case_id}/report/draft", status_code=202)
async def post_draft(request: Request, p: OperateP, case_id: str) -> dict[str, Any]:
    """Ask the AI role reporting to draft the sections nobody has written (from the
    report's facts, aliases only; a person's words are never sent)."""
    return await draft_report(get_runtime(request), p, case_id)
