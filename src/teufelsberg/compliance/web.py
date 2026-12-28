# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The regulatory workflow's pages (ADR 0073): the case's significance and deadlines, the
three drafts, their printable pages and Markdown, and the site's switch.

Forms call the same functions as the API, need ``operate`` on the case's site (``admin``
of the site for the switch) and a CSRF token.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated, Any
from urllib.parse import quote

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse, Response

from teufelsberg import branding
from teufelsberg.auth.scopes import Principal, require_scope
from teufelsberg.auth.sites import chosen_site, ensure_site
from teufelsberg.compliance import api, nis2, service
from teufelsberg.i18n import N_, _
from teufelsberg.runtime import get_runtime
from teufelsberg.web import localtime
from teufelsberg.web.sources import page_ctx
from teufelsberg.web.templating import render

router = APIRouter()
ReadP = Annotated[Principal, Depends(require_scope("read"))]
OperateP = Annotated[Principal, Depends(require_scope("operate"))]
SiteAdminP = Annotated[Principal, Depends(require_scope("admin", any_site=True))]

STATE_TEXT = {
    "not_running": N_("Starts when a person marks the case potentially significant"),
    "open": N_("Open"),
    "due_soon": N_("Due soon"),
    "overdue": N_("Deadline passed"),
    "submitted": N_("Submitted, as recorded by a person"),
}
ERRORS = {
    "stale": N_("It was changed meanwhile: the page shows it as it is now. Try again."),
    "off": N_("The regulatory workflow is off for this site."),
    "discarded": N_("A discarded case is not an incident."),
    "too_long": N_("A field is too long: shorten it and save again."),
    "unsaved": N_("Save the draft before recording its submission."),
    "future": N_("The time of submission cannot be in the future."),
    "time": N_("Check the time of submission."),
    "error": N_("The change was not made. Reload the page and try again."),
}


def _code(exc: HTTPException) -> str:
    code = getattr(exc, "code", "error")
    return code if code in ERRORS else "error"


def _error(request: Request) -> str | None:
    code = request.query_params.get("error")
    return _(ERRORS[code]) if code in ERRORS else None


DISCLAIMER = N_(
    "seetact supports compliance; it does not guarantee it. Whether an incident is "
    "significant, and what is submitted to a CSIRT or an authority, are decisions of your "
    "organisation. seetact never submits these drafts."
)


def _stages(view: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    for st in view["stages"]:
        out.append(
            {
                **st,
                "title": _(nis2.KIND_TITLES[st["kind"]]),
                "rule": _(nis2.KIND_DUE[st["kind"]]),
                "state_text": _(STATE_TEXT[st["state"]]),
                "due_text": localtime.stamp_iso(st["due_at"]),
                "submitted_text": localtime.stamp_iso(st["submitted_at"]),
            }
        )
    return out


def _back(case_id: str, kind: str | None = None, **query: str) -> RedirectResponse:
    path = f"/cases/{case_id}/regulatory" + (f"/drafts/{kind}" if kind else "")
    q = "&".join(f"{k}={quote(v)}" for k, v in query.items())
    return RedirectResponse(path + (f"?{q}" if q else ""), status_code=303)


# --- panels on core pages ---------------------------------------------------------------------


async def case_panel(
    request: Request, principal: Principal, case: dict[str, Any]
) -> dict[str, Any] | None:
    runtime = get_runtime(request)
    site_id = runtime.site_ids.get(str(case.get("site") or ""))
    if site_id is None or not await service.enabled(runtime, site_id):
        return None
    view = await service.case_view(runtime, str(case["id"]))
    if case.get("state") in ("draft", "discarded") and not view["significant"]:
        return None  # not an incident: there is nothing to report yet
    return {"case_id": case["id"], "view": view, "stages": _stages(view)}


async def site_panel(request: Request, principal: Principal, site: str) -> dict[str, Any] | None:
    runtime = get_runtime(request)
    site_id = runtime.site_ids[site]
    view = service.site_view(await service.site_setting(runtime, site_id))
    return {
        "site": site,
        "view": view,
        "refs": service.references(view["country"]),
        "is_admin": principal.can("admin", site_id),
        "saved": request.query_params.get("regulatory") == "1",
        "csrf_token": principal.csrf_secret,
        "disclaimer": _(DISCLAIMER),
    }


@router.post("/settings/site/regulatory")
async def site_submit(
    request: Request,
    principal: SiteAdminP,
    revision: Annotated[int, Form(ge=0)],
    site: Annotated[str | None, Form()] = None,
    enabled: Annotated[str, Form(max_length=5)] = "",
) -> Response:
    runtime = get_runtime(request)
    name, site_id = chosen_site(runtime, principal, site)
    ensure_site(principal, site_id, "admin", "site not found")
    try:
        await service.set_site(
            runtime,
            name,
            enable=enabled == "on",
            country="it",
            revision=revision,
            user_id=principal.user_id,
        )
    except service.ComplianceError:
        return RedirectResponse(f"/settings/site?site={quote(name)}#regulatory", status_code=303)
    return RedirectResponse(
        f"/settings/site?site={quote(name)}&regulatory=1#regulatory", status_code=303
    )


# --- the case's page ---------------------------------------------------------------------------


@router.get("/cases/{case_id}/regulatory")
async def case_page(request: Request, principal: ReadP, case_id: str) -> Response:
    runtime = get_runtime(request)
    state = await api.case_state(runtime, principal, case_id)
    if not state["enabled"]:
        raise HTTPException(404, "the regulatory workflow is off for this site")
    ctx = await page_ctx(
        request,
        principal,
        section="cases",
        state=state,
        stages=_stages(state),
        disclaimer=_(DISCLAIMER),
        error=_error(request),
    )
    return render(request, "compliance/case.html", ctx)


@router.post("/cases/{case_id}/regulatory/significance")
async def mark_submit(
    request: Request,
    principal: OperateP,
    case_id: str,
    revision: Annotated[int, Form(ge=0)],
    significant: Annotated[str, Form(max_length=5)] = "",
) -> Response:
    try:
        await api.set_mark(
            get_runtime(request),
            principal,
            case_id,
            api.MarkIn(significant=significant == "yes", revision=revision),
        )
    except HTTPException as exc:
        if exc.status_code == 404:
            raise
        return _back(case_id, error=_code(exc))
    return _back(case_id)


# --- a draft -------------------------------------------------------------------------------------


def _fields(kind: str, values: dict[str, str]) -> list[dict[str, Any]]:
    return [
        {
            "key": f.key,
            "label": _(f.label),
            "hint": _(f.hint),
            "kind": f.kind,
            "limit": f.limit,
            "value": values.get(f.key, ""),
            "choices": [(c, _(nis2.CHOICE_TEXT[c])) for c in nis2.CHOICES],
            "choice_text": _(nis2.CHOICE_TEXT.get(values.get(f.key, "unknown"), "unknown")),
        }
        for f in nis2.FIELDS[kind]
    ]


async def _draft_ctx(
    request: Request, principal: Principal, case_id: str, kind: str
) -> dict[str, Any]:
    runtime = get_runtime(request)
    if kind not in nis2.KINDS:
        raise HTTPException(404, "no such draft")
    state = await api.case_state(runtime, principal, case_id)
    if not state["enabled"]:
        raise HTTPException(404, "the regulatory workflow is off for this site")
    draft = await api.draft_for(runtime, principal, case_id, kind)
    stage = next(st for st in _stages(state) if st["kind"] == kind)
    return {
        "state": state,
        "draft": draft,
        "stage": stage,
        "kind": kind,
        "title": _(nis2.KIND_TITLES[kind]),
        "fields": _fields(kind, draft["fields"]),
        "disclaimer": _(DISCLAIMER),
    }


@router.get("/cases/{case_id}/regulatory/drafts/{kind}")
async def draft_page(request: Request, principal: ReadP, case_id: str, kind: str) -> Response:
    ctx = await page_ctx(
        request,
        principal,
        section="cases",
        error=_error(request),
        saved=request.query_params.get("saved"),
        **await _draft_ctx(request, principal, case_id, kind),
    )
    return render(request, "compliance/draft.html", ctx)


@router.post("/cases/{case_id}/regulatory/drafts/{kind}")
async def draft_submit(request: Request, principal: OperateP, case_id: str, kind: str) -> Response:
    if kind not in nis2.KINDS:
        raise HTTPException(404, "no such draft")
    form = await request.form()
    try:
        revision = int(str(form.get("revision", "0")))
    except ValueError:
        revision = -1
    values = {f.key: str(form.get(f.key, "")) for f in nis2.FIELDS[kind] if f.key in form}
    try:
        await api.save(
            get_runtime(request),
            principal,
            case_id,
            kind,
            api.DraftIn(fields=values, revision=max(revision, 0)),
        )
    except HTTPException as exc:
        if exc.status_code == 404:
            raise
        return _back(case_id, kind, error=_code(exc))
    return _back(case_id, kind, saved="1")


@router.post("/cases/{case_id}/regulatory/drafts/{kind}/submitted")
async def submitted_submit(
    request: Request,
    principal: OperateP,
    case_id: str,
    kind: str,
    at: Annotated[str, Form(max_length=20)] = "",
) -> Response:
    runtime = get_runtime(request)
    when: datetime | None = None
    if at:
        site_id = await api.case_site(runtime, principal, case_id)
        names = {v: k for k, v in runtime.site_ids.items()}
        try:
            local = datetime.fromisoformat(at)
        except ValueError:
            return _back(case_id, kind, error="time")
        zone = localtime.site_zone(runtime, names.get(site_id))
        when = (local if local.tzinfo else local.replace(tzinfo=zone)).astimezone(UTC)
    try:
        await api.submitted(runtime, principal, case_id, kind, api.SubmittedIn(at=when))
    except HTTPException as exc:
        if exc.status_code == 404:
            raise
        return _back(case_id, kind, error=_code(exc))
    return _back(case_id, kind, saved="submitted")


@router.get("/cases/{case_id}/regulatory/drafts/{kind}/print")
async def draft_print(request: Request, principal: ReadP, case_id: str, kind: str) -> Response:
    ctx = await _draft_ctx(request, principal, case_id, kind)
    runtime = get_runtime(request)
    names = {v: k for k, v in runtime.site_ids.items()}
    site_id = await api.case_site(runtime, principal, case_id)
    ctx["brand"] = await branding.for_report(runtime, names.get(site_id, ""))
    ctx["case_id"] = case_id
    return render(request, "compliance/print.html", ctx)


def markdown(ctx: dict[str, Any]) -> str:
    lines = [
        f"# {ctx['title']}",
        "",
        _("Draft prepared in seetact, not submitted. Contains personal data."),
        "",
        f"{ctx['stage']['rule']}. "
        + (
            _("Due at {due}.").format(due=ctx["stage"]["due_text"])
            if ctx["stage"]["due_text"]
            else _("No deadline yet: the case is not marked potentially significant.")
        ),
    ]
    for f in ctx["fields"]:
        value = f["choice_text"] if f["kind"] == "choice" else (f["value"] or _("(not written)"))
        lines += ["", f"## {f['label']}", "", value]
    lines += ["", "---", "", ctx["disclaimer"], ""]
    return "\n".join(lines)


@router.get("/cases/{case_id}/regulatory/drafts/{kind}/markdown")
async def draft_markdown(request: Request, principal: ReadP, case_id: str, kind: str) -> Response:
    ctx = await _draft_ctx(request, principal, case_id, kind)
    return Response(
        markdown(ctx),
        media_type="text/markdown; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{kind}-{case_id[:8]}.md"',
            "Cache-Control": "no-store",
        },
    )
