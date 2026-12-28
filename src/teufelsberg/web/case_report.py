# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The report of a case (ADR 0008, 0071): its page, the forms, the printable page and
the Markdown file.

Reading needs ``read``; the forms need ``operate`` on the case's site and a CSRF token.
The forms call ``case_report_api``, so pages and API apply the same rules. The printable
page is made for paper, like the period report (ADR 0044): the browser makes the PDF.
"""

from __future__ import annotations

from typing import Annotated, Any
from urllib.parse import quote

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse, Response

from teufelsberg import actions, branding, case_report, case_report_api, cases
from teufelsberg.auth.scopes import Principal, require_scope
from teufelsberg.i18n import N_, _, ngettext
from teufelsberg.runtime import get_runtime
from teufelsberg.web import localtime, report_form
from teufelsberg.web.cases import (
    PROPOSAL_STATES,
    VERDICTS,
    VERIFICATION_KINDS,
    duration_text,
)
from teufelsberg.web.episodes import confidence_label, hypothesis_label
from teufelsberg.web.sources import page_ctx
from teufelsberg.web.templating import render

router = APIRouter()
ReadP = Annotated[Principal, Depends(require_scope("read"))]
OperateP = Annotated[Principal, Depends(require_scope("operate"))]

ERRORS = {
    **report_form.ERRORS,
    "form": N_("Check the form: the report was changed meanwhile, or a field is wrong."),
}


# why the episodes of a campaign are tied, without the values
TIED = {
    "person": N_("what a person said"),
    "address": N_("the same address, which came back"),
    "decoy": N_("the same decoy credential"),
    "cve": N_("the same vulnerability on the same machine"),
    "account": N_("the same account"),
    "network": N_("the same network"),
    "organisation": N_("the same organisation"),
    "techniques": N_("techniques in common"),
    "machine": N_("the same machine, which few others reach"),
    "together": N_("a start within seconds of each other"),
}


def _stamp(value: str | None) -> str:
    """A time as a report says it: date, time and zone (``web.localtime``)."""
    return localtime.stamp_iso(value)


def timeline(facts: dict[str, Any]) -> list[dict[str, str]]:
    """What happened when, oldest first, in sentences: built from the facts only."""
    items: list[tuple[str, str, str]] = []  # (at, sentence, who)
    case = facts["case"]

    def add(at: str | None, sentence: str, who: str | None = None) -> None:
        if at:
            items.append((at, sentence, who or ""))

    add(case["created_at"], _("The case was opened."), case["created_by"] or _("seetact"))
    add(case["became_aware_at"], _("The organisation became aware of it."))
    for ch in facts["level_changes"]:
        add(
            ch["at"],
            _("The level changed from {before} to {after}.").format(
                before=ch["from"] if ch["from"] is not None else "-", after=ch["to"]
            ),
            _("seetact"),
        )
    for ep in facts["episodes"]:
        if ep.get("kept"):
            add(
                ep["first_at"],
                _("Activity began from {actor}.").format(
                    actor=ep["actor"] or _("an unknown actor")
                ),
            )
    for p in facts["proposals"]:
        label = (
            _(actions.CATALOGUE[p["action"]].label)
            if p["action"] in actions.CATALOGUE
            else p["action"]
        )
        add(
            p["created_at"],
            _("Proposed: {action} on {target}.").format(action=label, target=p["target"] or "-"),
            _("AI role response"),
        )
        if p["decided_at"]:
            state = _(PROPOSAL_STATES.get(p["state"], p["state"]))
            add(
                p["decided_at"],
                _("{action}: {state}.").format(action=label, state=state),
                p["decided_by"],
            )
        ex = p["execution"]
        if ex and ex["started_at"]:
            add(
                ex["started_at"],
                (
                    _("{action} ran in dry run: nothing was changed.")
                    if ex["dry_run"]
                    else _("{action} ran, for {duration}.")
                ).format(action=label, duration=duration_text(ex["duration_s"] or 0)),
                _("seetact"),
            )
        if ex and ex["reverted_at"]:
            add(ex["reverted_at"], _("{action} was undone.").format(action=label))
    for v in facts["verifications"]:
        if v["done_at"] and v["verdict"]:
            add(
                v["done_at"],
                _("Looked again {when}: {verdict}.").format(
                    when=_(VERIFICATION_KINDS.get(v["kind"], v["kind"])),
                    verdict=_(VERDICTS.get(v["verdict"], v["verdict"])),
                ),
                _("seetact"),
            )
    add(
        case["contained_at"],
        _("There was nothing to contain.")
        if case.get("containment") == cases.NOTHING
        else _("The case was marked contained."),
    )
    # facts kept with an older final report have no outcome
    ended = case.get("outcome")
    add(
        case["closed_at"],
        _("The case was closed: {outcome}.").format(outcome=_(cases.OUTCOMES[ended]))
        if ended in cases.OUTCOMES
        else _("The case was closed."),
    )
    items.sort(key=lambda x: x[0])
    return [{"at": _stamp(at), "what": what, "who": who} for at, what, who in items]


def _campaign_line(c: dict[str, Any]) -> str:
    """The story episodes of the case belong to (ADR 0077), which may be larger."""
    text = _("{n} of these episodes belong to a campaign of {total}").format(
        n=len(c["in_case"]), total=c["episodes"]
    )
    text += ", " + ngettext("from {n} address", "from {n} addresses", c["addresses"]).format(
        n=c["addresses"]
    )
    text += ", " + _("{first} to {last}").format(
        first=_stamp(c["first_at"]), last=_stamp(c["last_at"])
    )
    why = [_(TIED[k]) for k in c["tied_by"] if k in TIED]
    return text + (". " + _("Tied by: {why}.").format(why=", ".join(why)) if why else ".")


def _view(report: dict[str, Any]) -> dict[str, Any]:
    facts = report["facts"]
    for ep in facts["episodes"]:
        ep["first_text"] = _stamp(ep.get("first_at"))
        ep["last_text"] = _stamp(ep.get("last_at"))
    # a report made final before campaigns were part of the facts has none
    facts["campaign_lines"] = [_campaign_line(c) for c in facts.get("campaigns") or []]
    for r in facts["ai_readings"]:
        r["hypothesis_text"] = hypothesis_label(r["hypothesis"] or "")
        r["confidence_text"] = confidence_label(r["confidence"] or "")
        r["role_text"] = _("Triage") if r["role"] == "triage" else _("Investigation")
    for n in facts["notes"]:
        n["at_text"] = _stamp(n["at"])
    return {
        **report,
        "case": facts["case"],
        "state_label": _(cases.STATE_LABELS.get(facts["case"]["state"], facts["case"]["state"])),
        "timeline": timeline(facts),
        "sections_view": report_form.sections_view(report),
        "assembled_text": _stamp(facts.get("assembled_at")),
        "finalised_text": _stamp(report["finalised_at"]),
        "max": case_report.SECTION_MAX,
    }


@router.get("/cases/{case_id}/report")
async def report_page(request: Request, principal: ReadP, case_id: str) -> Response:
    runtime = get_runtime(request)
    report = _view(await case_report_api.report_for(runtime, principal, case_id))
    error = request.query_params.get("error")
    ctx = await page_ctx(
        request,
        principal,
        section="cases",
        report=report,
        error=_(ERRORS[error]) if error in ERRORS else None,
        saved=request.query_params.get("saved"),
    )
    return render(request, "case_report.html", ctx)


@router.get("/cases/{case_id}/report/print")
async def report_print(request: Request, principal: ReadP, case_id: str) -> Response:
    runtime = get_runtime(request)
    report = _view(await case_report_api.report_for(runtime, principal, case_id))
    brand = await branding.for_report(runtime, report["case"]["site"])
    return render(request, "case_report_print.html", {"report": report, "brand": brand})


def markdown(report: dict[str, Any]) -> str:
    """The report as a Markdown file a person can send or keep."""
    case = report["case"]
    lines: list[str] = []
    brand = report.get("brand")
    if brand and brand["organisation"]:  # the name only: a Markdown file carries no logo
        lines += [f"**{brand['organisation']}**", ""]
    lines += [f"# {case['title']}", ""]
    lines.append(
        _("Case report, {state}. Site {site}.").format(
            state=_("final") if report["state"] == "final" else _("draft"),
            site=case["site"],
        )
    )
    lines.append(_("It holds personal data: share it only with who needs it."))
    if case["question"]:
        lines += ["", f"> {case['question']}"]
    for s in report["sections_view"]:
        title = s["title"] + (f" ({_('AI-generated, may be wrong')})" if s["ai"] else "")
        lines += ["", f"## {title}", "", s["text"] or _("(not written)")]
    lines += ["", f"## {_('Timeline')}", ""]
    lines += [
        f"- {t['at']} — {t['what']}" + (f" ({t['who']})" if t["who"] else "")
        for t in report["timeline"]
    ]
    lines += ["", f"## {_('Episodes')}", ""]
    for ep in report["facts"]["episodes"]:
        if not ep.get("kept"):
            lines.append(_("- An episode whose events are no longer kept."))
            continue
        lines.append(
            _("- {actor}: {n} events, {first} to {last}; types: {types}.").format(
                actor=ep["actor"] or "-",
                n=ep["events"],
                first=ep["first_text"],
                last=ep["last_text"],
                types=", ".join(ep["types"]),
            )
        )
    if report["facts"]["campaign_lines"]:
        lines += ["", *report["facts"]["campaign_lines"]]
    readings = report["facts"]["ai_readings"]
    if readings:
        lines += ["", f"## {_('AI readings (AI-generated, may be wrong)')}", ""]
        lines += [
            f"- {r['role_text']}: {r['hypothesis_text']} ({r['confidence_text']}), {r['model']}"
            for r in readings
        ]
    notes = report["facts"]["notes"]
    if notes:
        lines += ["", f"## {_('Notes')}", ""]
        lines += [f"- {n['at_text']} {n['author'] or ''}: {n['text']}" for n in notes]
    lines += ["", _("Facts assembled by seetact at {at}.").format(at=report["assembled_text"])]
    return "\n".join(lines) + "\n"


@router.get("/cases/{case_id}/report.md")
async def report_markdown(request: Request, principal: ReadP, case_id: str) -> Response:
    runtime = get_runtime(request)
    report = _view(await case_report_api.report_for(runtime, principal, case_id))
    report["brand"] = await branding.for_report(runtime, report["case"]["site"])
    return Response(
        markdown(report),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="case-report-{case_id[:8]}.md"'},
    )


def _back(case_id: str, to: str = "", **params: str) -> RedirectResponse:
    """To the report's page, or to the case's *Close* step when the form was there."""
    if to == "case":
        params = {"step": "close", **params}
    query = "&".join(f"{k}={quote(v)}" for k, v in params.items())
    url = f"/cases/{quote(case_id)}" + ("" if to == "case" else "/report")
    return RedirectResponse(
        url + (f"?{query}" if query else "") + ("#close" if to == "case" else ""), status_code=303
    )


def _code(exc: HTTPException) -> str:
    if exc.status_code == 409:
        return "final" if "final" in str(exc.detail) else "form"
    return "form"


@router.get("/cases/{case_id}/report/status")
async def draft_status(request: Request, principal: ReadP, case_id: str) -> Response:
    """Whether the model is still writing the draft: asked by the *Close* step, which
    never replaces what a person is typing."""
    report = await case_report_api.sections_for(get_runtime(request), principal, case_id)
    return render(request, "_case_report_status.html", {"report": report, "asked": True})


@router.post("/cases/{case_id}/report")
async def save(request: Request, principal: OperateP, case_id: str) -> Response:
    form = await request.form()
    to = str(form.get("back") or "")
    error = await report_form.save(get_runtime(request), principal, case_id, form)
    return _back(case_id, to, error=error) if error else _back(case_id, to, saved="1")


@router.post("/cases/{case_id}/report/finalise")
async def finalise(
    request: Request, principal: OperateP, case_id: str, revision: Annotated[int, Form(ge=0)]
) -> Response:
    try:
        await case_report_api.finalise_report(get_runtime(request), principal, case_id, revision)
    except HTTPException as exc:
        if exc.status_code == 404:
            raise
        return _back(case_id, error=_code(exc))
    return _back(case_id, saved="final")


@router.post("/cases/{case_id}/report/draft")
async def draft(request: Request, principal: OperateP, case_id: str) -> Response:
    """Save what the person wrote, then ask the model for the sections left empty."""
    runtime = get_runtime(request)
    form = await request.form()
    to = str(form.get("back") or "")
    error = await report_form.save(runtime, principal, case_id, form)
    if error:
        return _back(case_id, to, error=error)
    try:
        await case_report_api.draft_report(runtime, principal, case_id)
    except HTTPException as exc:
        if exc.status_code in (403, 404):
            raise
        return _back(case_id, to, error="draft")
    return _back(case_id, to, saved="drafting")


@router.post("/cases/{case_id}/report/reopen")
async def reopen(
    request: Request, principal: OperateP, case_id: str, revision: Annotated[int, Form(ge=0)]
) -> Response:
    try:
        await case_report_api.reopen_report(get_runtime(request), principal, case_id, revision)
    except HTTPException as exc:
        if exc.status_code == 404:
            raise
        return _back(case_id, error=_code(exc))
    return _back(case_id, saved="reopened")
