# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Cases (ADR 0071): the list, the case page and their forms.

Viewing needs ``read``; every form needs ``operate`` on the case's site and a CSRF
token. The forms call ``cases_api``, so pages and API apply the same rules.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated, Any
from urllib.parse import quote

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse, Response

from teufelsberg import (
    actions,
    actions_api,
    autonomy,
    case_report,
    case_report_api,
    cases,
    cases_api,
    modules,
    verification,
)
from teufelsberg.auth.scopes import Principal, require_scope
from teufelsberg.executions import switch_on
from teufelsberg.i18n import N_, _, ngettext
from teufelsberg.runtime import get_runtime
from teufelsberg.web import case_steps, report_form, views
from teufelsberg.web.sources import page_ctx
from teufelsberg.web.templating import render

router = APIRouter()
ReadP = Annotated[Principal, Depends(require_scope("read"))]
OperateP = Annotated[Principal, Depends(require_scope("operate"))]

TASK_KINDS = {
    "triage": N_("Triage"),
    "investigation": N_("Investigation"),
    "response": N_("Proposed actions"),
    "verify": N_("Verification summary"),
    "reporting": N_("Report draft"),
}
PROPOSAL_STATES = {
    "proposed": N_("waiting for a decision"),
    "approved": N_("approved"),
    "done": N_("carried out by hand"),
    "rejected": N_("rejected"),
    "expired": N_("expired"),
    "refused": N_("refused by seetact"),
    "withdrawn": N_("withdrawn: the case ended"),
}
# the second key of a proposal (ADR 0072, point 6), as code computed it
SECOND_KEY = {
    "agrees": N_("second opinion agrees"),
    "differs": N_("second opinion proposed otherwise"),
    "unavailable": N_("no second opinion"),
}


def duration_text(seconds: int) -> str:
    """How long an action lasts, in words: "4 hours", "1 day"."""
    if seconds % 86400 == 0:
        days = seconds // 86400
        return ngettext("{n} day", "{n} days", days).format(n=days)
    if seconds % 3600 == 0:
        hours = seconds // 3600
        return ngettext("{n} hour", "{n} hours", hours).format(n=hours)
    minutes = max(1, seconds // 60)
    return ngettext("{n} minute", "{n} minutes", minutes).format(n=minutes)


# is the problem still there (ADR 0071, point 5)
VERDICTS = {
    "still_present": N_("still there"),
    "fixed": N_("no longer seen"),
    "cannot_confirm": N_("cannot be confirmed"),
}
VERIFICATION_KINDS = {
    "action": N_("after the action"),
    "fix": N_("after the declared fix"),
    "scheduled": N_("a look later"),
}


def verification_rows(rows: list[dict[str, Any]], now: datetime) -> list[dict[str, Any]]:
    for v in rows:
        c = v["checks"]
        v["kind_label"] = _(VERIFICATION_KINDS.get(v["kind"], v["kind"]))
        v["verdict_label"] = _(VERDICTS[v["verdict"]]) if v["verdict"] in VERDICTS else None
        v["fix_label"] = (
            _(verification.FIX_KINDS[v["fix_kind"]])
            if v["fix_kind"] in verification.FIX_KINDS
            else None
        )
        v["due_text"] = _clock(v["due_at"], now)
        v["done_text"] = _clock(v["done_at"], now)
        lines = []
        if v["state"] == "done":
            t, n = c.get("target") or {}, c.get("neighbours") or {}
            lines.append(
                _("The target: {active} events not blocked, {blocked} blocked.").format(
                    active=t.get("active", 0), blocked=t.get("blocked", 0)
                )
            )
            if n.get("addresses"):
                lines.append(
                    _(
                        "Its neighbours: {count} other addresses of the same network, "
                        "{active} events not blocked."
                    ).format(count=n.get("addresses", 0), active=n.get("active", 0))
                )
            if c.get("rules"):
                lines.append(
                    _("Rules that fired again: {rules}.").format(rules=", ".join(c["rules"]))
                )
            if not c.get("sources_alive"):
                lines.append(_("A source was silent or stale in the window: quiet proves nothing."))
        v["lines"] = lines
    return rows


# what became of an approved action (ADR 0072, point 5)
EXECUTION_STATES = {
    "queued": N_("about to run"),
    "held": N_("held"),
    "executing": N_("running"),
    "succeeded": N_("in place"),
    "failed": N_("failed: it did not happen"),
    "reverting": N_("being undone"),
    "reverted": N_("undone"),
    "undo_failed": N_("undo failed: undo it by hand on the system"),
    "expired": N_("not run: held past its time"),
}
EXECUTION_REASONS = {
    "switch_off": N_("The kill switch is off: nothing new runs until it is turned on."),
    "site_cap": N_("The limit of actions an hour for this site was reached."),
    "action_cap": N_("The limit of this action an hour was reached."),
    "actuator_unavailable": N_("The actuator is off, removed or missing its credential."),
    "target_gone": N_("The target is no longer known to seetact."),
    "timeout": N_("The system did not answer in time."),
    "too_many_attempts": N_("It was interrupted too many times."),
    **{k: v for k, v in actions.REASONS.items()},
}
TASK_STATES = {
    "queued": N_("waiting"),
    "done": N_("done"),
    "failed": N_("failed"),
    "skipped": N_("did not run"),
}

ERRORS = {
    "state": lambda: _(
        "That change is not possible for a case in this state, or the episode is already "
        "in another case that is not closed."
    ),
    "form": lambda: _("Check the form: a required field is empty or too long."),
    "undo": lambda: _("The action could not be undone: it is not in place, or the system refused."),
}


def _error_code(exc: HTTPException) -> str:
    return "state" if exc.status_code == 409 else "form"


def _back(case_id: str, error: str | None = None, step: str | None = None) -> Response:
    query = [f"{k}={v}" for k, v in (("step", step), ("error", error)) if v]
    url = f"/cases/{quote(case_id)}" + (f"?{'&'.join(query)}" if query else "")
    return RedirectResponse(url, status_code=303)


def outcome_label(outcome: str | None) -> str | None:
    """How a case ended, in words; None when it is not over, or ended before the list."""
    return _(cases.OUTCOMES[outcome]) if outcome in cases.OUTCOMES else None


def _clock(value: str | None, now: datetime) -> str | None:
    return views.clock(datetime.fromisoformat(value), now) if value else None


@router.get("/cases")
async def cases_page(request: Request, principal: ReadP) -> Response:
    runtime = get_runtime(request)
    now = datetime.now(UTC)
    items = await cases_api.list_cases(runtime, principal)
    for c in items:
        c["state_label"] = _(cases.STATE_LABELS[c["state"]])
        c["outcome_label"] = outcome_label(c["outcome"])
        c["updated_text"] = _clock(c["updated_at"], now)
    active = [c for c in items if c["state"] in cases.ACTIVE]
    ctx = await page_ctx(
        request,
        principal,
        section="cases",
        active=active,
        done=[c for c in items if c["state"] not in cases.ACTIVE],
        drafts=sum(1 for c in active if c["state"] == "draft"),
        multi_site=len(runtime.site_ids) > 1,
    )
    return render(request, "cases.html", ctx)


@router.get("/cases/{case_id}")
async def case_page(request: Request, principal: ReadP, case_id: str) -> Response:
    runtime = get_runtime(request)
    now = datetime.now(UTC)
    case = await cases_api.case_detail(runtime, principal, case_id)
    case["state_label"] = _(cases.STATE_LABELS[case["state"]])
    case["outcome_label"] = outcome_label(case["outcome"])
    case["outcomes"] = {
        state: [(o, _(cases.OUTCOMES[o]), _(case_steps.OUTCOME_HELP[o])) for o in allowed]
        for state, allowed in cases.OUTCOMES_OF.items()
    }
    for key in ("created_at", "became_aware_at", "contained_at", "closed_at", "updated_at"):
        case[key + "_text"] = _clock(case[key], now)
    for e in case["episodes"]:
        e["received_text"] = _clock(e["received_at"], now)
    # the most severe first: it decides
    case["episodes"].sort(key=lambda e: -(e["severity"] or 0))
    verification_rows(case["verifications"], now)
    case["fix_kinds"] = [(k, _(v)) for k, v in verification.FIX_KINDS.items()]
    case["can_close"] = any(v["verdict"] == "fixed" for v in case["verifications"][:1]) and case[
        "state"
    ] in ("open", "contained")
    for pr in case["proposals"]:
        spec = actions.CATALOGUE.get(pr["action"])
        pr["label"] = _(spec.label) if spec else pr["action"]
        pr["refused_text"] = (
            _(actions.REASONS[pr["refused"]]) if pr["refused"] in actions.REASONS else None
        )
        pr["created_text"] = _clock(pr["created_at"], now)
        pr["decided_text"] = _clock(pr["decided_at"], now)
        pr["expires_text"] = _clock(pr["expires_at"], now)
        pr["state_label"] = _(PROPOSAL_STATES.get(pr["state"], pr["state"]))
        pr["second_key_text"] = (
            _(SECOND_KEY[pr["second_key"]]) if pr["second_key"] in SECOND_KEY else None
        )
        # no system carries it out: a person does, and says so
        pr["by_hand"] = spec is not None and spec.family != "internal" and not pr["durations_s"]
        pr["durations"] = [(d, duration_text(d)) for d in pr["durations_s"]]
        if pr["autonomy"] == "held" or pr["autonomy"] == "observed":
            why = pr["autonomy_reason"]
            pr["autonomy_text"] = _(autonomy.REASONS[why]) if why in autonomy.REASONS else None
        pr["auto_text"] = _clock(pr["auto_at"], now) if pr["auto_at"] else None
        ex = pr["execution"]
        if ex is not None:
            ex["state_label"] = _(EXECUTION_STATES.get(ex["state"], ex["state"]))
            ex["reason_text"] = (
                _(EXECUTION_REASONS[ex["reason"]])
                if ex["reason"] in (EXECUTION_REASONS)
                else ex["reason"]
            )
            ex["undo_text"] = _clock(ex["undo_at"], now)
            ex["reverted_text"] = _clock(ex["reverted_at"], now)
            ex["duration_text"] = duration_text(ex["duration_s"])
    report = await case_report_api.sections_for(runtime, principal, case_id)
    report["sections_view"] = report_form.sections_view(report)
    report["max"] = case_report.SECTION_MAX
    report["written"] = any(x["text"] for x in report["sections_view"])
    case["expected_choices"] = [(k, _(v)) for k, v in case_steps.EXPECTED_LABELS.items()]
    case["assessed_text"] = _clock((case["assessed"] or {}).get("at"), now)
    coordinator = runtime.coordinator
    tasks = await coordinator.tasks(case_id) if coordinator else []
    for t in tasks:
        t["created_text"] = views.clock(t["created_at"], now)
        t["kind_label"] = _(TASK_KINDS.get(t["kind"], t["kind"]))
        t["state_label"] = _(TASK_STATES.get(t["state"], t["state"]))
    held = await coordinator.held(case_id) if coordinator else None
    error = request.query_params.get("error")
    ctx = await page_ctx(
        request,
        principal,
        section="cases",
        case=case,
        report=report,
        saved=request.query_params.get("saved"),
        steps=case_steps.steps(case, lambda at: _clock(at, now), request.query_params.get("step")),
        history=case_steps.history(case, lambda at: _clock(at, now)),
        me_manager=case["managed_by_me"],
        error=(
            ERRORS[error]()
            if error in ERRORS
            else _(report_form.ERRORS[error])
            if error in report_form.ERRORS
            else None
        ),
        tasks=tasks,
        held={
            "no_model": _(
                "No AI model is set up, so no role works on this case. Settings, AI adds "
                "one; the case is useful without it."
            ),
            "hourly_limit": _(
                "The AI roles have done as much on this case as an hour allows; they "
                "continue within the hour."
            ),
        }.get(held or ""),
        multi_site=len(runtime.site_ids) > 1,
        actions_on=await switch_on(runtime),
        panels=await modules.case_panels(runtime.modules, request, principal, case),
    )
    return render(request, "case.html", ctx)


@router.post("/cases")
async def open_case(
    request: Request,
    principal: OperateP,
    title: Annotated[str, Form(max_length=cases.MAX_TITLE)],
    event_id: Annotated[str | None, Form(max_length=64)] = None,
    site: Annotated[str | None, Form(max_length=100)] = None,
    question: Annotated[str | None, Form(max_length=cases.MAX_QUESTION)] = None,
) -> Response:
    """Start a case, from an episode's page (``event_id``) or from the list: a draft, which
    the first step turns into an incident or ends (ADR 0075)."""
    body = cases_api.NewCase(
        site=site or None,
        title=title,
        question=question or None,
        state="draft",
        episode=event_id or None,
    )
    try:
        made = await cases_api.open_case(get_runtime(request), principal, body)
    except HTTPException as exc:
        if exc.status_code == 404:
            raise
        back = f"/episodes/{quote(event_id)}" if event_id else "/cases"
        return RedirectResponse(f"{back}?case_error={_error_code(exc)}", status_code=303)
    return _back(made["id"])


@router.post("/cases/{case_id}/state")
async def change_state(
    request: Request,
    principal: OperateP,
    case_id: str,
    state: Annotated[str, Form(max_length=16)],
    outcome: Annotated[str | None, Form(max_length=24)] = None,
    reason: Annotated[str | None, Form(max_length=cases.MAX_REASON)] = None,
    nothing_to_contain: Annotated[str, Form(max_length=5)] = "",
) -> Response:
    if state == "closed":
        # the report is in the same form: its words are kept whatever becomes of the rest
        unsaved = await report_form.save(
            get_runtime(request), principal, case_id, await request.form()
        )
        if unsaved:
            return _back(case_id, unsaved, "close")
    step = "close" if state == "closed" else None
    ends = state in cases.ENDED_STATES  # one form holds both answers of the first step
    try:
        body = cases_api.StateChange.model_validate(
            {
                "state": state,
                "outcome": (outcome or None) if ends else None,
                "reason": (reason or None) if ends else None,
                "nothing_to_contain": nothing_to_contain == "yes",
            }
        )
    except ValueError:
        return _back(case_id, "form", step)
    try:
        await cases_api.set_state(get_runtime(request), principal, case_id, body)
    except HTTPException as exc:
        if exc.status_code in (403, 404):
            raise
        return _back(case_id, _error_code(exc), step)
    return _back(case_id)


@router.post("/cases/{case_id}/proposals/{proposal_id}/decide")
async def decide(
    request: Request,
    principal: OperateP,
    case_id: str,
    proposal_id: str,
    decision: Annotated[str, Form(max_length=8)],
    reason: Annotated[str | None, Form(max_length=cases.MAX_REASON)] = None,
    duration_s: Annotated[int | None, Form(ge=3600, le=30 * 86400)] = None,
) -> Response:
    """Approve or reject an action the AI proposed. With an enabled actuator an approval
    runs it, for the duration chosen; otherwise it is recorded and nothing runs."""
    try:
        body = cases_api.Decision.model_validate(
            {
                "decision": decision,
                "reason": reason or None,
                "duration_hours": duration_s // 3600 if duration_s else None,
            }
        )
    except ValueError:
        return _back(case_id, "form")
    client = request.client.host if request.client else None
    try:
        await cases_api.decide(get_runtime(request), principal, proposal_id, body, client)
    except HTTPException as exc:
        if exc.status_code in (403, 404):
            raise
        return _back(case_id, _error_code(exc))
    return _back(case_id)


@router.post("/cases/{case_id}/executions/{execution_id}/undo")
async def undo(request: Request, principal: OperateP, case_id: str, execution_id: str) -> Response:
    """Undo an action now, before its time ends."""
    try:
        await actions_api.undo_execution(get_runtime(request), principal, execution_id)
    except HTTPException as exc:
        if exc.status_code in (403, 404):
            raise
        return _back(case_id, "undo")
    return _back(case_id)


@router.post("/cases/{case_id}/manager")
async def change_manager(
    request: Request,
    principal: OperateP,
    case_id: str,
    manager: Annotated[str, Form(max_length=8)],
) -> Response:
    """Take the case, or leave it without a manager."""
    body = cases_api.CaseUpdate(manager="me" if manager == "me" else "nobody")
    await cases_api.update_case(get_runtime(request), principal, case_id, body)
    return _back(case_id)


@router.post("/cases/{case_id}/expected")
async def expected(
    request: Request,
    principal: OperateP,
    case_id: str,
    expected: Annotated[str, Form(max_length=8)],
) -> Response:
    """Did you expect this activity: what only a person knows."""
    try:
        body = cases_api.CaseUpdate.model_validate({"expected": expected})
    except ValueError:
        return _back(case_id, "form")
    try:
        await cases_api.update_case(get_runtime(request), principal, case_id, body)
    except HTTPException as exc:
        if exc.status_code in (403, 404):
            raise
        return _back(case_id, _error_code(exc))
    return _back(case_id)


@router.post("/cases/{case_id}/look")
async def look(
    request: Request,
    principal: OperateP,
    case_id: str,
    window_hours: Annotated[int, Form(ge=1, le=168)] = 4,
) -> Response:
    """Look again later whether it is still there."""
    try:
        body = verification.LookIn.model_validate({"window_hours": window_hours})
    except ValueError:
        return _back(case_id, "form")
    try:
        await cases_api.look_again(get_runtime(request), principal, case_id, body)
    except HTTPException as exc:
        if exc.status_code in (403, 404):
            raise
        return _back(case_id, _error_code(exc))
    return _back(case_id)


@router.post("/cases/{case_id}/notes")
async def add_note(
    request: Request,
    principal: OperateP,
    case_id: str,
    text: Annotated[str, Form(max_length=cases.MAX_NOTE)],
) -> Response:
    try:
        await cases_api.note(get_runtime(request), principal, case_id, text)
    except HTTPException as exc:
        if exc.status_code in (403, 404):
            raise
        return _back(case_id, _error_code(exc))
    return _back(case_id)


@router.post("/cases/{case_id}/fix")
async def declare_fix(
    request: Request,
    principal: OperateP,
    case_id: str,
    kind: Annotated[str, Form(max_length=24)],
    window_hours: Annotated[int, Form(ge=1, le=168)] = 24,
    note: Annotated[str | None, Form(max_length=cases.MAX_NOTE)] = None,
) -> Response:
    """Say what was fixed: seetact looks again after the window whether it stopped."""
    try:
        body = verification.FixIn.model_validate(
            {"kind": kind, "window_hours": window_hours, "note": note or None}
        )
    except ValueError:
        return _back(case_id, "form")
    try:
        await cases_api.declare_fix(get_runtime(request), principal, case_id, body)
    except HTTPException as exc:
        if exc.status_code in (403, 404):
            raise
        return _back(case_id, _error_code(exc))
    return _back(case_id)


@router.post("/cases/{case_id}/episodes")
async def add_episode(
    request: Request,
    principal: OperateP,
    case_id: str,
    event_id: Annotated[str, Form(max_length=64)],
) -> Response:
    """Add an episode, from its page, to a case that is not closed."""
    try:
        await cases_api.add_episode(get_runtime(request), principal, case_id, event_id)
    except HTTPException as exc:
        if exc.status_code in (403, 404):
            raise
        return RedirectResponse(
            f"/episodes/{quote(event_id)}?case_error={_error_code(exc)}", status_code=303
        )
    return _back(case_id)


@router.post("/cases/{case_id}/episodes/{event_id}/remove")
async def remove_episode(
    request: Request, principal: OperateP, case_id: str, event_id: str
) -> Response:
    runtime = get_runtime(request)

    async def do(s: Any, case: Any) -> None:
        await cases.remove_episode(runtime, s, case, cases.Actor(principal.user_id), event_id)

    try:
        await cases_api._change(runtime, principal, case_id, do)
    except HTTPException as exc:
        if exc.status_code in (403, 404):
            raise
        return _back(case_id, _error_code(exc))
    return _back(case_id)
