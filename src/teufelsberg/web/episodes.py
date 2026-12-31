# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The episode page (ADR 0037, 0047; docs/design/ui-ia.md): its events, and the AI triage.

An episode is named by any of its events. A triage is shown as what it is, a
recommendation by a model that may be wrong: escaped text, the model, where inference
ran, what it cost. The aliases it used are resolved again from the events it read,
while they are kept; the input as sent is never shown here.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse, Response
from sqlalchemy import select

from teufelsberg import assessment_api, cases
from teufelsberg.ai import checks as ai_checks
from teufelsberg.ai.allowed import REASON as ALLOWED_REASON
from teufelsberg.ai.allowed import allowed_for, places_text
from teufelsberg.ai.episode_input import build_input
from teufelsberg.ai.episode_source import Episode, episode_head, load_episode
from teufelsberg.ai.investigation import InvestigationJob, report_warnings
from teufelsberg.ai.presets import LOCATION_LABELS
from teufelsberg.ai.triage import HARMLESS, TriageJob
from teufelsberg.ai.triage import warnings as answer_warnings
from teufelsberg.auth.scopes import Principal, require_scope
from teufelsberg.auth.sites import ensure_site
from teufelsberg.campaign_book import places_of
from teufelsberg.db.models import AiCheck, AiTriage, Case
from teufelsberg.episodes import group, happened, happened_at
from teufelsberg.i18n import _, ngettext
from teufelsberg.machines import machines_of, mark
from teufelsberg.network_context import organisation_of, proxy_of, scanner_of
from teufelsberg.plain import plain_type, plain_types
from teufelsberg.reach import is_request
from teufelsberg.runtime import Runtime, get_runtime
from teufelsberg.triage_api import investigations_of, public, triages_of
from teufelsberg.web import assessment as assessment_words
from teufelsberg.web import views
from teufelsberg.web.ai import location_check_label, test_error_label
from teufelsberg.web.routes import _badge, _ctx, _with_guide, when
from teufelsberg.web.templating import render

router = APIRouter()
ReadP = Annotated[Principal, Depends(require_scope("read"))]
AdminP = Annotated[Principal, Depends(require_scope("admin"))]
OperateP = Annotated[Principal, Depends(require_scope("operate"))]
REFRESH_S = 10
_CASE_ID = re.compile(r"[0-9A-Za-z-]{1,36}")


def hypothesis_label(value: str) -> str:
    return {
        "benign_scan": _("a harmless scan"),
        "ordinary_traffic": _("ordinary traffic"),
        "misconfiguration": _("a misconfiguration"),
        "test_or_admin": _("a test or an administrator at work"),
        "intrusion_attempt": _("an intrusion attempt"),
        "intrusion_likely": _("a likely intrusion"),
        "unknown": _("not possible to tell"),
    }.get(value, value)


def action_label(value: str) -> str:
    """What the model would propose, as the page says it (nothing is done with it)."""
    return {
        "none": _("none needed"),
        "block_address": _("block the address"),
        "isolate_host": _("isolate the host"),
        "disable_account": _("disable the account"),
        "reset_credentials": _("reset the credentials"),
        "patch_or_update": _("patch or update"),
        "collect_more_data": _("collect more data"),
    }.get(value, value)


def confidence_label(value: str) -> str:
    return {"low": _("low"), "medium": _("medium"), "high": _("high")}.get(value, value)


def reason_label(code: str | None, detail: dict[str, Any] | None = None) -> str:
    if code == ALLOWED_REASON:
        return _(
            "Not run: this site allows AI inference only in: {places}. No model of this "
            "role runs there; nothing was sent."
        ).format(places=places_text((detail or {}).get("allowed") or ()))
    text = _reason_label(code)
    if code == "unknown_reference" and detail:
        text = f"{text} {wrong_references_label(detail)}"
    return text


def wrong_references_label(detail: dict[str, Any]) -> str:
    """Which references a discarded answer cited, and which the episode has: aliases
    only, the rest counted."""
    cited = ", ".join(str(x) for x in detail.get("cited") or [])
    other = int(detail.get("other") or 0)
    known = ", ".join(str(x) for x in detail.get("known") or []) or "-"
    if cited and other:
        said = ngettext(
            "It cited {cited} and {n} other reference; the episode has {known}.",
            "It cited {cited} and {n} other references; the episode has {known}.",
            other,
        )
    elif cited:
        said = _("It cited {cited}; the episode has {known}.")
    else:
        said = ngettext(
            "It cited {n} reference that is not an alias; the episode has {known}.",
            "It cited {n} references that are not aliases; the episode has {known}.",
            other,
        )
    return said.format(cited=cited, n=other, known=known)


def warning_label(code: str, detail: dict[str, Any] | None = None) -> str:
    if code == "evidence_refused":
        text = _("Part of the evidence rested on something that does not exist: it was left out.")
        return f"{text} {wrong_references_label(detail)}" if detail else text
    return {
        "inconsistent": _(
            "The summary does not match the hypothesis: it describes as targeted what it "
            "classifies as harmless. Weigh it against what seetact shows."
        ),
        "unknown_cve": _(
            "The answer names a CVE that is not in the episode: seetact did not give it."
        ),
        "timeline_unanchored": _(
            "A line of the timeline cites no event and gives no range: read its dates with care."
        ),
        "network_claim": _(
            "The answer says other addresses share this address's network, but seetact "
            "found none of its network: they may be of any network."
        ),
        "cve_alluded": _(
            "The answer mentions CVEs, but the episode names none: seetact did not give one."
        ),
    }.get(code, code)


def _reason_label(code: str | None) -> str:
    return (
        {
            "no_model": _("No model serves the triage role: choose one in Settings, AI."),
            "hourly_cap": _("Not run: the limit of automatic triages per hour was reached."),
            "unknown_reference": _(
                "The answer cited something that is not in the episode, twice: it was discarded."
            ),
            "link": _("The answer contained a link, twice: it was discarded."),
            "interrupted": _("Stopped: seetact was restarted while it ran."),
            "report_required": _(
                "The model kept asking for checks after its limits, twice: it was stopped."
            ),
            "empty_turn": _("The model answered with neither checks nor a report, twice."),
        }.get(code or "", test_error_label(code or ""))
        if code
        else ""
    )


def _aliases(episode: Episode, row: AiTriage) -> list[tuple[str, str]]:
    """The addresses and names behind the aliases of a triage, rebuilt from the events it
    read. Nothing when they can no longer be rebuilt the same way (events gone, more than
    the triage could read); accounts are never resolved here."""
    if not row.input or not row.event_ids:
        return []
    read = set(row.event_ids)
    events = [e for e in episode.events if e["id"] in read]
    if len(events) != len(read):
        return []
    rebuilt = build_input(
        events, correlations=episode.correlations, facts=episode.facts, guides=episode.guides
    )
    if set(rebuilt.payload["entities"]) != set((row.input or {}).get("entities", {})):
        return []
    return [
        (alias, value)
        for alias, value in sorted(rebuilt.aliases.items(), key=lambda x: _alias_key(x[0]))
        if not alias.startswith("account-")
    ]


def _event_refs(episode: Episode, row: AiTriage) -> dict[str, str]:
    """The events behind the references (e1, ...) of a triage, rebuilt from the events
    it read; nothing when they no longer give the input it read."""
    if not row.input or not row.event_ids:
        return {}
    read = set(row.event_ids)
    events = [e for e in episode.events if e["id"] in read]
    if len(events) != len(read):
        return {}
    rebuilt = build_input(
        events, correlations=episode.correlations, facts=episode.facts, guides=episode.guides
    )
    if rebuilt.payload["events"] != row.input.get("events"):
        return {}
    return {f"e{n}": event_id for n, event_id in enumerate(rebuilt.event_ids, 1)}


def check_label(name: str, params: dict[str, Any]) -> str:
    """What a check looked at, as the page says it."""
    spec = ai_checks.CATALOGUE.get(name)
    try:
        p = spec.params.model_validate(params).model_dump() if spec else {}
    except ValueError:
        p = {}
    alias, days, hours, cve = p.get("alias"), p.get("days"), p.get("hours"), p.get("cve")
    n_days = int(days or 0)
    n_hours = int(hours or 0)
    if name == "actor_history" and alias:
        return ngettext(
            "Events from {alias} over {n} day", "Events from {alias} over {n} days", n_days
        ).format(alias=alias, n=n_days)
    if name == "target_history" and alias:
        return ngettext(
            "Events aimed at {alias} over {n} day", "Events aimed at {alias} over {n} days", n_days
        ).format(alias=alias, n=n_days)
    if name == "account_activity" and alias:
        return ngettext(
            "Sign-ins of {alias} over {n} day", "Sign-ins of {alias} over {n} days", n_days
        ).format(alias=alias, n=n_days)
    if name == "asset" and alias:
        return _("The device behind {alias}").format(alias=alias)
    if name == "site_exposure":
        return _("What the exposure check saw on the site")
    if name == "intel" and alias:
        return _("Indicator lists that name {alias}").format(alias=alias)
    if name == "correlations" and alias:
        return ngettext(
            "Correlations involving {alias} over {n} day",
            "Correlations involving {alias} over {n} days",
            n_days,
        ).format(alias=alias, n=n_days)
    if name == "related_actors" and alias:
        return ngettext(
            "Other addresses like {alias} over {n} hour",
            "Other addresses like {alias} over {n} hours",
            n_hours,
        ).format(alias=alias, n=n_hours)
    if name == "vulnerability" and cve:
        return _("What the catalogues say about {cve}").format(cve=cve)
    return _("A check the catalogue does not allow")


def error_label(code: str) -> str:
    return {
        "unknown_check": _("not run: no such check"),
        "invalid_parameters": _("not run: parameters out of range"),
        "unknown_alias": _("not run: no such alias"),
        "wrong_alias_kind": _("not run: the check does not take this kind of alias"),
        "result_too_large": _("not run: the result was too large"),
        "not_applicable": _("not run: the check does not fit this entity"),
    }.get(code, _("not run"))


def _investigation_view(
    episode: Episode, row: AiTriage, checks: list[AiCheck], base_aliases: list[tuple[str, str]]
) -> dict[str, Any]:
    view = public(row)
    answer = row.answer or {}
    aliases = dict(base_aliases)
    for c in checks:
        aliases.update({a: v for a, v in (c.aliases or {}).items() if not a.startswith("account-")})
    return {
        **view,
        "at_text": when(view["created_at"]) if view["created_at"] else "",
        "running": row.status == "running",
        "hypothesis": hypothesis_label(str(answer.get("hypothesis", ""))) if answer else None,
        "confidence": confidence_label(str(answer.get("confidence", ""))) if answer else None,
        "action": action_label(str(answer.get("would_propose") or "")) if answer else "",
        "reason_text": reason_label(row.reason, row.reason_detail),
        "tokens": f"{row.input_tokens + row.output_tokens:,}",
        "limit": {
            "rounds": _("It reached its limit of rounds of checks."),
            "checks": _("It reached its limit of checks."),
            "tokens": _("It reached its limit of tokens."),
        }.get(str(answer.get("limit_reached") or ""), ""),
        "event_refs": _event_refs(episode, row) if answer else {},
        "warnings": [
            warning_label(w, answer.get("evidence_refused"))
            for w in report_warnings(row.answer, row.input, [c.result or {} for c in checks])
        ],
        "location_text": location_check_label(row.location_check or "", row.location_requested)
        if row.location_check
        else "",
        "mismatch": row.location_check == "mismatch",
        "location_confirmed": row.location_check == "confirmed",
        "checks": [
            {
                "ref": c.ref,
                "round": c.round,
                "label": check_label(c.name, dict(c.params or {})),
                "error": error_label(str(c.result["error"])) if "error" in (c.result or {}) else "",
                "result_json": json.dumps(c.result, indent=2, sort_keys=True),
            }
            for c in checks
        ],
        "aliases": sorted(aliases.items(), key=lambda x: _alias_key(x[0])),
    }


def _alias_key(alias: str) -> tuple[str, int]:
    kind, _sep, n = alias.rpartition("-")
    return kind, int(n) if n.isdigit() else 0


def _validation_view(row: AiTriage | None) -> dict[str, Any] | None:
    if row is None:
        return None
    answer = row.answer or {}
    return {
        "status": row.status,
        "model": row.model,
        "connection": row.connection,
        "verdict": row.verdict,
        "verdict_text": {
            "agrees": _("agrees"),
            "partly": _("agrees on what happened, not on what to do"),
            "disagrees": _("disagrees"),
        }.get(row.verdict or "", ""),
        "hypothesis": hypothesis_label(str(answer.get("hypothesis", ""))) if answer else None,
        "confidence": confidence_label(str(answer.get("confidence", ""))) if answer else None,
        "reason_text": reason_label(row.reason, row.reason_detail),
        "tokens": f"{row.input_tokens + row.output_tokens:,}",
        "summary": str(answer.get("summary") or "") if answer else "",
        "checks": [str(c) for c in answer.get("checks") or []] if answer else [],
        "action": action_label(str(answer.get("would_propose") or "")) if answer else "",
    }


def _triage_view(
    runtime: Runtime, episode: Episode, row: AiTriage, validation: AiTriage | None
) -> dict[str, Any]:
    view = public(row)
    answer = row.answer or {}
    return {
        **view,
        "at_text": when(view["created_at"]) if view["created_at"] else "",
        "hypothesis": hypothesis_label(str(answer.get("hypothesis", ""))) if answer else None,
        "confidence": confidence_label(str(answer.get("confidence", ""))) if answer else None,
        "reason_text": reason_label(row.reason, row.reason_detail),
        "location_text": location_check_label(row.location_check or "", row.location_requested)
        if row.location_check
        else "",
        "mismatch": row.location_check == "mismatch",
        "location_confirmed": row.location_check == "confirmed",
        "tokens": f"{row.input_tokens + row.output_tokens:,}",
        "aliases": _aliases(episode, row) if answer else [],
        "event_refs": _event_refs(episode, row) if answer else {},
        "second": _validation_view(validation),
        "action": action_label(str(answer.get("would_propose") or "")) if answer else "",
        "warnings": [warning_label(w) for w in answer_warnings(row.answer, row.input)],
        # what the model was sent: aliases only, as stored (ADR 0047)
        "input_json": json.dumps(row.input, indent=2, sort_keys=True) if row.input else "",
    }


def change_label(what: str, before: str, after: str) -> str:
    """Why the same events may be investigated again (ADR 0060, amended 2026-12-13)."""
    if what == "location":
        names = {k: _(v) for k, v in LOCATION_LABELS.items()}
        before, after = names.get(before, before or "-"), names.get(after, after)
        return _("Where inference runs changed: {before} → {after}.").format(
            before=before, after=after
        )
    if what == "model":
        return _("The model changed: {before} → {after}.").format(before=before or "-", after=after)
    return _("The connection changed: {before} → {after}.").format(
        before=before or "-", after=after
    )


def _quiet(answer: Any) -> bool:
    """A triage that found nothing to do: harmless, sure, no action."""
    return (
        isinstance(answer, dict)
        and answer.get("hypothesis") in HARMLESS
        and answer.get("confidence") == "high"
        and answer.get("would_propose") == "none"
    )


async def _cost_hint(runtime: Runtime, site_id: str) -> str:
    """What an investigation costs here, said before a person asks for one after a quiet
    triage: the investigation is still offered."""
    async with runtime.sessionmaker() as s:
        spent = list(
            (
                await s.execute(
                    select(AiTriage.input_tokens + AiTriage.output_tokens)
                    .where(
                        AiTriage.site_id == site_id,
                        AiTriage.role == "investigation",
                        AiTriage.status == "ok",
                    )
                    .order_by(AiTriage.created_at.desc())
                    .limit(10)
                )
            ).scalars()
        )
    if spent:
        return _(
            "The triage found nothing to investigate. An investigation here has cost about "
            "{tokens} tokens."
        ).format(tokens=f"{round(sum(spent) / len(spent)):,}")
    return _(
        "The triage found nothing to investigate. An investigation usually costs several triages."
    )


async def _cases_of(
    runtime: Runtime, site_id: str, first_event_id: str
) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    """The case, not closed, that holds this episode; otherwise the site's cases it could
    join (ADR 0071)."""
    async with runtime.sessionmaker() as s:
        held = await cases.active_case_of(s, site_id, first_event_id)
        if held is not None:
            return {"id": held.id, "title": held.title, "state": held.state}, []
        rows = (
            await s.scalars(
                select(Case)
                .where(Case.site_id == site_id, Case.state.in_(cases.ACTIVE))
                .order_by(Case.updated_at.desc())
                .limit(20)
            )
        ).all()
    return None, [{"id": r.id, "title": r.title} for r in rows]


def _case_title(ep: Mapping[str, Any]) -> str:
    """A first title for a case opened from this episode; the person can change it."""
    kinds = ", ".join(plain_types(ep.get("types") or [], ep.get("request_types") or []))[:120]
    if ep.get("actor"):
        return _("{kinds} from {actor}").format(kinds=kinds, actor=ep["actor"])[:200]
    return kinds or _("Episode")


async def _related(
    runtime: Runtime, related: list[dict[str, Any]], now: datetime
) -> list[dict[str, Any]]:
    """The episodes this one may be related to, as a row says them."""
    out = []
    for r in related:
        head = await episode_head(runtime, r["episode"])
        if head is None:
            continue
        first = head.events[0]
        kinds = list(
            dict.fromkeys(
                plain_type(e.type, is_request(e.actor, e.actor_internal, e.attributes))
                for e in head.events
            )
        )
        out.append(
            {
                "episode": head.first_event_id,
                "at": views.clock(happened(first.received_at, first.observed_at), now),
                "what": ", ".join(kinds[:3]),
                "actor": first.actor or "",
                "why": r["why"],
            }
        )
    return out


async def _episode_ctx(request: Request, principal: Principal, event_id: str) -> dict[str, Any]:
    """What the episode page shows; the case page reads parts of it."""
    runtime = get_runtime(request)
    episode = await load_episode(runtime, event_id)
    if episode is None:
        raise HTTPException(404, "no such event")
    ensure_site(principal, episode.site_id, missing="no such event")
    now = datetime.now(UTC)
    first = happened_at(episode.events[0])
    last = happened_at(episode.events[-1])
    rows = group(
        episode.events,
        since=first - timedelta(seconds=1),
        until=last + timedelta(seconds=1),
        correlations=episode.correlations,
    )
    ep = next(r for r in rows if r["id"] == episode.id)
    site = str(episode.events[0].get("site") or "")
    async with runtime.sessionmaker() as s:
        mark([ep], {site: await machines_of(s, episode.site_id, ep["targets"])})
        campaigns, near = await places_of(s, [episode.first_event_id])
    ep["campaign"] = campaigns.get(episode.first_event_id)
    ep["related"] = near.get(episode.first_event_id, [])
    # who announces the address (ADR 0070): worked out now, never stored
    internal = any(e.get("actor_internal") for e in episode.events)
    organisation = None if internal else organisation_of(runtime, episode.site_id, ep.get("actor"))
    proxy = None if internal else proxy_of(runtime, ep.get("actor"))
    scanner = (
        None
        if internal or proxy is not None
        else (await scanner_of(runtime, episode.site_id, ep.get("actor"))).scanner
    )
    configured = runtime.triager.configured()
    triages = [
        _triage_view(runtime, episode, r, v)
        for r, v in await triages_of(runtime, episode.site_id, [e["id"] for e in episode.events])
    ]
    running = runtime.triager.is_pending(episode.site_id, episode.first_event_id)
    by_triage: dict[str, list[dict[str, Any]]] = {}
    plain = {t["id"]: t["aliases"] for t in triages}
    for row, done in await investigations_of(
        runtime, episode.site_id, [e["id"] for e in episode.events]
    ):
        by_triage.setdefault(str(row.based_on_id), []).append(
            _investigation_view(episode, row, done, plain.get(str(row.based_on_id), []))
        )
    investigating = runtime.investigator.is_running(episode.site_id, episode.first_event_id) or any(
        i["running"] for group_ in by_triage.values() for i in group_
    )
    can_investigate = None  # the triage a new investigation would start from
    again: dict[str, Any] | None = None  # the same events, with another model or place
    refusal = None
    latest_ok = next((t for t in triages if t["status"] == "ok"), None)
    can_operate = principal.can("operate", episode.site_id)
    if latest_ok is not None and can_operate and not investigating:
        refusal = await runtime.investigator.refusal(
            InvestigationJob(episode.site_id, latest_ok["id"], principal.user_id), now
        )
        if refusal is None:
            can_investigate = latest_ok["id"]
            try:
                previous, changed = await runtime.investigator.again(
                    InvestigationJob(episode.site_id, latest_ok["id"], principal.user_id)
                )
            except LookupError:
                pass
            else:
                again = {
                    "reasons": [change_label(*c) for c in changed],
                    "tokens": f"{previous.input_tokens + previous.output_tokens:,}",
                }
    for t in triages:
        t["investigations"] = by_triage.get(t["id"], [])
    # every investigation of the episode, newest first, to compare them at a glance
    compared = sorted(
        (i for group_ in by_triage.values() for i in group_),
        key=lambda i: str(i["created_at"] or ""),
        reverse=True,
    )
    newest = compared[0]["id"] if compared else None
    cost_hint = ""
    quiet = latest_ok is not None and _quiet(latest_ok.get("answer"))
    if again is None and can_investigate is not None and quiet:
        cost_hint = await _cost_hint(runtime, episode.site_id)
    in_case, open_cases = await _cases_of(runtime, episode.site_id, episode.first_event_id)
    budget_warning = None
    if configured:
        for entry, _model in runtime.ai_store.models_for("triage")[:1]:
            state = (await runtime.ai_store.budget(entry.name, now))["state"]
            if state == "warning":
                budget_warning = entry.name
    return _ctx(
        principal,
        "events",
        episode.site_id,
        badge=await _badge(runtime, site, episode.site_id),
        ep=_with_guide(runtime, views.episode_row(ep, now)),
        first_event_id=episode.first_event_id,
        related=await _related(runtime, ep["related"], now),
        story_error=_("That could not be recorded: one of the two is no longer there.")
        if request.query_params.get("story_error")
        else None,
        ai=configured or bool(triages),
        can_ask=configured and can_operate,
        triages=triages,
        running=running,
        investigating=investigating,
        can_investigate=can_investigate,
        investigate_on=latest_ok["id"] if latest_ok else None,
        investigate_hint={
            "no_new_events": _(
                "Already investigated: a new investigation needs new events in the episode, "
                "or another connection, model or place of inference."
            ),
            "hourly_cap": _("The limit of investigations per hour was reached."),
            ALLOWED_REASON: _(
                "Not offered: this site allows AI inference only in: {places}, and no "
                "model of the investigation role runs there."
            ).format(places=places_text(allowed_for(runtime, episode.site_id) or ())),
        }.get(refusal or "", ""),
        refresh_s=REFRESH_S if running or investigating else None,
        budget_warning=budget_warning,
        cost_hint=cost_hint,
        again=again,
        what_text=_what_text(ep),
        who_text=_who_text(episode, ep.get("actor"), organisation, proxy, scanner),
        event_details=_event_details(episode.events),
        organisation=organisation,
        scanner=scanner,
        proxy=proxy,
        ai_text=_ai_text(configured, running or investigating, triages, compared),
        compared=compared if len(compared) > 1 else [],
        newest_investigation=newest,
        in_case=in_case,
        open_cases=open_cases if can_operate else [],
        can_open_case=can_operate,
        can_resolve=principal.can("identity", episode.site_id),
        case_title=_case_title(ep),
        case_error={
            "state": _(
                "This episode is already in another case that is not closed, or that case "
                "is closed."
            ),
            "form": _("Check the form: the title is empty or too long."),
        }.get(request.query_params.get("case_error") or ""),
    )


@router.get("/episodes/{event_id}")
async def episode_page(request: Request, principal: ReadP, event_id: str) -> Response:
    """The episode: its assessment, its case, what the AI roles wrote, its events."""
    return render(request, "episode.html", await _episode_ctx(request, principal, event_id))


def _case_ref(value: str | None) -> str | None:
    """The case a part is shown in, as an id: it goes into links and form fields."""
    return value if value and _CASE_ID.fullmatch(value) else None


@router.get("/episodes/{event_id}/assess")
async def episode_assess(
    request: Request, principal: ReadP, event_id: str, case: str | None = None
) -> Response:
    """The questions about one episode, for the *Assess* step of its case."""
    ctx = await _episode_ctx(request, principal, event_id)
    return render(request, "_case_assess.html", {**ctx, "case_ref": _case_ref(case)})


@router.get("/episodes/{event_id}/ai")
async def episode_ai(
    request: Request, principal: ReadP, event_id: str, case: str | None = None
) -> Response:
    """What the AI roles wrote about one episode; asked again while one is at work."""
    ctx = await _episode_ctx(request, principal, event_id)
    return render(request, "_case_ai.html", {**ctx, "case_ref": _case_ref(case)})


def _ai_text(
    configured: bool, busy: bool, triages: list[dict[str, Any]], compared: list[dict[str, Any]]
) -> str:
    """The newest reading of a model in one line, the investigation's before the triage's."""
    if busy:
        return _("A model is reading this episode now")
    done = next((i for i in compared if i["status"] == "ok" and i.get("hypothesis")), None)
    triage = next((t for t in triages if t["status"] == "ok" and t.get("answer")), None)
    if done is not None:
        return _("Most likely {what} (confidence {confidence}), after an investigation").format(
            what=done["hypothesis"], confidence=done["confidence"]
        )
    if triage is not None:
        text = _("Most likely {what} (confidence {confidence})").format(
            what=triage["hypothesis"], confidence=triage["confidence"]
        )
        second = triage.get("second")
        if second and second.get("status") == "ok":
            text += ", " + _("second opinion: {verdict}").format(verdict=second["verdict_text"])
        return text
    if triages:
        return _("No answer: the last triage did not succeed")
    if configured:
        return _("Not asked yet")
    return _("No AI model is set up; the questions above do not need one")


def _what_text(ep: Mapping[str, Any]) -> str:
    """The episode in one line: how many, what, on what, and whether it was stopped."""
    kinds = ", ".join(plain_types(ep.get("types") or [], ep.get("request_types") or [])[:3])
    text = ngettext("{n} event: {kinds}", "{n} events: {kinds}", ep["events"]).format(
        n=ep["events"], kinds=kinds
    )
    if len(ep.get("seen_by") or []) > 1:
        return text + ". " + views.seen_by_text(ep["seen_by"])
    tools = ", ".join(str(x) for x in ep.get("sources") or [])
    if ep.get("outcome") == "seen":
        return text + ", " + _("seen by {tools}, which only watches").format(tools=tools)
    if ep.get("outcome") == "blocked":
        return text + ", " + _("blocked, as {tools} says").format(tools=tools)
    if ep.get("outcome") == "not_blocked":
        return text + ", " + _("not blocked, as {tools} says").format(tools=tools)
    return text + ", " + _("{tools} does not say whether it was stopped").format(tools=tools)


def _who_text(
    episode: Episode, actor: str | None, organisation: Any, proxy: Any, scanner: Any
) -> str:
    if not actor:
        return _("These events name no address")
    facts = episode.facts.get(actor) or {}
    if facts.get("internal"):
        return _("{actor}, inside your networks").format(actor=actor)
    parts = [actor]
    if organisation is not None:
        parts.append(organisation.label)
    if facts.get("country"):
        parts.append(str(facts["country"]))
    if proxy is not None:
        parts.append(_("a CDN or proxy: the visitor behind it is hidden"))
    elif scanner is not None:
        parts.append(_("a research scanner: {who}").format(who=scanner.operator))
    return ", ".join(parts)


def _event_details(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The first events with what the source said about each; accounts are left to the
    event's page, where showing them is recorded (ADR 0034)."""
    return [
        {
            "id": e["id"],
            "at": when(happened_at(e).isoformat()),
            "type": e["type"],
            "target": e.get("target"),
            "accounts": any(
                k.endswith("_ref") and v for k, v in (e.get("attributes") or {}).items()
            ),
            "attributes": [
                f"{views.attribute_label(k)}: {views.attribute_text(v)}"
                for k, v in sorted((e.get("attributes") or {}).items())
                if not views.attribute_is_empty(v)
                and not k.endswith("_ref")
                and k not in ("ioc_context", *views.INTEL_KEYS)
            ][:12],
        }
        for e in events[:10]
    ]


@router.get("/episodes/{event_id}/assessment")
async def episode_assessment(request: Request, principal: ReadP, event_id: str) -> Response:
    """The questions of the *Assess* panel that read the database, loaded after the page."""
    found, site = await assessment_api.assessment_of(request, principal, event_id)
    return render(request, "_assess.html", {"rows": assessment_words.rows(found), "site": site})


def _back(first_event_id: str, case: str | None) -> Response:
    """To the page the form was on: the case's *Assess* step, or the episode."""
    ref = _case_ref(case)
    return RedirectResponse(
        f"/cases/{ref}?step=assess" if ref else f"/episodes/{first_event_id}", status_code=303
    )


@router.post("/episodes/{event_id}/triage")
async def ask_for_triage(
    request: Request,
    principal: OperateP,
    event_id: str,
    case: Annotated[str | None, Form(max_length=36)] = None,
) -> Response:
    """Queue a triage of this episode; the page says it is running and reloads."""
    runtime = get_runtime(request)
    episode = await load_episode(runtime, event_id)
    if episode is None:
        raise HTTPException(404, "no such event")
    ensure_site(principal, episode.site_id, "operate", "no such event")
    if runtime.triager.configured():
        runtime.triager.enqueue(
            TriageJob(episode.site_id, episode.first_event_id, "manual", principal.user_id)
        )
    return _back(episode.first_event_id, case)


@router.post("/episodes/{event_id}/investigate")
async def ask_for_investigation(request: Request, principal: OperateP, event_id: str) -> Response:
    """Queue an investigation from the triage the form names (ADR 0060); the page says it
    is running and reloads."""
    runtime = get_runtime(request)
    episode = await load_episode(runtime, event_id)
    if episode is None:
        raise HTTPException(404, "no such event")
    ensure_site(principal, episode.site_id, "operate", "no such event")
    form = await request.form()
    triage_id = str(form.get("triage_id") or "")[:36]
    await runtime.investigator.request(
        InvestigationJob(episode.site_id, triage_id, principal.user_id), datetime.now(UTC)
    )
    return _back(episode.first_event_id, str(form.get("case") or ""))
