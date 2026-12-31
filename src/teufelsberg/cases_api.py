# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Cases (ADR 0071): the API.

Reading needs ``read``: list, case, episodes and notes. Opening a case, changing its
state, title, question or manager, adding notes and episodes need ``operate`` on the
case's site. Another site's case answers 404 (ADR 0062). Every change is audited on
the site's chain by ``teufelsberg.cases``.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select

from teufelsberg import actions, assessment, case_report, cases, verification
from teufelsberg.ai.episode_source import episode_head, load_episode
from teufelsberg.auth.scopes import Principal, require_scope
from teufelsberg.auth.sites import ensure_site, site_id_for, visible_site_ids
from teufelsberg.db.models import (
    ActionExecution,
    ActionProposal,
    AuditEntry,
    Case,
    CaseLink,
    CaseNote,
    Event,
    User,
)
from teufelsberg.evidence import chain
from teufelsberg.executions import ExecutionError, choices_for
from teufelsberg.executions import view as execution_view
from teufelsberg.reach import is_request
from teufelsberg.runtime import Runtime, get_runtime
from teufelsberg.vault import PII
from teufelsberg.web import assessment as assessment_words

log = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1")
ReadP = Annotated[Principal, Depends(require_scope("read"))]
OperateP = Annotated[Principal, Depends(require_scope("operate"))]

LIST_LIMIT = 200
HISTORY_LIMIT = 100
ASSESSED_LIMIT = 10  # episodes whose answers are kept with a decision


class NewCase(BaseModel):
    model_config = ConfigDict(extra="forbid")

    site: str | None = Field(default=None, max_length=100)
    title: str = Field(min_length=1, max_length=cases.MAX_TITLE)
    question: str | None = Field(default=None, max_length=cases.MAX_QUESTION)
    state: Literal["draft", "open"] = "open"
    became_aware_at: datetime | None = None
    episode: str | None = Field(default=None, max_length=64)  # any event of the episode


class StateChange(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # "draft" takes back a discarded case
    state: Literal["draft", "open", "contained", "closed", "discarded"]
    # with "contained": nothing had to be stopped
    nothing_to_contain: bool = False
    # needed to close or discard: how it ended (ADR 0075)
    outcome: (
        Literal[
            "harmless_activity", "attempt_blocked", "incident_resolved", "false_alarm", "duplicate"
        ]
        | None
    ) = None
    reason: str | None = Field(default=None, max_length=cases.MAX_REASON)
    became_aware_at: datetime | None = None


class CaseUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str | None = Field(default=None, min_length=1, max_length=cases.MAX_TITLE)
    question: str | None = Field(default=None, max_length=cases.MAX_QUESTION)
    manager: Literal["me", "nobody"] | None = None
    # did you expect this activity: what only a person knows
    expected: Literal["yes", "no", "unknown"] | None = None


class NoteIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    text: str = Field(min_length=1, max_length=cases.MAX_NOTE)


class EpisodeIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(min_length=1, max_length=64)


def _fail(exc: cases.CaseError) -> HTTPException:
    return HTTPException(exc.status, str(exc))


async def _names(runtime: Runtime, ids: set[str]) -> dict[str, str]:
    ids.discard("")
    if not ids:
        return {}
    async with runtime.sessionmaker() as s:
        rows = (await s.execute(select(User.id, User.login).where(User.id.in_(ids)))).all()
    return {str(r[0]): str(r[1]) for r in rows}


def _site_name(runtime: Runtime, site_id: str) -> str:
    return next((n for n, i in runtime.site_ids.items() if i == site_id), site_id)


async def _episode_first(runtime: Runtime, p: Principal, site_id: str, event_id: str) -> str:
    """The first event of the episode ``event_id`` names, on this site; 404 otherwise."""
    head = await episode_head(runtime, event_id)
    if head is None or head.site_id != site_id or not p.can("read", head.site_id):
        raise HTTPException(404, "event not found")
    return head.first_event_id


async def list_cases(
    runtime: Runtime, p: Principal, site: str | None = None, state: str | None = None
) -> list[dict[str, Any]]:
    """The person's cases, most recently changed first: those not closed, then the rest."""
    site_ids = {site_id_for(runtime, p, site)} if site else visible_site_ids(runtime, p)
    q = select(Case).where(Case.site_id.in_(site_ids))
    if state:
        if state not in cases.STATES:
            raise HTTPException(422, "unknown state")
        q = q.where(Case.state == state)
    async with runtime.sessionmaker() as s:
        rows = (await s.scalars(q.order_by(Case.updated_at.desc()).limit(LIST_LIMIT))).all()
        counts: dict[str, int] = {}
        if rows:
            counts = {
                str(case_id): int(n)
                for case_id, n in (
                    await s.execute(
                        select(CaseLink.case_id, func.count())
                        .where(CaseLink.case_id.in_([r.id for r in rows]))
                        .group_by(CaseLink.case_id)
                    )
                ).all()
            }
    names = await _names(
        runtime, {r.manager_id or "" for r in rows} | {r.created_by or "" for r in rows}
    )
    out = []
    for r in sorted(rows, key=lambda r: r.state not in cases.ACTIVE):
        item = cases.view(r, names)
        item["site"] = _site_name(runtime, r.site_id)
        item["episodes"] = counts.get(r.id, 0)
        out.append(item)
    return out


@router.get("/cases")
async def get_cases(
    request: Request, p: ReadP, site: str | None = None, state: str | None = None
) -> dict[str, Any]:
    """Cases of the person's sites; ``site`` and ``state`` narrow the list."""
    return {"items": await list_cases(get_runtime(request), p, site, state)}


async def case_detail(runtime: Runtime, p: Principal, case_id: str) -> dict[str, Any]:
    async with runtime.sessionmaker() as s:
        try:
            case = await cases.get(s, visible_site_ids(runtime, p), case_id)
        except cases.CaseError as exc:
            raise _fail(exc) from None
        links = (
            await s.scalars(
                select(CaseLink).where(CaseLink.case_id == case.id).order_by(CaseLink.added_at)
            )
        ).all()
        notes = (
            await s.scalars(
                select(CaseNote).where(CaseNote.case_id == case.id).order_by(CaseNote.created_at)
            )
        ).all()
        firsts = {
            e.id: e
            for e in await s.scalars(select(Event).where(Event.id.in_([x.ref for x in links])))
        }
    names = await _names(
        runtime,
        {case.manager_id or "", case.created_by or ""}
        | {n.author_id or "" for n in notes}
        | {x.added_by or "" for x in links},
    )
    out = cases.view(case, names)
    out["site"] = _site_name(runtime, case.site_id)
    out["episodes"] = [
        {
            "first_event_id": x.ref,
            "added_at": x.added_at.isoformat(),
            "added_by": names.get(x.added_by or "") if x.added_by else None,
            # the first event may be gone with retention; the link stays
            "kept": x.ref in firsts,
            "type": firsts[x.ref].type if x.ref in firsts else None,
            # what the type says is what the sender looks like, not a machine of the site
            "request": is_request(
                firsts[x.ref].actor, firsts[x.ref].actor_internal, firsts[x.ref].attributes
            )
            if x.ref in firsts
            else False,
            "actor": firsts[x.ref].actor if x.ref in firsts else None,
            "target": firsts[x.ref].target if x.ref in firsts else None,
            "severity": firsts[x.ref].severity if x.ref in firsts else None,
            "received_at": firsts[x.ref].received_at.isoformat() if x.ref in firsts else None,
        }
        for x in links
    ]
    out["notes"] = [
        {
            "id": n.id,
            "author": names.get(n.author_id or "") if n.author_id else None,
            "created_at": n.created_at.isoformat(),
            "text": n.text,
        }
        for n in notes
    ]
    out["proposals"] = await _proposals(runtime, case.id, names)
    # is the problem still there? (ADR 0071, point 5)
    out["verifications"] = await verification.of_case(runtime, case.id)
    out["step"] = cases.step_of(case.state, out["verifications"])
    out["history"] = await _history(runtime, case)
    out["can_operate"] = p.can("operate", case.site_id)
    out["managed_by_me"] = case.manager_id is not None and case.manager_id == p.user_id
    return out


async def _history(runtime: Runtime, case: Case) -> list[dict[str, Any]]:
    """What happened on the case, newest first, from the site's audit chain: which change,
    who made it, when. A person's words are not in it: the chain holds them as tokens."""
    async with runtime.sessionmaker() as s:
        rows = list(
            await s.scalars(
                select(AuditEntry)
                .where(AuditEntry.subject == f"case:{case.id}", AuditEntry.site_id == case.site_id)
                .order_by(AuditEntry.at.desc(), AuditEntry.seq.desc())
                .limit(HISTORY_LIMIT)
            )
        )
    names = await _names(runtime, {r.actor_id for r in rows if r.actor_type == "user"})
    kept = ("before", "after", "outcome", "containment", "expected", "manager")
    return [
        {
            "at": r.at.isoformat(),
            "action": r.action,
            "by": names.get(r.actor_id) if r.actor_type == "user" else None,
            "details": {k: r.details[k] for k in kept if k in r.details},
        }
        for r in rows
    ]


async def _proposals(runtime: Runtime, case_id: str, names: dict[str, str]) -> list[dict[str, Any]]:
    """The actions proposed for the case (ADR 0072), newest first. An address or host
    is shown in clear to who reads the case; an account only by its alias (ADR 0034)."""
    async with runtime.sessionmaker() as s:
        rows = list(
            await s.scalars(
                select(ActionProposal)
                .where(ActionProposal.case_id == case_id)
                .order_by(ActionProposal.created_at.desc())
                .limit(50)
            )
        )
        executions = {
            e.proposal_id: e
            for e in await s.scalars(
                select(ActionExecution).where(ActionExecution.proposal_id.in_([r.id for r in rows]))
            )
        }
        values: dict[str, str | None] = {}
        for r in rows:
            if r.target_ref and not (r.target_alias or "").startswith("account-"):
                values[r.id] = await runtime.vault.resolve(s, r.target_ref)
    # outside the session above: SQLite holds one writer at a time, reads included
    deciders = await _names(runtime, {r.decided_by or "" for r in rows})
    names = {**names, **deciders}
    durations = {
        r.id: choices_for(runtime.actuators.for_action(r.site_id, r.action), r.action) for r in rows
    }
    out = []
    for r in rows:
        spec = actions.CATALOGUE.get(r.action)
        out.append(
            {
                "id": r.id,
                "action": r.action,
                "family": spec.family if spec else None,
                "risk": spec.risk if spec else None,
                "target_alias": r.target_alias,
                "target": values.get(r.id),
                "reason": r.reason,
                "guide_step": r.guide_step,
                "state": r.state,
                "refused": r.refused,
                "executable": r.executable,
                # the second key (ADR 0072, point 6): agrees | differs | unavailable
                "second_key": r.second_key,
                # what an approval runs: the durations to choose from, none without an
                # enabled actuator; and what ran (ADR 0072, point 5)
                "durations_s": durations[r.id][0],
                "duration_default_s": durations[r.id][1],
                "execution": execution_view(executions.get(r.id)),
                # inside an autonomy envelope (ADR 0048): pending | approved | held |
                # observed, why, and when a pending one runs
                "autonomy": r.autonomy,
                "autonomy_reason": r.autonomy_reason,
                "auto_at": r.auto_at.isoformat() if r.auto_at else None,
                "episode": r.episode,
                "decided_by": names.get(r.decided_by or "") if r.decided_by else None,
                "decided_at": r.decided_at.isoformat() if r.decided_at else None,
                "decision_reason": r.decision_reason,
                "created_at": r.created_at.isoformat(),
                "expires_at": r.expires_at.isoformat(),
            }
        )
    return out


class Decision(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # "done": a person carried the action out by hand
    decision: Literal["approve", "reject", "done"]
    reason: str | None = Field(default=None, max_length=cases.MAX_REASON)
    # how long the action lasts, when an actuator carries it out (its default otherwise)
    duration_hours: int | None = Field(default=None, ge=1, le=720)


async def decide(
    runtime: Runtime, p: Principal, proposal_id: str, body: Decision, client: str | None
) -> dict[str, Any]:
    """Approve or reject a proposal. The decision is recorded; an approval runs the action
    when the site has an enabled actuator for it, else nothing runs (ADR 0072). ``done``
    records that a person carried it out, and seetact looks again an hour later. Never
    approves acting on the approver's own address."""
    now = datetime.now(UTC)
    async with runtime.sessionmaker() as s:
        row = await s.get(ActionProposal, proposal_id)
        if row is None or row.site_id not in visible_site_ids(runtime, p):
            raise HTTPException(404, "proposal not found")
        site_id, case_id = row.site_id, row.case_id
        target = await runtime.vault.resolve(s, row.target_ref) if row.target_ref else None
    ensure_site(p, site_id, "operate", missing="proposal not found")
    if body.decision == "approve" and client is not None and target == client:
        raise HTTPException(409, "the target is the address you are connected from")
    async with chain.chain_lock(site_id), runtime.sessionmaker.begin() as s:
        row = await s.get(ActionProposal, proposal_id)
        assert row is not None
        if row.state != "proposed" or row.expires_at.replace(tzinfo=UTC) < now:
            raise HTTPException(409, f"the proposal is {row.state}, not waiting")
        why = " ".join((body.reason or "").split()) or None
        row.state = {"approve": "approved", "reject": "rejected", "done": "done"}[body.decision]
        row.decided_by, row.decided_at, row.decision_reason = p.user_id, now, why
        execution = None
        if row.state == "approved" and runtime.executor is not None:
            hours = body.duration_hours
            try:
                execution = await runtime.executor.request(
                    s, row, p.user_id, hours * 3600 if hours else None, now
                )
            except ExecutionError as exc:
                raise HTTPException(exc.status, str(exc)) from None
        looks = {
            # seetact's own action: it looks again later
            ("approved", "schedule_verification"): verification.SCHEDULED,
        }.get((row.state, row.action))
        if row.state == "done":
            looks = verification.AFTER_ACTION
        if looks is not None:
            case = await s.get(Case, row.case_id)
            if case is not None:
                await verification.schedule(
                    runtime,
                    s,
                    case,
                    kind="scheduled",
                    window=looks,
                    user_id=p.user_id,
                    now=now,
                )
        await runtime.writer.append_audit_in(
            s,
            chain_id=site_id,
            site_id=site_id,
            actor_type="user",
            actor_id=p.user_id,
            action=f"proposal.{row.state}",
            subject=f"case:{case_id}",
            details={
                "proposal": row.id,
                "action": row.action,
                "target": row.target_ref,
                # the execution queued, or None: no enabled actuator, nothing runs
                "execution": execution.id if execution is not None else None,
                "duration_s": execution.duration_s if execution is not None else None,
                "reason": PII("note", why) if why else None,
            },
        )
    return await case_detail(runtime, p, case_id)


@router.post("/proposals/{proposal_id}/decision")
async def post_decision(
    request: Request, p: OperateP, proposal_id: str, body: Decision
) -> dict[str, Any]:
    """Approve or reject an action the AI proposed, or say you carried it out (``done``);
    the answer is the case. Nothing runs until a responder is connected (ADR 0072)."""
    client = request.client.host if request.client else None
    return await decide(get_runtime(request), p, proposal_id, body, client)


@router.get("/cases/{case_id}")
async def get_case(request: Request, p: ReadP, case_id: str) -> dict[str, Any]:
    """One case with its episodes and notes."""
    return await case_detail(get_runtime(request), p, case_id)


async def open_case(runtime: Runtime, p: Principal, body: NewCase) -> dict[str, Any]:
    if body.site:
        site_id = site_id_for(runtime, p, body.site, "operate")
    elif body.episode:
        head = await episode_head(runtime, body.episode)
        if head is None:
            raise HTTPException(404, "event not found")
        ensure_site(p, head.site_id, "operate", missing="event not found")
        site_id = head.site_id
    else:
        names = [n for n, i in runtime.site_ids.items() if p.can("operate", i)]
        if len(names) != 1:
            raise HTTPException(422, "say which site the case is for")
        site_id = runtime.site_ids[names[0]]
    first = await _episode_first(runtime, p, site_id, body.episode) if body.episode else None
    async with chain.chain_lock(site_id), runtime.sessionmaker.begin() as s:
        try:
            case = await cases.create(
                runtime,
                s,
                site_id,
                cases.Actor(p.user_id),
                title=body.title,
                question=body.question,
                state=body.state,
                became_aware_at=body.became_aware_at,
                episode=first,
            )
        except cases.CaseError as exc:
            raise _fail(exc) from None
        case_id = case.id
    await _wake(runtime, case_id, "opened")
    return await case_detail(runtime, p, case_id)


@router.post("/cases", status_code=201)
async def post_case(request: Request, p: OperateP, body: NewCase) -> dict[str, Any]:
    """Open a case (or save a draft), from an episode or from scratch."""
    return await open_case(get_runtime(request), p, body)


def out_site(runtime: Runtime, case_id: str, out: dict[str, Any]) -> str:
    """The site id of a case as the API showed it (by name)."""
    return runtime.site_ids.get(str(out.get("site") or ""), "")


async def _wake(runtime: Runtime, case_id: str, why: str) -> None:
    """Let the coordinator look at the case (ADR 0071): a triage for a new episode."""
    if runtime.coordinator is not None:
        await runtime.coordinator.wake(case_id, why)


async def _change(runtime: Runtime, p: Principal, case_id: str, do: Any) -> dict[str, Any]:
    """Run ``do(s, case)`` on a case the person may operate, under the site's chain lock."""
    async with runtime.sessionmaker() as s:
        try:
            site_id = (await cases.get(s, visible_site_ids(runtime, p), case_id)).site_id
        except cases.CaseError as exc:
            raise _fail(exc) from None
    ensure_site(p, site_id, "operate", missing="case not found")
    async with chain.chain_lock(site_id), runtime.sessionmaker.begin() as s:
        case = await s.get(Case, case_id)
        if case is None:
            raise HTTPException(404, "case not found")
        try:
            await do(s, case)
        except cases.CaseError as exc:
            raise _fail(exc) from None
    return await case_detail(runtime, p, case_id)


async def _assessed(runtime: Runtime, p: Principal, case_id: str) -> dict[str, Any] | None:
    """What seetact knows about a draft's episodes now, one line for each question: kept
    with the decision, since the events leave before the case does. None when the case is
    not a draft. A question that cannot be answered never holds the decision up."""
    async with runtime.sessionmaker() as s:
        case = await s.get(Case, case_id)
        if case is None or case.state != "draft" or not p.can("operate", case.site_id):
            return None
        expected = case.expected
        refs = list(
            await s.scalars(
                select(CaseLink.ref)
                .where(CaseLink.case_id == case_id, CaseLink.kind == cases.EPISODE)
                .order_by(CaseLink.added_at)
                .limit(ASSESSED_LIMIT)
            )
        )
    now = datetime.now(UTC)
    episodes = []
    for ref in refs:
        try:
            episode = await load_episode(runtime, ref)
            if episode is not None:
                found = await assessment.assess(runtime, episode, now)
                episodes.append(
                    {"first_event_id": ref, "answers": assessment_words.snapshot(found)}
                )
        except Exception:
            log.exception("assessment of a decision not kept", extra={"case": case_id})
    return {"at": now.isoformat(), "expected": expected, "episodes": episodes}


async def _settle_report(runtime: Runtime, p: Principal, case: dict[str, Any], before: str) -> None:
    """The report follows its case (ADR 0075): when the case ends, a report somebody wrote
    becomes final, with the facts as they are now; when the case is opened again, it is a
    draft again. An empty report stays a draft. The case has already changed: a report
    changed at the same moment is left as it is."""
    now = datetime.now(UTC)
    row = await case_report.load(runtime, case["id"])
    if row is None:
        return
    ends = case["state"] in cases.ENDED_STATES
    written = any(str(v).strip() for v in (row.sections or {}).values())
    try:
        if ends and row.state == "draft" and written:
            facts = await case_report.facts(runtime, row.site_id, case, now)
            await case_report.finalise(
                runtime, row.site_id, case["id"], facts, row.revision, p.user_id, now
            )
        elif not ends and before in cases.ENDED_STATES and row.state == "final":
            await case_report.reopen(runtime, row.site_id, case["id"], row.revision, p.user_id, now)
    except case_report.ReportError:
        log.warning("the report did not follow its case", extra={"case": case["id"]})


async def set_state(
    runtime: Runtime, p: Principal, case_id: str, body: StateChange
) -> dict[str, Any]:
    assessed = await _assessed(runtime, p, case_id)

    before = ""

    async def do(s: Any, case: Case) -> None:
        nonlocal before
        before = case.state
        await cases.change_state(
            runtime,
            s,
            case,
            cases.Actor(p.user_id),
            body.state,
            outcome=body.outcome,
            reason=body.reason,
            became_aware_at=body.became_aware_at,
            nothing_to_contain=body.nothing_to_contain,
            assessed=assessed,
        )

    out = await _change(runtime, p, case_id, do)
    await _settle_report(runtime, p, out, before)
    if body.state in ("open", "draft"):
        await _wake(runtime, case_id, "opened")
    if body.state in ("contained", "closed") and runtime.coordinator is not None:
        # the report's first draft, when the role reporting has a model (ADR 0071)
        await runtime.coordinator.report(out_site(runtime, case_id, out), case_id, body.state)
    return out


@router.post("/cases/{case_id}/state")
async def post_state(
    request: Request, p: OperateP, case_id: str, body: StateChange
) -> dict[str, Any]:
    """Open a draft, contain, close, open again or discard; closing and discarding need
    an ``outcome`` from the list; a ``reason`` in words is optional."""
    return await set_state(get_runtime(request), p, case_id, body)


async def update_case(
    runtime: Runtime, p: Principal, case_id: str, body: CaseUpdate
) -> dict[str, Any]:
    manager: str | bool | None = False
    if body.manager == "me":
        manager = p.user_id
    elif body.manager == "nobody":
        manager = None

    async def do(s: Any, case: Case) -> None:
        await cases.update(
            runtime,
            s,
            case,
            cases.Actor(p.user_id),
            title=body.title,
            question=body.question,
            manager=manager,
            expected=body.expected,
        )

    return await _change(runtime, p, case_id, do)


@router.patch("/cases/{case_id}")
async def patch_case(
    request: Request, p: OperateP, case_id: str, body: CaseUpdate
) -> dict[str, Any]:
    """Change the title or the question, take the case (``manager: me``) or leave it."""
    return await update_case(get_runtime(request), p, case_id, body)


async def note(runtime: Runtime, p: Principal, case_id: str, text: str) -> dict[str, Any]:
    async def do(s: Any, case: Case) -> None:
        await cases.add_note(runtime, s, case, cases.Actor(p.user_id), text)

    return await _change(runtime, p, case_id, do)


@router.post("/cases/{case_id}/notes", status_code=201)
async def post_note(request: Request, p: OperateP, case_id: str, body: NoteIn) -> dict[str, Any]:
    """Add a note; notes are never edited."""
    return await note(get_runtime(request), p, case_id, body.text)


async def add_episode(
    runtime: Runtime, p: Principal, case_id: str, event_id: str
) -> dict[str, Any]:
    async with runtime.sessionmaker() as s:
        try:
            site_id = (await cases.get(s, visible_site_ids(runtime, p), case_id)).site_id
        except cases.CaseError as exc:
            raise _fail(exc) from None
    first = await _episode_first(runtime, p, site_id, event_id)

    async def do(s: Any, case: Case) -> None:
        await cases.add_episode(runtime, s, case, cases.Actor(p.user_id), first)

    out = await _change(runtime, p, case_id, do)
    await _wake(runtime, case_id, "episode_added")
    return out


async def look_again(
    runtime: Runtime, p: Principal, case_id: str, body: verification.LookIn
) -> dict[str, Any]:
    async def do(s: Any, case: Case) -> None:
        if case.state not in cases.ACTIVE:
            raise cases.CaseError(409, "the case is over")
        await verification.schedule(
            runtime,
            s,
            case,
            kind="scheduled",
            window=timedelta(hours=body.window_hours),
            user_id=p.user_id,
            now=datetime.now(UTC),
        )

    return await _change(runtime, p, case_id, do)


@router.post("/cases/{case_id}/look", status_code=201)
async def post_look(
    request: Request, p: OperateP, case_id: str, body: verification.LookIn
) -> dict[str, Any]:
    """Look again after the window (1, 4 or 24 hours, 7 days) whether the activity of the
    case's outside addresses stopped; the answer is the case."""
    return await look_again(get_runtime(request), p, case_id, body)


async def declare_fix(
    runtime: Runtime, p: Principal, case_id: str, body: verification.FixIn
) -> dict[str, Any]:
    async with runtime.sessionmaker() as s:
        try:
            site_id = (await cases.get(s, visible_site_ids(runtime, p), case_id)).site_id
        except cases.CaseError as exc:
            raise _fail(exc) from None
    ensure_site(p, site_id, "operate", missing="case not found")
    try:
        row = await verification.declare_fix(runtime, case_id, body, p.user_id)
    except verification.VerificationError as exc:
        raise HTTPException(exc.status, str(exc)) from None
    return verification.view(row)


@router.post("/cases/{case_id}/fix", status_code=201)
async def post_fix(
    request: Request, p: OperateP, case_id: str, body: verification.FixIn
) -> dict[str, Any]:
    """Declare a fix: seetact looks again after the window (1, 4 or 24 hours, 7 days)
    whether the activity stopped. The words stay in seetact as a case note."""
    return await declare_fix(get_runtime(request), p, case_id, body)


@router.post("/cases/{case_id}/episodes", status_code=201)
async def post_episode(
    request: Request, p: OperateP, case_id: str, body: EpisodeIn
) -> dict[str, Any]:
    """Add the episode of an event to the case."""
    return await add_episode(get_runtime(request), p, case_id, body.event_id)


@router.delete("/cases/{case_id}/episodes/{event_id}", status_code=204)
async def delete_episode(request: Request, p: OperateP, case_id: str, event_id: str) -> Response:
    """Take an episode (named by its first event) out of the case."""
    runtime = get_runtime(request)

    async def do(s: Any, case: Case) -> None:
        await cases.remove_episode(runtime, s, case, cases.Actor(p.user_id), event_id)

    await _change(runtime, p, case_id, do)
    return Response(status_code=204)
