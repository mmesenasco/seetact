# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The case coordinator (ADR 0071): what runs next on a case, decided by code.

A case wakes when something changes:
- the level rises to 4 or 5;
- a person opens a case;
- a role's task finishes;
- the minute sweep finds new events in its episodes.

On each wake the coordinator reads the case as it is now and dispatches at most one task
from the table below, in this order. Nothing to dispatch leaves the case idle.

1. An episode with no triage: ``triage``.
2. An episode with events no triage has read, and no triage for an hour: ``triage``
   (the triage itself runs again only for a new correlation or a higher severity,
   ADR 0047; otherwise the task ends as ``not_needed``).
3. A triage with an intrusion hypothesis while the level is 4 or more, and no
   investigation that read its events: ``investigation``.
4. An investigation with an intrusion hypothesis, or such a triage whose
   investigation could not run, and no proposals asked on it: ``response``
   (ADR 0072). Its proposals wait for a person; nothing runs.

Limits:
- one task per case at a time and two per site;
- at most ``MAX_TASKS_PER_HOUR`` tasks per case per hour;
- an episode whose triage did not run (failed, skipped, over budget) waits an hour
  before the coordinator tries again;
- only a new answer wakes the case at once: a task that ended without one waits for the
  minute sweep, so a role that declines can never loop.

The roles keep their own limits too (ADR 0047, 0060). A model never chooses what
runs: it may later suggest a task from this list, and code decides.

The coordinator also opens drafts. When the level rises to 4 or 5, the episodes behind
the rise go into the case that already holds them, or into a draft, with or without an
AI connection. A case is useful on its own: drafts never wait for AI.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

import structlog
from sqlalchemy import func, select, update

from teufelsberg import cases, verification
from teufelsberg.ai.episode_source import episode_head
from teufelsberg.ai.investigation import ROLE as INVESTIGATION
from teufelsberg.ai.investigation import InvestigationJob
from teufelsberg.ai.reporting import ReportJob
from teufelsberg.ai.response import ResponseJob
from teufelsberg.ai.triage import MAX_EPISODES_PER_RISE, TriageJob
from teufelsberg.ai.triage import ROLE as TRIAGE
from teufelsberg.ai.verify import VerifyJob
from teufelsberg.db.models import (
    ActionProposal,
    AiTriage,
    Case,
    CaseLink,
    CaseTask,
    CaseVerification,
    SiteState,
)
from teufelsberg.evidence import chain
from teufelsberg.i18n import _

if TYPE_CHECKING:
    from teufelsberg.runtime import Runtime

log = structlog.get_logger(__name__)

INTRUSION = frozenset({"intrusion_attempt", "intrusion_likely"})
WAITING = ("queued",)
MAX_TASKS_PER_HOUR = 12
MAX_PER_SITE = 2
RETRY_AFTER = timedelta(hours=1)  # a triage that did not run, or one that is not new
DRAFT_WINDOW = timedelta(hours=24)  # a rise joins a draft of the same site this recent
SWEEP_S = 60.0
MAX_SWEEP = 200  # cases looked at per sweep


class Coordinator:
    def __init__(self, runtime: Runtime) -> None:
        self.runtime = runtime
        self._lock = asyncio.Lock()

    # --- drafts --------------------------------------------------------------------------

    async def on_rise(self, site_id: str, signals: list[str]) -> None:
        """The level rose to 4 or 5: the episodes behind its strongest contributions go
        into the cases that hold them, or into a draft; then those cases wake."""
        firsts: list[str] = []
        for event_id in await self.runtime.triager._anchors(site_id, signals):
            head = await episode_head(self.runtime, event_id)
            if head is None or head.site_id != site_id or head.first_event_id in firsts:
                continue
            firsts.append(head.first_event_id)
            if len(firsts) >= MAX_EPISODES_PER_RISE:
                break
        if not firsts:
            return
        woken: list[str] = []
        now = datetime.now(UTC)
        async with chain.chain_lock(site_id), self.runtime.sessionmaker.begin() as s:
            free = []
            for first in firsts:
                held = await cases.active_case_of(s, site_id, first)
                if held is None:
                    free.append(first)
                elif held.id not in woken:
                    woken.append(held.id)
            if free:
                draft = await s.scalar(
                    select(Case)
                    .where(
                        Case.site_id == site_id,
                        Case.state == "draft",
                        Case.origin == "level",
                        Case.created_at >= now - DRAFT_WINDOW,
                    )
                    .order_by(Case.created_at.desc())
                    .limit(1)
                )
                level = await s.get(SiteState, site_id)
                seetact = cases.Actor(None)
                if draft is None:
                    draft = await cases.create(
                        self.runtime,
                        s,
                        site_id,
                        seetact,
                        title=_("The level rose to {level}").format(
                            level=level.level if level else "4"
                        ),
                        state="draft",
                        origin="level",
                        now=now,
                    )
                for first in free:
                    try:
                        await cases.add_episode(self.runtime, s, draft, seetact, first, now)
                    except cases.CaseError:  # a full case: the episode stays on its own
                        log.warning("case_full", site=site_id)
                if draft.id not in woken:
                    woken.append(draft.id)
        for case_id in woken:
            await self.wake(case_id, "level_rise")

    async def on_declared(self, site_id: str, user_id: str | None) -> str | None:
        """A person declared an incident (ADR 0022): the newest draft opens, with "became
        aware" now; with no draft and no case open, a new case opens. The case's id."""
        now = datetime.now(UTC)
        by = cases.Actor(user_id)
        async with chain.chain_lock(site_id), self.runtime.sessionmaker.begin() as s:
            active = list(
                await s.scalars(
                    select(Case)
                    .where(Case.site_id == site_id, Case.state.in_(cases.ACTIVE))
                    .order_by(Case.updated_at.desc())
                )
            )
            draft = next((c for c in active if c.state == "draft"), None)
            if draft is not None:
                await cases.change_state(self.runtime, s, draft, by, "open", now=now)
                return draft.id
            if active:
                return active[0].id
            case = await cases.create(
                self.runtime,
                s,
                site_id,
                by,
                title=_("Incident declared"),
                state="open",
                now=now,
            )
            return case.id

    # --- the table of wakes --------------------------------------------------------------

    async def wake(self, case_id: str, why: str) -> CaseTask | None:
        """Look at the case and dispatch at most one task; None when it stays idle."""
        async with self._lock:
            try:
                return await self._wake(case_id, why, datetime.now(UTC))
            except Exception:
                log.exception("case_wake_failed", case=case_id)
                return None

    async def _wake(self, case_id: str, why: str, now: datetime) -> CaseTask | None:
        runtime = self.runtime
        if not runtime.triager.configured():
            return None  # the case page says no model is set up
        async with runtime.sessionmaker() as s:
            case = await s.get(Case, case_id)
            if case is None or case.state not in cases.ACTIVE:
                return None
            if await self._waiting(s, case.site_id, case.id):
                return None
            recent = list(
                await s.scalars(
                    select(CaseTask).where(
                        CaseTask.case_id == case.id, CaseTask.created_at >= now - RETRY_AFTER
                    )
                )
            )
            if len(recent) >= MAX_TASKS_PER_HOUR:
                return None  # the page shows the limit
            links = list(
                await s.scalars(
                    select(CaseLink.ref)
                    .where(CaseLink.case_id == case.id, CaseLink.kind == cases.EPISODE)
                    .order_by(CaseLink.added_at)
                )
            )
            site_state = await s.get(SiteState, case.site_id)
            level = site_state.level if site_state else 0
            site_id = case.site_id
        tried = {(t.kind, t.episode) for t in recent}
        investigated = {t.based_on for t in recent if t.kind == "investigation"}
        for first in links:
            task = await self._triage_next(site_id, case_id, first, tried, why, now)
            if task is not None:
                return task
        if level >= 4:
            for first in links:
                task = await self._investigation_next(
                    site_id, case_id, first, investigated, why, now
                )
                if task is not None:
                    return task
        for first in links:
            task = await self._response_next(site_id, case_id, first, why, now)
            if task is not None:
                return task
        return None

    async def _response_next(
        self, site_id: str, case_id: str, first: str, why: str, now: datetime
    ) -> CaseTask | None:
        """Proposals after an intrusion hypothesis: the investigation's, or the
        triage's when its investigation could not run."""
        assessed = await self._latest(site_id, first, INVESTIGATION)
        if (
            assessed is None
            or assessed.status != "ok"
            or ((assessed.answer or {}).get("hypothesis") not in INTRUSION)
        ):
            triage = await self._latest(site_id, first, TRIAGE)
            if triage is None or (triage.answer or {}).get("hypothesis") not in INTRUSION:
                return None
            async with self.runtime.sessionmaker() as s:
                stuck = await s.scalar(
                    select(func.count())
                    .select_from(CaseTask)
                    .where(
                        CaseTask.case_id == case_id,
                        CaseTask.based_on == triage.id,
                        CaseTask.kind == "investigation",
                        CaseTask.state.in_(("failed", "skipped")),
                    )
                )
            if not stuck:
                return None
            assessed = triage
        async with self.runtime.sessionmaker() as s:
            asked = await s.scalar(
                select(func.count())
                .select_from(CaseTask)
                .where(
                    CaseTask.case_id == case_id,
                    CaseTask.kind == "response",
                    CaseTask.based_on == assessed.id,
                )
            )
        if asked:
            return None
        responder = self.runtime.responder
        if responder is None or not responder.models():
            return None
        task = await self._task(case_id, site_id, "response", first, assessed.id, why, now)
        job = ResponseJob(site_id, case_id, first, assessed.id, task_id=task.id)
        if not responder.enqueue(job):
            await self.done(task.id, None, "queue_full")
        return task

    async def report(
        self, site_id: str, case_id: str, why: str, requested_by: str | None = None
    ) -> CaseTask | None:
        """The role reporting drafts the case report's empty sections, if it has a model:
        when the case is contained or closed, or on request (ADR 0071)."""
        reporter = self.runtime.reporter
        if reporter is None or not reporter.models(site_id):
            return None
        if case_id in reporter.pending:
            return None
        task = await self._task(
            case_id, site_id, "reporting", case_id, None, why, datetime.now(UTC)
        )
        job = ReportJob(site_id, case_id, task_id=task.id, requested_by=requested_by)
        if not reporter.enqueue(job):
            await self.done(task.id, None, "queue_full")
        return task

    async def summarise(self, checked: CaseVerification) -> CaseTask | None:
        """The role verify writes the summary of a verification, if it has a model."""
        verifier = self.runtime.verifier
        if verifier is None or not verifier.models():
            return None
        task = await self._task(
            checked.case_id,
            checked.site_id,
            "verify",
            checked.id,
            None,
            "verification",
            datetime.now(UTC),
        )
        job = VerifyJob(checked.site_id, checked.case_id, checked.id, task_id=task.id)
        if not verifier.enqueue(job):
            await self.done(task.id, None, "queue_full")
        return task

    async def after_verification(self, checked: CaseVerification) -> CaseTask | None:
        """Still present: the role ``response`` is asked once more, with what the
        verification found (a neighbour taking over after a ban). Once per verification."""
        if checked.verdict != "still_present" or checked.response_task_id is not None:
            return None
        responder = self.runtime.responder
        if responder is None or not responder.models():
            return None
        async with self.runtime.sessionmaker() as s:
            case = await s.get(Case, checked.case_id)
            if case is None or case.state not in cases.ACTIVE:
                return None
            if await self._waiting(s, case.site_id, case.id):
                return None
            links = list(
                await s.scalars(
                    select(CaseLink.ref)
                    .where(CaseLink.case_id == case.id, CaseLink.kind == cases.EPISODE)
                    .order_by(CaseLink.added_at)
                )
            )
        now = datetime.now(UTC)
        for first in links:
            assessed = await self._latest(checked.site_id, first, INVESTIGATION)
            if assessed is None or assessed.status != "ok":
                assessed = await self._latest(checked.site_id, first, TRIAGE)
            if assessed is None or assessed.status != "ok":
                continue
            task = await self._task(
                checked.case_id,
                checked.site_id,
                "response",
                first,
                assessed.id,
                "verification",
                now,
            )
            async with self.runtime.sessionmaker.begin() as s:
                row = await s.get(CaseVerification, checked.id)
                if row is not None:
                    row.response_task_id = task.id
            job = ResponseJob(
                checked.site_id,
                checked.case_id,
                first,
                assessed.id,
                task_id=task.id,
                verification=verification.for_model(checked),
            )
            if not responder.enqueue(job):
                await self.done(task.id, None, "queue_full")
            return task
        return None

    async def _waiting(self, s: Any, site_id: str, case_id: str) -> bool:
        busy = await s.scalar(
            select(func.count())
            .select_from(CaseTask)
            .where(CaseTask.case_id == case_id, CaseTask.state.in_(WAITING))
        )
        if busy:
            return True
        on_site = await s.scalar(
            select(func.count())
            .select_from(CaseTask)
            .where(CaseTask.site_id == site_id, CaseTask.state.in_(WAITING))
        )
        return bool((on_site or 0) >= MAX_PER_SITE)

    async def _latest(self, site_id: str, first: str, role: str) -> AiTriage | None:
        async with self.runtime.sessionmaker() as s:
            return await s.scalar(
                select(AiTriage)
                .where(
                    AiTriage.site_id == site_id,
                    AiTriage.first_event_id == first,
                    AiTriage.role == role,
                    AiTriage.status.in_(("ok", "running")),
                )
                .order_by(AiTriage.created_at.desc())
                .limit(1)
            )

    async def _triage_next(
        self,
        site_id: str,
        case_id: str,
        first: str,
        tried: set[tuple[str, str]],
        why: str,
        now: datetime,
    ) -> CaseTask | None:
        if ("triage", first) in tried:
            return None  # one triage per episode and hour, whatever came of it
        head = await episode_head(self.runtime, first)
        if head is None:
            return None  # the events are gone with retention
        last = await self._latest(site_id, first, TRIAGE)
        if last is not None and {e.id for e in head.events} <= set(last.event_ids or []):
            return None  # nothing new since the last triage
        task = await self._task(case_id, site_id, "triage", first, None, why, now)
        job = TriageJob(site_id, first, "auto", None, task_id=task.id)
        if not self.runtime.triager.enqueue(job):
            await self.done(task.id, None, "queue_full")
        return task

    async def _investigation_next(
        self,
        site_id: str,
        case_id: str,
        first: str,
        investigated: set[str | None],
        why: str,
        now: datetime,
    ) -> CaseTask | None:
        triage = await self._latest(site_id, first, TRIAGE)
        if (
            triage is None
            or triage.status != "ok"
            or (triage.answer or {}).get("hypothesis") not in INTRUSION
            or triage.id in investigated
        ):
            return None
        async with self.runtime.sessionmaker() as s:
            asked = await s.scalar(
                select(func.count())
                .select_from(CaseTask)
                .where(CaseTask.case_id == case_id, CaseTask.based_on == triage.id)
            )
        if asked:
            return None  # this triage was already handed on, whatever came of it
        last = await self._latest(site_id, first, INVESTIGATION)
        if last is not None and set(triage.event_ids or []) <= set(last.event_ids or []):
            return None
        task = await self._task(case_id, site_id, "investigation", first, triage.id, why, now)
        job = InvestigationJob(site_id, triage.id, None, task_id=task.id)
        refused = await self.runtime.investigator.request(job, now)
        if refused is not None:
            await self.done(task.id, None, refused)
        return task

    async def _task(
        self,
        case_id: str,
        site_id: str,
        kind: str,
        first: str,
        based_on: str | None,
        why: str,
        now: datetime,
    ) -> CaseTask:
        task = CaseTask(
            case_id=case_id,
            site_id=site_id,
            kind=kind,
            episode=first,
            based_on=based_on,
            wake=why[:24],
            state="queued",
            created_at=now,
        )
        async with self.runtime.sessionmaker.begin() as s:
            s.add(task)
        return task

    # --- results -------------------------------------------------------------------------

    async def done(self, task_id: str, row: AiTriage | None, refused: str | None = None) -> None:
        """A role finished a task (``row`` is what it wrote) or could not start it."""
        async with self.runtime.sessionmaker.begin() as s:
            task = await s.get(CaseTask, task_id)
            if task is None or task.state not in WAITING:
                return
            task.finished_at = datetime.now(UTC)
            if row is None:
                task.state, task.reason = "skipped", (refused or "nothing_to_do")[:40]
            else:
                task.ai_triage_id = row.id
                task.state = {"ok": "done", "failed": "failed"}.get(row.status, "skipped")
                task.reason = row.reason
            case_id = task.case_id
            changed = row is not None and row.status == "ok"
        # only a new answer changes what the case needs; anything else waits for the
        # next sweep, so a role that declines can never loop
        if changed:
            await self.wake(case_id, "task_done")

    async def wanted(self, task_id: str) -> bool:
        """The task still waits: its case has not ended meanwhile (ADR 0071)."""
        async with self.runtime.sessionmaker() as s:
            task = await s.get(CaseTask, task_id)
        return task is not None and task.state in WAITING

    async def recover(self) -> int:
        """Tasks left waiting by a stop are failed; their cases wake at the next sweep."""
        async with self.runtime.sessionmaker.begin() as s:
            result = await s.execute(
                update(CaseTask)
                .where(CaseTask.state.in_(WAITING))
                .values(state="failed", reason="interrupted", finished_at=datetime.now(UTC))
            )
        return int(getattr(result, "rowcount", 0) or 0)

    async def expire(self, now: datetime | None = None) -> int:
        """Proposals nobody decided on within their time expire (ADR 0007)."""
        now = now or datetime.now(UTC)
        async with self.runtime.sessionmaker() as s:
            due = list(
                await s.scalars(
                    select(ActionProposal).where(
                        ActionProposal.state == "proposed", ActionProposal.expires_at < now
                    )
                )
            )
        for p in due:
            async with chain.chain_lock(p.site_id), self.runtime.sessionmaker.begin() as s:
                row = await s.get(ActionProposal, p.id)
                if row is None or row.state != "proposed":
                    continue
                row.state, row.decided_at = "expired", now
                await self.runtime.writer.append_audit_in(
                    s,
                    chain_id=row.site_id,
                    site_id=row.site_id,
                    actor_type="system",
                    actor_id="cases",
                    action="proposal.expired",
                    subject=f"case:{row.case_id}",
                    details={"proposal": row.id, "action": row.action},
                )
        return len(due)

    async def sweep(self) -> int:
        """Wake every case that is not closed: new events in its episodes, a task that
        can run now that a limit has passed. Returns the tasks dispatched."""
        await self.expire()
        dispatched = 0
        now = datetime.now(UTC)
        for checked in await verification.due(self.runtime, now):
            await self.summarise(checked)
        async with self.runtime.sessionmaker() as s:
            unanswered = list(  # a case busy now gets its turn at a later sweep
                await s.scalars(
                    select(CaseVerification).where(
                        CaseVerification.verdict == "still_present",
                        CaseVerification.response_task_id.is_(None),
                        CaseVerification.done_at >= now - RETRY_AFTER * 24,
                    )
                )
            )
        for checked in unanswered:
            if await self.after_verification(checked) is not None:
                dispatched += 1
        async with self.runtime.sessionmaker() as s:
            ids = list(
                await s.scalars(
                    select(Case.id)
                    .where(Case.state.in_(cases.ACTIVE))
                    .order_by(Case.updated_at.desc())
                    .limit(MAX_SWEEP)
                )
            )
        for case_id in ids:
            if self.runtime.stopping.is_set():
                break
            if await self.wake(case_id, "sweep") is not None:
                dispatched += 1
        return dispatched

    async def tasks(self, case_id: str) -> list[dict[str, Any]]:
        """The case's tasks, newest first, with what each role run cost (for the page)."""
        async with self.runtime.sessionmaker() as s:
            rows = list(
                await s.scalars(
                    select(CaseTask)
                    .where(CaseTask.case_id == case_id)
                    .order_by(CaseTask.created_at.desc())
                    .limit(50)
                )
            )
            ids = [r.ai_triage_id for r in rows if r.ai_triage_id]
            records = (
                {a.id: a for a in await s.scalars(select(AiTriage).where(AiTriage.id.in_(ids)))}
                if ids
                else {}
            )
            checks = await _checks(s, ids)
        out = []
        for t in rows:
            a = records.get(t.ai_triage_id or "")
            out.append(
                {
                    "id": t.id,
                    "kind": t.kind,
                    "episode": t.episode,
                    "wake": t.wake,
                    "state": t.state,
                    "reason": t.reason,
                    "created_at": t.created_at,
                    "finished_at": t.finished_at,
                    "seconds": (t.finished_at - t.created_at).total_seconds()
                    if t.finished_at
                    else None,
                    "model": a.model if a else None,
                    "connection": a.connection if a else None,
                    "location": a.location_reported or (a.location_requested if a else None)
                    if a
                    else None,
                    "tokens": (a.input_tokens + a.output_tokens) if a else None,
                    "checks": checks.get(t.ai_triage_id or "", 0),
                    "hypothesis": ((a.answer or {}).get("hypothesis") if a else None),
                }
            )
        return out

    async def held(self, case_id: str) -> str | None:
        """Why nothing runs for a case that could use it, as a code; None otherwise."""
        if not self.runtime.triager.configured():
            return "no_model"
        now = datetime.now(UTC)
        async with self.runtime.sessionmaker() as s:
            recent = await s.scalar(
                select(func.count())
                .select_from(CaseTask)
                .where(CaseTask.case_id == case_id, CaseTask.created_at >= now - RETRY_AFTER)
            )
        return "hourly_limit" if (recent or 0) >= MAX_TASKS_PER_HOUR else None


async def _checks(s: Any, ids: Iterable[str]) -> dict[str, int]:
    from teufelsberg.db.models import AiCheck

    ids = list(ids)
    if not ids:
        return {}
    rows = await s.execute(
        select(AiCheck.investigation_id, func.count())
        .where(AiCheck.investigation_id.in_(ids))
        .group_by(AiCheck.investigation_id)
    )
    return {str(k): int(n) for k, n in rows.all()}
