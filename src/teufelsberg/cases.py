# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Cases (ADR 0071): the unit of work, and the incident register of ADR 0008.

A case moves ``draft`` → ``open`` → ``contained`` → ``closed``, or ``draft`` →
``discarded``. A closed case can be opened again, and a contained one too, when
something new turns up; a discarded one goes back to a draft (ADR 0075).

- **Draft and incident.** A draft is not an incident. It becomes one when a person opens
  it and gives the time the organisation became aware (``became_aware_at``), which the
  regulatory clocks start from.
- **Episodes.** A case holds episodes, named by their first event (ADR 0037). An
  episode belongs to at most one case that is not closed or discarded.
- **Notes.** A person's notes are added, never edited.
- **Audit.** Every change goes on the site's audit chain. The title, the question, the
  reasons and the notes go there only as vault tokens (ADR 0012).

This module holds the rules; ``cases_api`` and ``web.cases`` call it, and the case
coordinator will too (ADR 0071).
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any, Literal

from sqlalchemy import func, select
from sqlalchemy import update as sql_update
from sqlalchemy.ext.asyncio import AsyncSession

from teufelsberg.db.models import ActionProposal, Case, CaseLink, CaseNote, CaseTask
from teufelsberg.i18n import N_
from teufelsberg.vault import PII

if TYPE_CHECKING:
    from teufelsberg.runtime import Runtime

STATES = ("draft", "open", "contained", "closed", "discarded")
ACTIVE = frozenset({"draft", "open", "contained"})
TRANSITIONS: dict[str, frozenset[str]] = {
    "draft": frozenset({"open", "discarded"}),
    "open": frozenset({"contained", "closed"}),
    "contained": frozenset({"open", "closed"}),
    "closed": frozenset({"open"}),
    "discarded": frozenset({"draft"}),  # a decision taken in two clicks can be taken back
}
ENDED_STATES = frozenset({"closed", "discarded"})
# how a case ended, from a closed list (ADR 0075); the reason in words is optional
OUTCOMES = {
    "harmless_activity": N_("Harmless activity"),
    "attempt_blocked": N_("Attempt blocked"),
    "incident_resolved": N_("Incident resolved"),
    "false_alarm": N_("False alarm"),
    "duplicate": N_("Duplicate"),
}
# did a person expect the activity: what seetact cannot know (ADR 0075)
EXPECTED = ("yes", "no", "unknown")
# how the step *Contain* ended
STOPPED, NOTHING = "stopped", "nothing"
STEPS = ("assess", "contain", "verify", "close")
# a draft was never an incident, so it cannot end as a resolved one
OUTCOMES_OF: dict[str, tuple[str, ...]] = {
    "closed": tuple(OUTCOMES),
    "discarded": tuple(o for o in OUTCOMES if o != "incident_resolved"),
}
STATE_LABELS = {
    "draft": N_("Draft"),
    "open": N_("Open"),
    "contained": N_("Contained"),
    "closed": N_("Closed"),
    "discarded": N_("Discarded"),
}
EPISODE = "episode"
MAX_TITLE = 200
MAX_QUESTION = 1000
MAX_REASON = 500
MAX_NOTE = 4000
MAX_LINKS = 50  # episodes in one case
MAX_NOTES = 500  # notes on one case
MAX_ACTIVE = 500  # cases not closed or discarded, per site
AWARE_BACK = timedelta(days=30)  # how far back "became aware" may be put


class CaseError(Exception):
    """A request the rules refuse: ``status`` is the HTTP answer, ``message`` says why."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


def _text(value: str | None, limit: int, what: str, required: bool = False) -> str | None:
    s = " ".join((value or "").split()) if what != "note" else (value or "").strip()
    if required and not s:
        raise CaseError(422, f"the {what} is empty")
    if len(s) > limit:
        raise CaseError(422, f"the {what} is longer than {limit} characters")
    return s or None


def aware_at(value: datetime | None, now: datetime) -> datetime:
    """When the organisation became aware: now, or a time a person gives, never in the
    future and not more than 30 days back."""
    if value is None:
        return now
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    if value > now + timedelta(minutes=5):
        raise CaseError(422, "the time of awareness is in the future")
    if value < now - AWARE_BACK:
        raise CaseError(422, "the time of awareness is more than 30 days ago")
    return value


@dataclass(frozen=True)
class Actor:
    """Who changes a case: a person (``user_id``) or seetact itself (``None``)."""

    user_id: str | None

    @property
    def audit(self) -> tuple[Literal["user", "system"], str]:
        return ("user", self.user_id) if self.user_id else ("system", "cases")


async def _audit(
    runtime: Runtime, s: AsyncSession, case: Case, by: Actor, action: str, **details: Any
) -> None:
    kind, who = by.audit
    await runtime.writer.append_audit_in(
        s,
        chain_id=case.site_id,
        site_id=case.site_id,
        actor_type=kind,
        actor_id=who,
        action=f"case.{action}",
        subject=f"case:{case.id}",
        details=details,
    )


async def active_case_of(s: AsyncSession, site_id: str, first_event_id: str) -> Case | None:
    """The case, not closed or discarded, that holds this episode."""
    return (
        await s.execute(
            select(Case)
            .join(CaseLink, CaseLink.case_id == Case.id)
            .where(
                CaseLink.site_id == site_id,
                CaseLink.kind == EPISODE,
                CaseLink.ref == first_event_id,
                Case.state.in_(ACTIVE),
            )
            .limit(1)
        )
    ).scalar_one_or_none()


async def active_cases_of(
    s: AsyncSession, site_id: str, first_event_ids: Sequence[str]
) -> list[dict[str, Any]]:
    """The cases, not closed or discarded, that hold any of these episodes, and how many
    of them each holds."""
    found = await s.execute(
        select(Case.id, Case.title, func.count())
        .join(CaseLink, CaseLink.case_id == Case.id)
        .where(
            CaseLink.site_id == site_id,
            CaseLink.kind == EPISODE,
            CaseLink.ref.in_(list(first_event_ids)),
            Case.state.in_(ACTIVE),
        )
        .group_by(Case.id, Case.title)
        .order_by(func.count().desc(), Case.id)
    )
    return [{"id": i, "title": title, "episodes": n} for i, title, n in found.all()]


async def _link(
    runtime: Runtime, s: AsyncSession, case: Case, first_event_id: str, by: Actor, now: datetime
) -> CaseLink:
    held = await active_case_of(s, case.site_id, first_event_id)
    if held is not None and held.id != case.id:
        raise CaseError(409, "this episode is already in another case")
    existing = (
        await s.execute(
            select(CaseLink).where(
                CaseLink.case_id == case.id,
                CaseLink.kind == EPISODE,
                CaseLink.ref == first_event_id,
            )
        )
    ).scalar_one_or_none()
    if existing is not None:
        return existing
    count = await s.scalar(
        select(func.count()).select_from(CaseLink).where(CaseLink.case_id == case.id)
    )
    if (count or 0) >= MAX_LINKS:
        raise CaseError(409, f"a case holds at most {MAX_LINKS} episodes")
    link = CaseLink(
        case_id=case.id,
        site_id=case.site_id,
        kind=EPISODE,
        ref=first_event_id,
        added_by=by.user_id,
        added_at=now,
    )
    s.add(link)
    await _audit(runtime, s, case, by, "episode_added", episode=first_event_id)
    return link


async def create(
    runtime: Runtime,
    s: AsyncSession,
    site_id: str,
    by: Actor,
    *,
    title: str,
    question: str | None = None,
    state: str = "open",
    became_aware_at: datetime | None = None,
    episode: str | None = None,
    origin: str = "person",
    now: datetime | None = None,
) -> Case:
    """A new case, open (a person's default) or a draft; with its first episode."""
    now = now or datetime.now(UTC)
    if state not in ("draft", "open"):
        raise CaseError(422, "a new case is a draft or open")
    active = await s.scalar(
        select(func.count())
        .select_from(Case)
        .where(Case.site_id == site_id, Case.state.in_(ACTIVE))
    )
    if (active or 0) >= MAX_ACTIVE:
        raise CaseError(409, f"a site holds at most {MAX_ACTIVE} cases not closed")
    case = Case(
        site_id=site_id,
        state=state,
        title=_text(title, MAX_TITLE, "title", required=True),
        question=_text(question, MAX_QUESTION, "question"),
        origin=origin,
        created_by=by.user_id,
        created_at=now,
        updated_at=now,
        became_aware_at=aware_at(became_aware_at, now) if state == "open" else None,
    )
    s.add(case)
    await s.flush()
    await _audit(
        runtime,
        s,
        case,
        by,
        "created",
        state=state,
        origin=origin,
        # a person's words as a token; seetact's own title is not personal data
        title=PII("note", case.title) if by.user_id else case.title,
        became_aware_at=case.became_aware_at.isoformat() if case.became_aware_at else None,
    )
    if episode is not None:
        await _link(runtime, s, case, episode, by, now)
    return case


async def get(s: AsyncSession, site_ids: set[str], case_id: str) -> Case:
    """A case of one of these sites; 404 for any other (ADR 0062)."""
    case = await s.get(Case, case_id)
    if case is None or case.site_id not in site_ids:
        raise CaseError(404, "case not found")
    return case


async def change_state(
    runtime: Runtime,
    s: AsyncSession,
    case: Case,
    by: Actor,
    state: str,
    *,
    outcome: str | None = None,
    reason: str | None = None,
    became_aware_at: datetime | None = None,
    nothing_to_contain: bool = False,
    assessed: dict[str, Any] | None = None,
    now: datetime | None = None,
) -> Case:
    """Move a case to ``state``. Ending it needs an outcome from the list; a reason in words
    is optional. Opening it again clears both: the audit chain keeps what they were.
    ``assessed`` is what seetact knew when a person decided on a draft."""
    now = now or datetime.now(UTC)
    if state not in TRANSITIONS.get(case.state, frozenset()):
        raise CaseError(409, f"a {case.state} case cannot become {state}")
    if state in ENDED_STATES:
        if outcome is None:
            raise CaseError(422, "say how the case ended: the outcome is missing")
        if outcome not in OUTCOMES_OF[state]:
            raise CaseError(422, f"a {state} case cannot end as {outcome}")
    elif outcome is not None:
        raise CaseError(422, "only a case that ends has an outcome")
    if nothing_to_contain and state != "contained":
        raise CaseError(422, "nothing_to_contain goes with the state contained")
    why = _text(reason, MAX_REASON, "reason")
    if case.state in ENDED_STATES:
        await _free_episodes(s, case)
    before = case.state
    if state == "open" and case.became_aware_at is None:
        case.became_aware_at = aware_at(became_aware_at, now)
    if state == "contained":
        case.contained_at = now
        case.containment = NOTHING if nothing_to_contain else STOPPED
    if state in ENDED_STATES:
        case.closed_at = now
        case.outcome = outcome
        case.reason = why
    elif state in ("open", "draft"):
        case.closed_at = case.outcome = case.reason = None  # opened again
    if before == "draft" and assessed is not None:
        case.assessed = assessed
    case.state = state
    case.updated_at = now
    if state in ENDED_STATES:
        await _wind_down(runtime, s, case, state, now)
    await _audit(
        runtime,
        s,
        case,
        by,
        "state_changed",
        before=before,
        after=state,
        outcome=outcome,
        containment=case.containment if state == "contained" else None,
        reason=PII("note", why) if why else None,
        became_aware_at=case.became_aware_at.isoformat() if case.became_aware_at else None,
    )
    return case


async def _free_episodes(s: AsyncSession, case: Case) -> None:
    """A case that comes back takes its episodes back: refuse when another case that is
    not over holds one of them now."""
    refs = list(
        await s.scalars(
            select(CaseLink.ref).where(CaseLink.case_id == case.id, CaseLink.kind == EPISODE)
        )
    )
    for ref in refs:
        held = await active_case_of(s, case.site_id, ref)
        if held is not None and held.id != case.id:
            raise CaseError(409, "an episode of this case is now in another case")


def step_of(state: str, verifications: list[dict[str, Any]]) -> str | None:
    """The step a case is at (ADR 0075), from what it records; None when it is over.
    ``verifications`` are newest first."""
    if state in ENDED_STATES:
        return None
    if state == "draft":
        return "assess"
    if state == "open":
        return "contain"
    newest = verifications[0] if verifications else None
    return "close" if newest is not None and newest["verdict"] == "fixed" else "verify"


ENDED = "case_ended"  # the reason of what a case that ended no longer waits for


async def _wind_down(
    runtime: Runtime, s: AsyncSession, case: Case, state: str, now: datetime
) -> None:
    """A case that ends leaves nothing waiting: its tasks not yet run are skipped, and
    the proposals nobody decided on are withdrawn (ADR 0072). Decisions already taken
    stay as they are; opening the case again brings nothing back."""
    await s.execute(
        sql_update(CaseTask)
        .where(CaseTask.case_id == case.id, CaseTask.state == "queued")
        .values(state="skipped", reason=ENDED, finished_at=now)
    )
    waiting = list(
        await s.scalars(
            select(ActionProposal).where(
                ActionProposal.case_id == case.id, ActionProposal.state == "proposed"
            )
        )
    )
    for p in waiting:
        p.state, p.decided_at = "withdrawn", now
        await runtime.writer.append_audit_in(
            s,
            chain_id=case.site_id,
            site_id=case.site_id,
            actor_type="system",
            actor_id="cases",
            action="proposal.withdrawn",
            subject=f"case:{case.id}",
            details={"proposal": p.id, "action": p.action, "reason": state},
        )


async def update(
    runtime: Runtime,
    s: AsyncSession,
    case: Case,
    by: Actor,
    *,
    title: str | None = None,
    question: str | None = None,
    manager: str | bool | None = False,
    expected: str | None = None,
    now: datetime | None = None,
) -> Case:
    """Change the title, the question, or who manages the case. ``manager`` is a user
    id, ``None`` to leave it unmanaged, or ``False`` to keep it as it is."""
    now = now or datetime.now(UTC)
    changed: dict[str, Any] = {}
    if title is not None:
        case.title = _text(title, MAX_TITLE, "title", required=True) or case.title
        changed["title"] = PII("note", case.title)
    if question is not None:
        case.question = _text(question, MAX_QUESTION, "question")
        changed["question"] = PII("note", case.question) if case.question else None
    if manager is not False:
        case.manager_id = manager if isinstance(manager, str) else None
        changed["manager"] = case.manager_id
    if expected is not None:
        if expected not in EXPECTED:
            raise CaseError(422, "expected is yes, no or unknown")
        if case.state not in ACTIVE:
            raise CaseError(409, "the case is over")
        case.expected = expected
        changed["expected"] = expected
    if not changed:
        return case
    case.updated_at = now
    await _audit(runtime, s, case, by, "updated", **changed)
    return case


async def add_note(
    runtime: Runtime, s: AsyncSession, case: Case, by: Actor, text: str, now: datetime | None = None
) -> CaseNote:
    now = now or datetime.now(UTC)
    body = _text(text, MAX_NOTE, "note", required=True) or ""
    count = await s.scalar(
        select(func.count()).select_from(CaseNote).where(CaseNote.case_id == case.id)
    )
    if (count or 0) >= MAX_NOTES:
        raise CaseError(409, f"a case holds at most {MAX_NOTES} notes")
    note = CaseNote(
        case_id=case.id, site_id=case.site_id, author_id=by.user_id, created_at=now, text=body
    )
    s.add(note)
    case.updated_at = now
    await s.flush()
    await _audit(runtime, s, case, by, "note_added", note=note.id, text=PII("note", body))
    return note


async def add_episode(
    runtime: Runtime,
    s: AsyncSession,
    case: Case,
    by: Actor,
    first_event_id: str,
    now: datetime | None = None,
) -> CaseLink:
    if case.state not in ACTIVE:
        raise CaseError(409, "episodes are added to cases that are not closed")
    case.updated_at = now or datetime.now(UTC)
    return await _link(runtime, s, case, first_event_id, by, case.updated_at)


async def remove_episode(
    runtime: Runtime,
    s: AsyncSession,
    case: Case,
    by: Actor,
    first_event_id: str,
    now: datetime | None = None,
) -> None:
    link = (
        await s.execute(
            select(CaseLink).where(
                CaseLink.case_id == case.id,
                CaseLink.kind == EPISODE,
                CaseLink.ref == first_event_id,
            )
        )
    ).scalar_one_or_none()
    if link is None:
        raise CaseError(404, "this episode is not in the case")
    await s.delete(link)
    case.updated_at = now or datetime.now(UTC)
    await _audit(runtime, s, case, by, "episode_removed", episode=first_event_id)


def view(case: Case, names: dict[str, str] | None = None) -> dict[str, Any]:
    """The case as the API shows it; ``names`` maps user ids to logins."""
    names = names or {}

    def iso(at: datetime | None) -> str | None:
        return at.isoformat() if at else None

    return {
        "id": case.id,
        "state": case.state,
        "title": case.title,
        "question": case.question,
        "origin": case.origin,
        "manager": names.get(case.manager_id or "") if case.manager_id else None,
        "created_by": names.get(case.created_by or "") if case.created_by else None,
        "created_at": iso(case.created_at),
        "updated_at": iso(case.updated_at),
        "became_aware_at": iso(case.became_aware_at),
        "contained_at": iso(case.contained_at),
        "closed_at": iso(case.closed_at),
        "containment": case.containment,
        "expected": case.expected,
        "assessed": case.assessed,
        "outcome": case.outcome,
        "reason": case.reason,
        "next": sorted(TRANSITIONS.get(case.state, frozenset())),
    }
