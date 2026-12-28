# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Is the problem still there? (ADR 0071, point 5, step 5)

A verification falls due:
- after an action ran: one hour after it started, never after the action ends;
- after a fix a person declared on the case, at the window they chose;
- when a person approved ``schedule_verification``.

Then the code reads the evidence of the window, for the targets (the action's, or the
outside actors of the case's episodes) and their neighbours (the same /24 or the same
organisation, as the product counts them):
- activity that was not blocked, or a correlation that fired again: ``still_present``;
- no such activity while the sources were alive the whole window: ``fixed``;
- otherwise (a source stale or silent in the window): ``cannot_confirm``. Silence is
  not safety: quiet without live sources proves nothing.
Attempts that were blocked are counted and shown; they do not make it still present.

A model may later write the summary and only make the verdict more cautious; nothing
here needs one. ``still_present`` asks the role ``response`` once more, with what the
verification found, so that a neighbour taking over after a ban can be answered.
``fixed`` never closes the case: the page says it can be closed.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any, Literal

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from structlog import get_logger

from teufelsberg import cases
from teufelsberg.db.models import (
    ActionExecution,
    AiTriage,
    Case,
    CaseLink,
    CaseVerification,
    ConfidenceChange,
    Event,
    SiteState,
)
from teufelsberg.evidence import chain
from teufelsberg.i18n import N_
from teufelsberg.neighbours import network_key
from teufelsberg.network_context import organisation_of, proxy_of
from teufelsberg.outcome import outcome

if TYPE_CHECKING:
    from teufelsberg.runtime import Runtime

log = get_logger(__name__)

AFTER_ACTION = timedelta(hours=1)
FIX_WINDOWS_H = (1, 4, 24, 168)
SCHEDULED = timedelta(hours=4)
MAX_EVENTS = 50_000  # events read in one window
MAX_TARGETS = 20
VERDICTS = ("still_present", "fixed", "cannot_confirm")
FIX_KINDS = {
    "patched": N_("A patch or an update was applied"),
    "credential_changed": N_("A password or a key was changed"),
    "config_changed": N_("A setting was corrected"),
    "host_cleaned": N_("A device was cleaned or rebuilt"),
    "other": N_("Something else"),
}


class VerificationError(ValueError):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


class FixIn(BaseModel):
    """A fix a person declares on a case; their words stay in seetact (a case note)."""

    model_config = ConfigDict(extra="forbid")
    kind: Literal["patched", "credential_changed", "config_changed", "host_cleaned", "other"]
    window_hours: Literal[1, 4, 24, 168] = 24
    note: str | None = Field(default=None, max_length=cases.MAX_NOTE)


class LookIn(BaseModel):
    """A later look a person asks for, with nothing declared."""

    model_config = ConfigDict(extra="forbid")
    window_hours: Literal[1, 4, 24, 168] = 4


# --- scheduling ----------------------------------------------------------------------------


async def after_action(
    runtime: Runtime, s: AsyncSession, execution: ActionExecution, now: datetime
) -> CaseVerification | None:
    """In the transaction that records an action in place: look again an hour later."""
    if execution.dry_run or execution.scope not in ("ip", "range"):
        return None
    window = min(AFTER_ACTION, timedelta(seconds=execution.duration_s))
    row = CaseVerification(
        case_id=execution.case_id,
        site_id=execution.site_id,
        kind="action",
        execution_id=execution.id,
        target_ref=execution.target_ref,
        window_start=now,
        due_at=now + window,
        state="pending",
        created_at=now,
    )
    s.add(row)
    await s.flush()
    await _audit(runtime, s, row, "verification.scheduled", None)
    return row


async def schedule(
    runtime: Runtime,
    s: AsyncSession,
    case: Case,
    *,
    kind: str,
    window: timedelta,
    user_id: str | None,
    now: datetime,
    fix_kind: str | None = None,
    note_id: str | None = None,
) -> CaseVerification:
    row = CaseVerification(
        case_id=case.id,
        site_id=case.site_id,
        kind=kind,
        fix_kind=fix_kind,
        note_id=note_id,
        window_start=now,
        due_at=now + window,
        state="pending",
        created_by=user_id,
        created_at=now,
    )
    s.add(row)
    await s.flush()
    await _audit(runtime, s, row, "verification.scheduled", user_id)
    return row


async def declare_fix(
    runtime: Runtime, case_id: str, body: FixIn, user_id: str
) -> CaseVerification:
    """A person says what they fixed; seetact looks again after the window they chose."""
    now = datetime.now(UTC)
    async with runtime.sessionmaker() as s:
        case = await s.get(Case, case_id)
    if case is None:
        raise VerificationError(404, "case not found")
    if case.state not in cases.ACTIVE:
        raise VerificationError(409, "the case is not open")
    try:
        async with chain.chain_lock(case.site_id), runtime.sessionmaker.begin() as s:
            current = await s.get(Case, case_id)
            assert current is not None
            note_id = None
            if body.note and body.note.strip():
                note = await cases.add_note(
                    runtime, s, current, cases.Actor(user_id), body.note.strip(), now
                )
                note_id = note.id
            return await schedule(
                runtime,
                s,
                current,
                kind="fix",
                window=timedelta(hours=body.window_hours),
                user_id=user_id,
                now=now,
                fix_kind=body.kind,
                note_id=note_id,
            )
    except cases.CaseError as exc:
        raise VerificationError(exc.status, str(exc)) from None


# --- reading the evidence --------------------------------------------------------------------


async def _targets(runtime: Runtime, s: AsyncSession, row: CaseVerification) -> list[str]:
    """The addresses to look at: the action's, or the outside actors of the episodes."""
    if row.target_ref:
        value = await runtime.vault.resolve(s, row.target_ref)
        return [value] if value else []
    firsts = list(
        await s.scalars(
            select(CaseLink.ref).where(
                CaseLink.case_id == row.case_id, CaseLink.kind == cases.EPISODE
            )
        )
    )
    if not firsts:
        return []
    actors = await s.scalars(
        select(Event.actor)
        .where(
            Event.site_id == row.site_id,
            Event.id.in_(firsts),
            Event.actor.is_not(None),
            Event.actor_internal.is_(False),
        )
        .distinct()
        .limit(MAX_TARGETS)
    )
    return [a for a in actors if a]


async def _fresh(s: AsyncSession, site_id: str, start: datetime) -> bool:
    """The sources were alive the whole window: confidence ok now, and never other than
    ok since the window started."""
    state = await s.get(SiteState, site_id)
    if state is None or state.confidence != "ok":
        return False
    worse = await s.scalar(
        select(ConfidenceChange.id)
        .where(
            ConfidenceChange.site_id == site_id,
            ConfidenceChange.at >= start,
            ConfidenceChange.to_state != "ok",
        )
        .limit(1)
    )
    return worse is None


async def check(runtime: Runtime, row: CaseVerification, now: datetime) -> dict[str, Any]:
    """The checks of the window, as counts and rule ids (no address), and the verdict."""
    from teufelsberg.events_api import _correlations_by_event

    start = row.window_start if row.window_start.tzinfo else row.window_start.replace(tzinfo=UTC)
    async with runtime.sessionmaker() as s:
        targets = await _targets(runtime, s, row)
        fresh = await _fresh(s, row.site_id, start)
        execution = await s.get(ActionExecution, row.execution_id) if row.execution_id else None
        events = list(
            (
                await s.execute(
                    select(Event.id, Event.actor, Event.type, Event.attributes)
                    .where(
                        Event.site_id == row.site_id,
                        Event.received_at >= start,
                        Event.received_at <= now,
                        Event.actor.is_not(None),
                        Event.actor_internal.is_(False),
                        Event.category != "self",
                    )
                    .limit(MAX_EVENTS + 1)
                )
            ).all()
        )

    def org(ip: str) -> Any:
        return organisation_of(runtime, row.site_id, ip)

    hits, _cut = await _correlations_by_event(runtime, {row.site_id}, start, now)
    return judge(
        targets,
        events,
        hits,
        fresh=fresh,
        org=org,
        is_proxy=lambda ip: proxy_of(runtime, ip),
        action_state=execution.state if execution is not None else None,
        window_s=int((now - start).total_seconds()),
    )


def judge(
    targets: list[str],
    events: list[Any],
    hits: dict[str, list[dict[str, Any]]],
    *,
    fresh: bool,
    org: Callable[[str], Any],
    is_proxy: Callable[[str], Any],
    action_state: str | None,
    window_s: int,
) -> dict[str, Any]:
    """The verdict of a window, from its events ``(id, actor, type, attributes)`` and the
    correlation hits by event; ``seetact ai eval --role verify`` judges scenarios the
    same way."""
    keys = {k for k in (network_key(t, org) for t in targets) if k is not None}
    target_set = set(targets)
    mine: dict[str, dict[str, int]] = {
        "target": {"blocked": 0, "active": 0},
        "neighbours": {"blocked": 0, "active": 0},
    }
    neighbour_actors: set[str] = set()
    types: set[str] = set()
    involved: set[str] = set()
    for event_id, actor, kind, attributes in events[:MAX_EVENTS]:
        if actor in target_set:
            who = "target"
        elif keys and not is_proxy(actor) and network_key(actor, org) in keys:
            who = "neighbours"
            neighbour_actors.add(actor)
        else:
            continue
        involved.add(event_id)
        blocked = outcome(attributes or {}) == "blocked"
        mine[who]["blocked" if blocked else "active"] += 1
        if not blocked:
            types.add(str(kind)[:80])
    rules = sorted({h["rule"] for event_id in involved for h in hits.get(event_id, [])})
    still = mine["target"]["active"] > 0 or mine["neighbours"]["active"] > 0 or bool(rules)
    if not targets:
        verdict = "cannot_confirm"
    elif still:
        verdict = "still_present"
    elif fresh:
        verdict = "fixed"
    else:
        verdict = "cannot_confirm"
    return {
        "verdict": verdict,
        "targets": len(targets),
        "target": mine["target"],
        "neighbours": {**mine["neighbours"], "addresses": len(neighbour_actors)},
        "types": sorted(types)[:20],
        "rules": rules[:20],
        "sources_alive": fresh,
        "action_state": action_state,
        "cut": len(events) > MAX_EVENTS,
        "window_s": window_s,
    }


# --- falling due -----------------------------------------------------------------------------


async def due(runtime: Runtime, now: datetime) -> list[CaseVerification]:
    """Verifications whose window ended: checked, recorded and audited."""
    async with runtime.sessionmaker() as s:
        rows = list(
            await s.scalars(
                select(CaseVerification)
                .where(CaseVerification.state == "pending", CaseVerification.due_at <= now)
                .order_by(CaseVerification.due_at)
                .limit(20)
            )
        )
    done: list[CaseVerification] = []
    for row in rows:
        found = await check(runtime, row, now)
        async with chain.chain_lock(row.site_id), runtime.sessionmaker.begin() as s:
            current = await s.get(CaseVerification, row.id)
            if current is None or current.state != "pending":
                continue
            current.state, current.done_at = "done", now
            current.verdict, current.verdict_by = found["verdict"], "evidence"
            current.checks = found
            await _audit(runtime, s, current, "verification.done", None, checks=found)
            done.append(current)
    return done


async def _audit(
    runtime: Runtime,
    s: AsyncSession,
    row: CaseVerification,
    action: str,
    user_id: str | None,
    **extra: Any,
) -> None:
    await runtime.writer.append_audit_in(
        s,
        chain_id=row.site_id,
        site_id=row.site_id,
        actor_type="user" if user_id else "system",
        actor_id=user_id or "verification",
        action=action,
        subject=f"case:{row.case_id}",
        details={
            "verification": row.id,
            "kind": row.kind,
            "execution": row.execution_id,
            "target": row.target_ref,
            "fix": row.fix_kind,
            "due_at": row.due_at.isoformat(),
            "verdict": row.verdict,
            **extra,
        },
    )


def for_model(row: CaseVerification) -> dict[str, Any]:
    """What the role ``response`` reads of a verification: counts, rules, no address."""
    c = row.checks or {}
    return {
        "verdict": row.verdict,
        "after": row.kind,
        "window_minutes": int(c.get("window_s", 0)) // 60,
        "target_active": int((c.get("target") or {}).get("active", 0)),
        "target_blocked": int((c.get("target") or {}).get("blocked", 0)),
        "neighbours_active": int((c.get("neighbours") or {}).get("active", 0)),
        "neighbour_addresses": int((c.get("neighbours") or {}).get("addresses", 0)),
        "rules": list(c.get("rules") or [])[:20],
    }


def view(row: CaseVerification) -> dict[str, Any]:
    return {
        "id": row.id,
        "kind": row.kind,
        "fix_kind": row.fix_kind,
        "execution": row.execution_id,
        "state": row.state,
        "verdict": row.verdict,
        "verdict_by": row.verdict_by,
        "checks": row.checks or {},
        "due_at": row.due_at.isoformat(),
        "done_at": row.done_at.isoformat() if row.done_at else None,
        "created_by": row.created_by,
    }


async def of_case(runtime: Runtime, case_id: str) -> list[dict[str, Any]]:
    async with runtime.sessionmaker() as s:
        rows = list(
            await s.scalars(
                select(CaseVerification)
                .where(CaseVerification.case_id == case_id)
                .order_by(CaseVerification.created_at.desc())
                .limit(50)
            )
        )
        ids = [r.ai_id for r in rows if r.ai_id]
        answers = {
            a.id: a
            for a in (await s.scalars(select(AiTriage).where(AiTriage.id.in_(ids))) if ids else [])
        }
    out = []
    for r in rows:
        item = view(r)
        ai = answers.get(r.ai_id or "")
        # the role verify's summary (model text, shown as such), when it answered
        item["summary"] = (
            str((ai.answer or {}).get("summary") or "")[:400]
            if ai is not None and ai.status == "ok"
            else None
        )
        item["summary_model"] = ai.model if ai is not None else None
        out.append(item)
    return out
