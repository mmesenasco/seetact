# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Autonomy inside an envelope (ADR 0048, ADR 0072 point 6). Experimental, off by default.

An admin of a site sets in advance, for one *allowed* action, what seetact may do on its
own: from which level, for how long, how often, and when (``mode``):
- ``off`` (default): nothing runs until a person approves;
- ``delay``: the proposal is notified at once; if nobody decides before the delay
  ends, it runs;
- ``at_once``: it runs as soon as every key holds, and the notification says what was
  done, with its undo.
``observe`` records what the envelope would have done and runs nothing.

The keys are checked by code, never by a model (ADR 0048, point 3):
1. an envelope on for the action, and an enabled responder that carries it out;
2. a level of the site at least the envelope's minimum (4 or 5), from the engine;
3. a correlation behind the episode;
4. the proposal of the role ``response`` with the second key ``agrees``;
5. room in the caps: autonomous actions an hour, distinct targets a day (the blast
   radius), and the kill switch on.
The target checks of ADR 0072, point 3, were applied to the proposal and run again
before the execution. A missing key leaves the proposal to a person, with the reason.
Whatever runs goes through the executor: same responder, same timer, same undo.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any, Literal

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from structlog import get_logger

from teufelsberg import actions
from teufelsberg.db.models import ActionProposal, AutonomyEnvelope, Case, SiteState
from teufelsberg.evidence import chain
from teufelsberg.executions import switch_on_in
from teufelsberg.i18n import N_, _

if TYPE_CHECKING:
    from teufelsberg.runtime import Runtime

log = get_logger(__name__)

# ADR 0072's catalogue: the actions that may run inside an envelope (low risk,
# reversible, time-bound); the medium ones are "not yet", the high ones never
ALLOWED = ("block_address", "challenge_address", "block_address_edge")
NOT_YET = ("block_network", "revoke_sessions")
MAX_PER_HOUR = 20
MAX_TARGETS_PER_DAY = 100
DELAY_MIN_S, DELAY_MAX_S = 300, 4 * 3600
Mode = Literal["off", "delay", "at_once"]

REASONS = {
    "no_envelope": N_("No autonomy is set for this action."),
    "no_responder": N_("No enabled responder carries out this action."),
    "level_below": N_("The site's level is below the envelope's minimum."),
    "no_correlation": N_("No correlation is behind the episode."),
    "no_second_key": N_("The second opinion did not agree."),
    "hour_cap": N_("The limit of autonomous actions an hour was reached."),
    "blast_radius": N_("The limit of targets a day was reached."),
    "switch_off": N_("The kill switch is off."),
    "not_allowed": N_("This action never runs on its own."),
}


class AutonomyError(ValueError):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


class EnvelopeIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mode: Mode = "off"
    observe: bool = False
    delay_s: int = Field(default=900, ge=DELAY_MIN_S, le=DELAY_MAX_S)
    min_level: int = Field(default=4, ge=4, le=5)
    duration_s: int | None = Field(default=None, ge=600)  # the responder's default
    max_per_hour: int = Field(default=5, ge=1, le=MAX_PER_HOUR)
    max_targets_per_day: int = Field(default=20, ge=1, le=MAX_TARGETS_PER_DAY)
    revision: int = Field(default=0, ge=0)


def _default_duration(runtime: Runtime, site_id: str, action: str) -> int | None:
    entry = runtime.actuators.for_action(site_id, action)
    return entry.limits(action).default_s if entry is not None else None


def view(row: AutonomyEnvelope | None, action: str) -> dict[str, Any]:
    if row is None:
        return {
            "action": action,
            "mode": "off",
            "observe": False,
            "delay_s": 900,
            "min_level": 4,
            "duration_s": None,
            "max_per_hour": 5,
            "max_targets_per_day": 20,
            "revision": 0,
            "set_by": None,
            "set_at": None,
        }
    return {
        "action": action,
        "mode": row.mode,
        "observe": row.observe,
        "delay_s": row.delay_s,
        "min_level": row.min_level,
        "duration_s": row.duration_s,
        "max_per_hour": row.max_per_hour,
        "max_targets_per_day": row.max_targets_per_day,
        "revision": row.revision,
        "set_by": row.set_by,
        "set_at": row.set_at.isoformat(),
    }


async def envelopes(runtime: Runtime, site_id: str) -> dict[str, AutonomyEnvelope]:
    async with runtime.sessionmaker() as s:
        rows = await s.scalars(select(AutonomyEnvelope).where(AutonomyEnvelope.site_id == site_id))
        return {r.action: r for r in rows}


async def set_envelope(
    runtime: Runtime, site_id: str, action: str, body: EnvelopeIn, user_id: str
) -> dict[str, Any]:
    """Set what seetact may do on its own for one action of one site. Audited; the person
    who sets it owns what runs inside it (ADR 0048, point 7)."""
    if action not in actions.CATALOGUE:
        raise AutonomyError(404, "no such action")
    if action not in ALLOWED:
        raise AutonomyError(
            422,
            f"{action} never runs on its own"
            if action not in NOT_YET
            else f"{action} does not run on its own yet",
        )
    default = _default_duration(runtime, site_id, action)
    if (body.mode != "off" or body.observe) and default is None:
        raise AutonomyError(409, "enable a responder that carries out this action first")
    duration = body.duration_s or default or 4 * 3600
    if default is not None and duration > default:
        raise AutonomyError(422, f"duration_s: at most {default} seconds, the responder's default")
    now = datetime.now(UTC)
    async with chain.chain_lock(site_id), runtime.sessionmaker.begin() as s:
        row = await s.scalar(
            select(AutonomyEnvelope).where(
                AutonomyEnvelope.site_id == site_id, AutonomyEnvelope.action == action
            )
        )
        current = row.revision if row is not None else 0
        if body.revision != current:
            raise AutonomyError(409, "the envelope was changed meanwhile; reload and try again")
        before = view(row, action)
        if row is None:
            row = AutonomyEnvelope(site_id=site_id, action=action, revision=0)
            s.add(row)
        row.mode, row.observe, row.delay_s = body.mode, body.observe, body.delay_s
        row.min_level, row.duration_s = body.min_level, duration
        row.max_per_hour, row.max_targets_per_day = body.max_per_hour, body.max_targets_per_day
        row.revision = current + 1
        row.set_by, row.set_at = user_id, now
        await s.flush()
        shown = view(row, action)
        await runtime.writer.append_audit_in(
            s,
            chain_id=site_id,
            site_id=site_id,
            actor_type="user",
            actor_id=user_id,
            action="autonomy.envelope_changed",
            subject=f"autonomy:{action}",
            details={k: v for k, v in shown.items() if k not in ("set_by", "set_at")}
            | {"widened": widened(before, shown)},
        )
    return shown


MODE_RANK = {"off": 0, "delay": 1, "at_once": 2}


def widened(before: dict[str, Any], after: dict[str, Any]) -> bool:
    """Whether seetact may now do more on its own: a mode that acts sooner, or, while it
    acts, a lower level, a shorter delay, a longer duration or higher limits. Watching
    only (``observe``) acts on nothing. A widened envelope is an event about seetact
    (ADR 0065, amended 2026-12-16); a narrower one stays in the audit chain."""
    rank_before, rank_after = MODE_RANK[before["mode"]], MODE_RANK[after["mode"]]
    if rank_after > rank_before:
        return True
    if rank_after == 0 or rank_after < rank_before:
        return False
    return (
        after["min_level"] < before["min_level"]
        or (rank_after == 1 and after["delay_s"] < before["delay_s"])
        or (after["duration_s"] or 0) > (before["duration_s"] or 0)
        or after["max_per_hour"] > before["max_per_hour"]
        or after["max_targets_per_day"] > before["max_targets_per_day"]
    )


def describe(row: dict[str, Any], label: str) -> str:
    """The envelope in one sentence, as the page says it."""
    hours = (row["duration_s"] or 0) // 3600 or 1
    if row["mode"] == "off" and not row["observe"]:
        return _("Off: seetact waits for a person.")
    what = _(
        "{action} for {hours} h, from level {level}, at most {per_hour} an hour "
        "and {per_day} targets a day"
    ).format(
        action=label,
        hours=hours,
        level=row["min_level"],
        per_hour=row["max_per_hour"],
        per_day=row["max_targets_per_day"],
    )
    if row["observe"]:
        return _("Observation only: seetact records when it would {what}.").format(
            what=what[:1].lower() + what[1:]
        )
    if row["mode"] == "delay":
        return _("{what}, if nobody decides within {minutes} minutes.").format(
            what=what, minutes=row["delay_s"] // 60
        )
    return _("{what}, at once when every key holds.").format(what=what)


# --- deciding ------------------------------------------------------------------------------


async def _missing_key(
    runtime: Runtime,
    s: AsyncSession,
    proposal: ActionProposal,
    env: AutonomyEnvelope,
    has_correlation: bool,
    now: datetime,
) -> str | None:
    """The first key that does not hold, or None."""
    if proposal.action not in ALLOWED:
        return "not_allowed"
    if runtime.actuators.for_action(proposal.site_id, proposal.action) is None:
        return "no_responder"
    state = await s.get(SiteState, proposal.site_id)
    if state is None or state.level < env.min_level:
        return "level_below"
    if not has_correlation:
        return "no_correlation"
    if proposal.second_key != "agrees":
        return "no_second_key"
    if not await switch_on_in(s):
        return "switch_off"
    autonomous = (
        ActionProposal.site_id == proposal.site_id,
        ActionProposal.autonomy == "approved",
        ActionProposal.id != proposal.id,
    )
    hour = await s.scalar(
        select(func.count())
        .select_from(ActionProposal)
        .where(*autonomous, ActionProposal.decided_at >= now - timedelta(hours=1))
    )
    if int(hour or 0) >= env.max_per_hour:
        return "hour_cap"
    targets = set(
        await s.scalars(
            select(ActionProposal.target_ref).where(
                *autonomous, ActionProposal.decided_at >= now - timedelta(days=1)
            )
        )
    )
    if proposal.target_ref not in targets and len(targets) >= env.max_targets_per_day:
        return "blast_radius"
    return None


async def consider(
    runtime: Runtime,
    s: AsyncSession,
    proposal: ActionProposal,
    *,
    has_correlation: bool,
    now: datetime,
) -> None:
    """A new proposal (in its transaction, under the site's chain lock): run it, set it
    to run after the delay, record what it would have done, or leave it to a person."""
    if proposal.state != "proposed":
        return
    env = await s.scalar(
        select(AutonomyEnvelope).where(
            AutonomyEnvelope.site_id == proposal.site_id,
            AutonomyEnvelope.action == proposal.action,
        )
    )
    if env is None or (env.mode == "off" and not env.observe):
        return
    proposal.envelope_revision = env.revision
    missing = await _missing_key(runtime, s, proposal, env, has_correlation, now)
    if env.observe:
        proposal.autonomy, proposal.autonomy_reason = "observed", missing
        await _audit(runtime, s, proposal, "autonomy.observed", env, would_run=missing is None)
        return
    if missing is not None:
        proposal.autonomy, proposal.autonomy_reason = "held", missing
        await _audit(runtime, s, proposal, "autonomy.held", env)
        return
    if env.mode == "delay":
        proposal.autonomy = "pending"
        proposal.auto_at = now + timedelta(seconds=env.delay_s)
        await _audit(runtime, s, proposal, "autonomy.pending", env)
        _notify(runtime, s, proposal, "waiting", now)
        return
    await _approve(runtime, s, proposal, env, now)


async def due(runtime: Runtime, now: datetime) -> int:
    """Pending proposals whose delay ended and that nobody decided: every key is checked
    again (the level may have fallen, the switch may be off), then they run or wait for
    a person."""
    async with runtime.sessionmaker() as s:
        rows = list(
            await s.scalars(
                select(ActionProposal).where(
                    ActionProposal.state == "proposed",
                    ActionProposal.autonomy == "pending",
                    ActionProposal.auto_at <= now,
                )
            )
        )
    n = 0
    for row in rows:
        async with chain.chain_lock(row.site_id), runtime.sessionmaker.begin() as s:
            p = await s.get(ActionProposal, row.id)
            if p is None or p.state != "proposed" or p.autonomy != "pending":
                continue  # a person decided meanwhile: their decision wins
            env = await s.scalar(
                select(AutonomyEnvelope).where(
                    AutonomyEnvelope.site_id == p.site_id, AutonomyEnvelope.action == p.action
                )
            )
            case = await s.get(Case, p.case_id)
            if env is None or env.mode != "delay" or env.observe:
                missing: str | None = "no_envelope"
            elif case is None or case.state not in ("draft", "open", "contained"):
                missing = "no_envelope"
            else:  # the correlation was there when it was proposed: it stays
                missing = await _missing_key(runtime, s, p, env, True, now)
            if missing is not None:
                p.autonomy, p.autonomy_reason, p.auto_at = "held", missing, None
                await _audit(runtime, s, p, "autonomy.held", env)
            else:
                assert env is not None
                await _approve(runtime, s, p, env, now)
            n += 1
    return n


async def _approve(
    runtime: Runtime,
    s: AsyncSession,
    proposal: ActionProposal,
    env: AutonomyEnvelope,
    now: datetime,
) -> None:
    proposal.state, proposal.decided_at, proposal.decided_by = "approved", now, None
    proposal.autonomy, proposal.autonomy_reason, proposal.auto_at = "approved", None, None
    execution = None
    if runtime.executor is not None:
        execution = await runtime.executor.request(s, proposal, None, env.duration_s, now)
    await _audit(
        runtime,
        s,
        proposal,
        "autonomy.approved",
        env,
        execution=execution.id if execution is not None else None,
        duration_s=env.duration_s,
    )
    _notify(runtime, s, proposal, "taken", now, duration_s=env.duration_s)


async def _audit(
    runtime: Runtime,
    s: AsyncSession,
    proposal: ActionProposal,
    action: str,
    env: AutonomyEnvelope | None,
    **extra: Any,
) -> None:
    await runtime.writer.append_audit_in(
        s,
        chain_id=proposal.site_id,
        site_id=proposal.site_id,
        actor_type="system",
        actor_id="autonomy",
        action=action,
        subject=f"case:{proposal.case_id}",
        details={
            "proposal": proposal.id,
            "action": proposal.action,
            "target": proposal.target_ref,
            "reason": proposal.autonomy_reason,
            "auto_at": proposal.auto_at.isoformat() if proposal.auto_at else None,
            "validator": proposal.validator_id,
            "second_key": proposal.second_key,
            # the envelope rule, and who set it: they own what runs inside it
            "envelope": f"{proposal.action}@{env.revision}" if env is not None else None,
            "envelope_set_by": env.set_by if env is not None else None,
            **extra,
        },
    )


def _notify(
    runtime: Runtime,
    s: AsyncSession,
    proposal: ActionProposal,
    what: str,
    now: datetime,
    **extra: Any,
) -> None:
    """Every channel of the site hears of it at once (ADR 0048, points 4 and 5)."""
    service = getattr(runtime, "engine_service", None)
    outbox = service.outbox if service is not None else None
    if outbox is None:
        return
    site = next((n for n, i in runtime.site_ids.items() if i == proposal.site_id), "")
    for row in outbox.action_rows(
        proposal.site_id,
        site,
        what,
        now,
        action=proposal.action,
        alias=proposal.target_alias,
        case_id=proposal.case_id,
        auto_at=proposal.auto_at,
        **extra,
    ):
        s.add(row)
