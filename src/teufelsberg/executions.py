# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Carrying out approved proposals (ADR 0007, 0072, point 5).

A person approves a proposal; when the site has an enabled actuator for the action, an
execution is queued in the same transaction. A background loop then:
- holds what may not run now: the kill switch is off, or a cap per site or per action
  is reached (the reason shows on the case). A held execution goes back in the queue
  when it may run again, while its proposal is still valid; past that it expires, so an
  old action never starts without someone reading it again;
- runs the rest. The target is resolved from the vault and checked again (the inventory
  or the site's own addresses may have changed since the proposal). The proposal's id
  is the idempotency key: a run interrupted by a restart is run again with it;
- undoes each action at the end of its duration, from seetact's own timer, even when
  the system would expire it too. A person may undo before.

The kill switch stops new executions only: what is in place stays until its time ends
or a person undoes it, and undos always run. In dry-run mode nothing is called: the
execution is recorded as if it ran. No value is ever written to the evidence: the
target is the proposal's vault token. Nothing here touches the level.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from structlog import get_logger

from teufelsberg import actions
from teufelsberg.db.models import ActionExecution, ActionProposal, AiTriage, Setting
from teufelsberg.evidence import chain
from teufelsberg.evidence.chain import GLOBAL_CHAIN
from teufelsberg.plugins.actuators import ActionRequest, ActuatorError, Scope

if TYPE_CHECKING:
    from teufelsberg.actuators import Entry
    from teufelsberg.runtime import Runtime

log = get_logger(__name__)

SWITCH_KEY = "actions.switch"
LOOP_S = 15.0
CALL_TIMEOUT_S = 60.0
MAX_ATTEMPTS = 3  # runs of one execution (after restarts)
MAX_UNDO_ATTEMPTS = 5
UNDO_RETRY = timedelta(minutes=5)
# what a person may choose when approving, within the actuator's maximum
DURATIONS_S = (3600, 4 * 3600, 12 * 3600, 24 * 3600)
SCOPES: dict[str, Scope] = {"address": "ip", "network": "range", "account": "account"}
HOLD_REASONS = ("switch_off", "site_cap", "action_cap")


class ExecutionError(ValueError):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


# --- the kill switch ----------------------------------------------------------------------


async def switch_on(runtime: Runtime) -> bool:
    """Whether actions may run (true unless a person turned the switch off)."""
    async with runtime.sessionmaker() as s:
        return await switch_on_in(s)


async def switch_on_in(s: AsyncSession) -> bool:
    """The same inside an open session (SQLite cannot open a second one meanwhile)."""
    row = await s.get(Setting, SWITCH_KEY)
    return row is None or bool((row.value or {}).get("on", True))


async def set_switch(runtime: Runtime, on: bool, actor_type: str, actor: str) -> bool:
    """Turn the switch on or off; False when it already was. Audited on the global chain."""
    if await switch_on(runtime) == on:
        return False
    now = datetime.now(UTC)
    async with chain.chain_lock(GLOBAL_CHAIN), runtime.sessionmaker.begin() as s:
        row = await s.get(Setting, SWITCH_KEY)
        if row is None:
            s.add(
                Setting(
                    key=SWITCH_KEY,
                    value={"on": on},
                    revision=1,
                    updated_at=now,
                    updated_by=actor[:36],
                )
            )
        else:
            row.value, row.updated_at, row.updated_by = {"on": on}, now, actor[:36]
            row.revision += 1
        await runtime.writer.append_audit_in(
            s,
            chain_id=GLOBAL_CHAIN,
            site_id=None,
            actor_type=actor_type,  # type: ignore[arg-type]
            actor_id=actor,
            action="actions.switch_changed",
            subject="actions",
            details={"on": on},
        )
    log.warning("actions_switch", on=on)
    return True


# --- the executor -------------------------------------------------------------------------


def scope_of(action: str) -> Scope:
    spec = actions.CATALOGUE[action]
    return SCOPES.get(spec.target, "host")


def choices_for(entry: Entry | None, action: str) -> tuple[list[int], int | None]:
    """The durations a person may choose for the action, and its default."""
    if entry is None or not entry.carries(action):
        return [], None
    limits = entry.limits(action)
    choices = sorted({d for d in DURATIONS_S if d <= limits.max_s} | {limits.default_s})
    return choices, limits.default_s


class Executor:
    def __init__(self, runtime: Runtime) -> None:
        self.runtime = runtime
        self._lock = asyncio.Lock()
        self.wake = asyncio.Event()

    # --- from the approval ----------------------------------------------------------------

    async def request(
        self,
        s: AsyncSession,
        proposal: ActionProposal,
        user_id: str | None,  # None: approved by an autonomy envelope (ADR 0048)
        duration_s: int | None,
        now: datetime,
    ) -> ActionExecution | None:
        """In the approval's transaction: queue the execution, or None when no enabled
        actuator of the site carries the action (the approval is then recorded only)."""
        store = self.runtime.actuators
        entry = store.for_action(proposal.site_id, proposal.action) if store else None
        if entry is None:
            return None
        _choices, default = choices_for(entry, proposal.action)
        chosen = duration_s if duration_s is not None else default
        if chosen is None or chosen > entry.limits(proposal.action).max_s or chosen < 60:
            raise ExecutionError(
                422, f"duration: at most {entry.limits(proposal.action).max_s // 3600} hours"
            )
        row = ActionExecution(
            site_id=proposal.site_id,
            case_id=proposal.case_id,
            proposal_id=proposal.id,
            action=proposal.action,
            scope=scope_of(proposal.action),
            actuator=entry.name,
            target_ref=proposal.target_ref,
            duration_s=chosen,
            dry_run=entry.dry_run,
            state="queued",
            requested_by=user_id,
            created_at=now,
        )
        s.add(row)
        await s.flush()
        self.wake.set()
        return row

    # --- the loop -------------------------------------------------------------------------

    async def recover(self) -> int:
        """After a stop: a run cut short is queued again (the same key keeps it from
        running twice); an undo cut short is due again."""
        n = 0
        async with self.runtime.sessionmaker.begin() as s:
            for row in await s.scalars(
                select(ActionExecution).where(ActionExecution.state.in_(("executing", "reverting")))
            ):
                if row.state == "executing":
                    row.state = "queued"
                else:
                    row.state, row.undo_at = "succeeded", datetime.now(UTC)
                n += 1
        return n

    async def step(self, now: datetime | None = None) -> int:
        """One pass: release or expire what is held, hold or run what is queued, undo what
        is due. Returns the executions it changed."""
        async with self._lock:
            now = now or datetime.now(UTC)
            if self.runtime.actuators is not None:  # what the CLI changed meanwhile
                await self.runtime.actuators.load()
            on = await switch_on(self.runtime)
            from teufelsberg import autonomy  # imports this module

            changed = await autonomy.due(self.runtime, now)  # delays that ended (ADR 0048)
            changed += await self._release(on, now)
            async with self.runtime.sessionmaker() as s:
                queued = list(
                    await s.scalars(
                        select(ActionExecution)
                        .where(ActionExecution.state == "queued")
                        .order_by(ActionExecution.created_at)
                        .limit(50)
                    )
                )
                due = list(
                    await s.scalars(
                        select(ActionExecution)
                        .where(
                            ActionExecution.state == "succeeded",
                            ActionExecution.undo_at <= now,
                        )
                        .order_by(ActionExecution.undo_at)
                        .limit(50)
                    )
                )
            for row in queued:
                if self.runtime.stopping.is_set():
                    break
                why = None if on else "switch_off"
                why = why or await self._cap(row, now)
                if why is not None:
                    await self._hold(row.id, why, now)
                else:
                    await self._execute(row.id, now)
                changed += 1
            for row in due:  # undos run even when the switch is off
                if self.runtime.stopping.is_set():
                    break
                await self._undo(row.id, None, now)
                changed += 1
            return changed

    async def _release(self, on: bool, now: datetime) -> int:
        """Held executions go back in the queue when they may run, while their proposal
        is valid; past it they expire."""
        n = 0
        async with self.runtime.sessionmaker() as s:
            held = list(
                await s.scalars(select(ActionExecution).where(ActionExecution.state == "held"))
            )
        for row in held:
            async with chain.chain_lock(row.site_id), self.runtime.sessionmaker.begin() as s:
                current = await s.get(ActionExecution, row.id)
                proposal = await s.get(ActionProposal, row.proposal_id)
                if current is None or current.state != "held":
                    continue
                if proposal is None or _aware(proposal.expires_at) < now:
                    current.state, current.finished_at = "expired", now
                    await self._audit(s, current, "action.expired", reason=current.reason)
                    n += 1
                elif on:  # a cap is checked again when it is queued; the reason is kept
                    current.state = "queued"  # so the same hold is not audited twice
                    n += 1
        return n

    async def _cap(self, row: ActionExecution, now: datetime) -> str | None:
        settings = self.runtime.settings.response
        since = now - timedelta(hours=1)
        started = (
            ActionExecution.started_at >= since,
            ActionExecution.dry_run.is_(False),
        )
        async with self.runtime.sessionmaker() as s:
            site = await s.scalar(
                select(func.count())
                .select_from(ActionExecution)
                .where(ActionExecution.site_id == row.site_id, *started)
            )
            action = await s.scalar(
                select(func.count())
                .select_from(ActionExecution)
                .where(
                    ActionExecution.site_id == row.site_id,
                    ActionExecution.action == row.action,
                    *started,
                )
            )
        if row.dry_run:
            return None
        if int(site or 0) >= settings.max_per_site_hour:
            return "site_cap"
        if int(action or 0) >= settings.max_per_action_hour:
            return "action_cap"
        return None

    async def _hold(self, execution_id: str, why: str, now: datetime) -> None:
        async with self.runtime.sessionmaker() as s:
            site_id = (await s.get(ActionExecution, execution_id)).site_id  # type: ignore[union-attr]
        async with chain.chain_lock(site_id), self.runtime.sessionmaker.begin() as s:
            row = await s.get(ActionExecution, execution_id)
            if row is None or row.state != "queued":
                return
            first = row.reason != why
            row.state, row.reason = "held", why
            if first:  # once per reason, not at every pass
                await self._audit(s, row, "action.held", reason=why)

    async def _execute(self, execution_id: str, now: datetime) -> None:
        runtime = self.runtime
        async with runtime.sessionmaker() as s:
            row = await s.get(ActionExecution, execution_id)
            proposal = await s.get(ActionProposal, row.proposal_id) if row else None
            value = (
                await runtime.vault.resolve(s, row.target_ref)
                if row is not None and row.target_ref
                else None
            )
        if row is None or proposal is None:
            return
        entry = runtime.actuators.entries.get(row.actuator) if runtime.actuators else None
        refused = await self._refusal(row, proposal, entry, value)
        if refused is not None:
            await self._finish(execution_id, "failed", refused, now)
            return
        assert entry is not None
        assert entry.plugin is not None
        request = self._request(row, proposal, value)
        async with chain.chain_lock(row.site_id), runtime.sessionmaker.begin() as s:
            current = await s.get(ActionExecution, execution_id)
            if current is None or current.state != "queued":
                return
            current.state, current.reason = "executing", None
            current.started_at, current.attempts = now, current.attempts + 1
            await self._audit(s, current, "action.executing")
        if row.attempts + 1 > MAX_ATTEMPTS:
            await self._finish(execution_id, "failed", "too_many_attempts", now)
            return
        if row.dry_run:
            await self._finish(execution_id, "succeeded", None, now, ref=None)
            return
        try:
            result = await asyncio.wait_for(
                entry.plugin.execute(runtime.actuators.context(entry), request), CALL_TIMEOUT_S
            )
        except ActuatorError as exc:
            log.warning("action_failed", actuator=entry.name, code=exc.code)
            await self._finish(execution_id, "failed", exc.code, now)
            return
        except TimeoutError:
            await self._finish(execution_id, "failed", "timeout", now)
            return
        except Exception:
            log.exception("action_crashed", actuator=entry.name)
            await self._finish(execution_id, "failed", "actuator_error", now)
            return
        await self._finish(execution_id, "succeeded", None, now, ref=result.ref)

    async def _refusal(
        self,
        row: ActionExecution,
        proposal: ActionProposal,
        entry: Entry | None,
        value: str | None,
    ) -> str | None:
        """Why the execution may not run after all: the actuator is gone or off, or the
        target no longer passes the checks of ADR 0072, point 3."""
        if entry is None or not entry.usable or not entry.carries(row.action):
            return "actuator_unavailable"
        spec = actions.CATALOGUE.get(row.action)
        if spec is None:
            return "unknown_action"
        if spec.target != "none" and value is None:
            return "target_gone"
        return await actions.check_target(
            self.runtime,
            row.site_id,
            spec,
            proposal.target_alias,
            value,
            neighbours=1,  # a network action was proposed on neighbours already
        )

    @staticmethod
    def _request(
        row: ActionExecution, proposal: ActionProposal, value: str | None
    ) -> ActionRequest:
        shown = value or "-"
        if row.scope == "range" and value is not None:
            shown = actions.network_of(value)
        return ActionRequest(
            key=proposal.id,
            action=row.action,
            scope=row.scope,  # type: ignore[arg-type]
            value=shown,
            duration_s=row.duration_s,
            reason=f"seetact case {row.case_id[:8]}",
        )

    async def _finish(
        self,
        execution_id: str,
        state: str,
        reason: str | None,
        now: datetime,
        ref: str | None = None,
    ) -> None:
        async with self.runtime.sessionmaker() as s:
            site_id = (await s.get(ActionExecution, execution_id)).site_id  # type: ignore[union-attr]
        async with chain.chain_lock(site_id), self.runtime.sessionmaker.begin() as s:
            row = await s.get(ActionExecution, execution_id)
            if row is None:
                return
            row.state, row.reason, row.finished_at = state, reason, now
            if state == "succeeded":
                row.external_ref = ref
                row.undo_at = now + timedelta(seconds=row.duration_s)
            await self._audit(s, row, f"action.{state}", reason=reason)
            if state == "succeeded":  # is the problem still there? (ADR 0071, point 5)
                from teufelsberg import verification

                await verification.after_action(self.runtime, s, row, now)

    # --- undo -----------------------------------------------------------------------------

    async def undo(self, execution_id: str, user_id: str) -> ActionExecution:
        """A person undoes an action now (even with the switch off)."""
        now = datetime.now(UTC)
        async with self.runtime.sessionmaker() as s:
            row = await s.get(ActionExecution, execution_id)
        if row is None:
            raise ExecutionError(404, "execution not found")
        if row.state != "succeeded":
            raise ExecutionError(409, f"the action is {row.state}: nothing to undo")
        async with self._lock:
            await self._undo(execution_id, user_id, now)
        async with self.runtime.sessionmaker() as s:
            done = await s.get(ActionExecution, execution_id)
        assert done is not None
        return done

    async def _undo(self, execution_id: str, user_id: str | None, now: datetime) -> None:
        runtime = self.runtime
        async with runtime.sessionmaker() as s:
            row = await s.get(ActionExecution, execution_id)
            proposal = await s.get(ActionProposal, row.proposal_id) if row else None
            value = (
                await runtime.vault.resolve(s, row.target_ref)
                if row is not None and row.target_ref
                else None
            )
        if row is None or proposal is None or row.state != "succeeded":
            return
        async with chain.chain_lock(row.site_id), runtime.sessionmaker.begin() as s:
            current = await s.get(ActionExecution, execution_id)
            if current is None or current.state != "succeeded":
                return
            current.state = "reverting"
            current.undo_attempts += 1
            if user_id is not None:
                current.reverted_by = user_id
        error: str | None = None
        if not row.dry_run:
            entry = runtime.actuators.entries.get(row.actuator) if runtime.actuators else None
            if entry is None or entry.plugin is None:
                error = "actuator_unavailable"
            else:
                try:
                    await asyncio.wait_for(
                        entry.plugin.undo(
                            runtime.actuators.context(entry),
                            self._request(row, proposal, value),
                            row.external_ref,
                        ),
                        CALL_TIMEOUT_S,
                    )
                except ActuatorError as exc:
                    error = exc.code
                except TimeoutError:
                    error = "timeout"
                except Exception:
                    log.exception("undo_crashed", actuator=row.actuator)
                    error = "actuator_error"
        async with chain.chain_lock(row.site_id), runtime.sessionmaker.begin() as s:
            current = await s.get(ActionExecution, execution_id)
            assert current is not None
            if error is None:
                current.state, current.reverted_at, current.reason = "reverted", now, None
                await self._audit(
                    s,
                    current,
                    "action.reverted",
                    by=current.reverted_by or "expiry",
                    actor=current.reverted_by,
                )
            elif current.undo_attempts >= MAX_UNDO_ATTEMPTS:
                current.state, current.reason = "undo_failed", error
                await self._audit(s, current, "action.undo_failed", reason=error)
            else:  # tried again in a few minutes
                current.state, current.reason = "succeeded", error
                current.undo_at = now + UNDO_RETRY

    # --- records --------------------------------------------------------------------------

    async def _audit(
        self, s: AsyncSession, row: ActionExecution, action: str, **extra: Any
    ) -> None:
        """Every transition with what is behind it: the case, the proposal, the actuator,
        the model and the validator (ADR 0072, point 7). The target as its vault token."""
        proposal = await s.get(ActionProposal, row.proposal_id)
        response = await s.get(AiTriage, proposal.response_id) if proposal else None
        actor = extra.pop("actor", None)
        await self.runtime.writer.append_audit_in(
            s,
            chain_id=row.site_id,
            site_id=row.site_id,
            actor_type="user" if actor else "system",
            actor_id=actor or "actions",
            action=action,
            subject=f"case:{row.case_id}",
            details={
                "execution": row.id,
                "proposal": row.proposal_id,
                "action": row.action,
                "scope": row.scope,
                "target": row.target_ref,
                "actuator": row.actuator,
                "duration_s": row.duration_s,
                "dry_run": row.dry_run,
                "external_ref": row.external_ref,
                "model": response.model if response else None,
                "validator": proposal.validator_id if proposal else None,
                **{k: v for k, v in extra.items() if v is not None},
            },
        )


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def view(row: ActionExecution | None) -> dict[str, Any] | None:
    """An execution as the API shows it (the target is the proposal's)."""
    if row is None:
        return None
    return {
        "id": row.id,
        "state": row.state,
        "reason": row.reason,
        "actuator": row.actuator,
        "scope": row.scope,
        "duration_s": row.duration_s,
        "dry_run": row.dry_run,
        "started_at": row.started_at.isoformat() if row.started_at else None,
        "undo_at": row.undo_at.isoformat() if row.undo_at else None,
        "reverted_at": row.reverted_at.isoformat() if row.reverted_at else None,
        "reverted_by": row.reverted_by,
    }
