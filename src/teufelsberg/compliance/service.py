# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The regulatory workflow's state and its rules (ADR 0073): per site on or off, the
significance mark, the drafts, the reminders. Pages and API call these, so both apply
the same checks; every change is in the audit chain with keys and times only, never the
text of a draft.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

import structlog
import yaml
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError

from teufelsberg.compliance import nis2
from teufelsberg.compliance.models import (
    ComplianceCase,
    ComplianceDraft,
    ComplianceReminder,
    ComplianceSite,
)
from teufelsberg.db.models import Case
from teufelsberg.evidence import chain
from teufelsberg.i18n import _
from teufelsberg.web import localtime

if TYPE_CHECKING:
    from teufelsberg.runtime import Runtime

log = structlog.get_logger(__name__)

DATA = Path(__file__).parent / "data"
COUNTRIES = ("it",)
ENDED = ("discarded",)  # a discarded draft case was never an incident


class ComplianceError(Exception):
    """``code`` is what a page shows a message for; ``detail`` is the API's text."""

    def __init__(self, status: int, detail: str, code: str = "error") -> None:
        super().__init__(detail)
        self.status, self.detail, self.code = status, detail, code


def references(country: str) -> dict[str, Any]:
    """The national references, as text and links: no criterion is applied by code."""
    path = DATA / f"{country}.yaml"
    loaded = yaml.safe_load(path.read_text(encoding="utf-8")) if path.is_file() else None
    return loaded if isinstance(loaded, dict) else {"name": country, "references": []}


# --- the site --------------------------------------------------------------------------------


async def site_setting(runtime: Runtime, site_id: str) -> ComplianceSite | None:
    async with runtime.sessionmaker() as s:
        return await s.get(ComplianceSite, site_id)


async def enabled(runtime: Runtime, site_id: str) -> bool:
    row = await site_setting(runtime, site_id)
    return bool(row is not None and row.enabled)


def site_view(row: ComplianceSite | None) -> dict[str, Any]:
    return {
        "enabled": bool(row is not None and row.enabled),
        "country": row.country if row is not None else "it",
        "revision": row.revision if row is not None else 0,
    }


async def set_site(
    runtime: Runtime, site: str, *, enable: bool, country: str, revision: int, user_id: str
) -> ComplianceSite:
    if country not in COUNTRIES:
        raise ComplianceError(422, _("This country has no references in seetact yet."), "country")
    site_id = runtime.site_ids[site]
    now = datetime.now(UTC)
    async with chain.chain_lock(site_id), runtime.sessionmaker.begin() as s:
        row = await s.get(ComplianceSite, site_id)
        if (row.revision if row is not None else 0) != revision:
            raise ComplianceError(
                409, _("The setting was changed meanwhile; reload the page."), "stale"
            )
        if row is None:
            row = ComplianceSite(site_id=site_id, revision=0, updated_at=now, updated_by=user_id)
            s.add(row)
        if bool(row.enabled) == enable and row.country == country:
            return row
        row.enabled, row.country = enable, country
        row.revision = (row.revision or 0) + 1
        row.updated_at, row.updated_by = now, user_id
        await s.flush()
        await runtime.writer.append_audit_in(
            s,
            chain_id=site_id,
            site_id=site_id,
            actor_type="user",
            actor_id=user_id,
            action="compliance.site_changed",
            subject=f"site:{site}",
            details={"enabled": enable, "country": country, "revision": row.revision},
        )
    return row


# --- a case ----------------------------------------------------------------------------------


@dataclass
class CaseRef:
    id: str
    site_id: str
    state: str
    became_aware_at: datetime | None


async def case_ref(runtime: Runtime, case_id: str) -> CaseRef:
    async with runtime.sessionmaker() as s:
        row = await s.get(Case, case_id)
    if row is None:
        raise ComplianceError(404, "case not found")
    return CaseRef(row.id, row.site_id, row.state, row.became_aware_at)


async def _rows(
    runtime: Runtime, case_id: str
) -> tuple[ComplianceCase | None, dict[str, ComplianceDraft]]:
    async with runtime.sessionmaker() as s:
        mark = await s.get(ComplianceCase, case_id)
        drafts = {
            d.kind: d
            for d in await s.scalars(
                select(ComplianceDraft).where(ComplianceDraft.case_id == case_id)
            )
        }
    return mark, drafts


def _utc(at: datetime | None) -> datetime | None:
    if at is None:
        return None
    return at if at.tzinfo is not None else at.replace(tzinfo=UTC)


def _iso(at: datetime | None) -> str | None:
    at = _utc(at)
    return at.isoformat() if at is not None else None


def stages(
    mark: ComplianceCase | None, drafts: dict[str, ComplianceDraft], now: datetime
) -> list[dict[str, Any]]:
    """Each stage with its deadline and where it stands: submitted (recorded by a person),
    overdue, due soon or open. No deadline without a significance mark."""
    clock = _utc(mark.clock_from) if mark is not None and mark.significant else None
    notified = drafts.get("notification")
    due = (
        nis2.deadlines(clock, _utc(notified.submitted_at) if notified is not None else None)
        if clock is not None
        else {}
    )
    out = []
    for kind in nis2.KINDS:
        draft = drafts.get(kind)
        at = due.get(kind)
        submitted = _utc(draft.submitted_at) if draft is not None else None
        if at is None:
            state = "not_running"
        elif submitted is not None:
            state = "submitted"
        elif now >= at:
            state = "overdue"
        elif now >= at - nis2.NOTICE[kind]:
            state = "due_soon"
        else:
            state = "open"
        out.append(
            {
                "kind": kind,
                "due_at": _iso(at),
                "state": state,
                "submitted_at": _iso(submitted),
                "saved": draft is not None,
                "revision": draft.revision if draft is not None else 0,
            }
        )
    return out


async def case_view(runtime: Runtime, case_id: str, now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(UTC)
    ref = await case_ref(runtime, case_id)
    mark, drafts = await _rows(runtime, case_id)
    return {
        "case_id": case_id,
        "case_state": ref.state,
        "significant": bool(mark is not None and mark.significant),
        "clock_from": _iso(mark.clock_from) if mark is not None and mark.significant else None,
        "clock_basis": mark.clock_basis if mark is not None and mark.significant else None,
        "marked_at": _iso(mark.marked_at) if mark is not None else None,
        "revision": mark.revision if mark is not None else 0,
        "stages": stages(mark, drafts, now),
    }


async def mark(
    runtime: Runtime, case_id: str, *, significant: bool, revision: int, user_id: str
) -> None:
    """A person marks the case potentially significant, or takes the mark back. The
    clocks run from when the organisation became aware, or from the mark when the case
    does not record that."""
    ref = await case_ref(runtime, case_id)
    if not await enabled(runtime, ref.site_id):
        raise ComplianceError(409, _("The regulatory workflow is off for this site."), "off")
    if ref.state in ENDED:
        raise ComplianceError(409, _("A discarded case is not an incident."), "discarded")
    now = datetime.now(UTC)
    async with chain.chain_lock(ref.site_id), runtime.sessionmaker.begin() as s:
        row = await s.get(ComplianceCase, case_id)
        if (row.revision if row is not None else 0) != revision:
            raise ComplianceError(
                409, _("The case was changed meanwhile; reload the page."), "stale"
            )
        if row is None:
            row = ComplianceCase(case_id=case_id, site_id=ref.site_id, revision=0)
            s.add(row)
        if bool(row.significant) == significant:
            return
        row.significant = significant
        row.revision = (row.revision or 0) + 1
        details: dict[str, Any] = {"revision": row.revision}
        if significant:
            aware = _utc(ref.became_aware_at)
            row.clock_from = aware or now
            row.clock_basis = "became_aware" if aware else "marked"
            row.marked_by, row.marked_at = user_id, now
            details |= {"clock_from": row.clock_from.isoformat(), "clock_basis": row.clock_basis}
        await s.flush()
        await runtime.writer.append_audit_in(
            s,
            chain_id=ref.site_id,
            site_id=ref.site_id,
            actor_type="user",
            actor_id=user_id,
            action="compliance.significance_marked"
            if significant
            else "compliance.significance_cleared",
            subject=f"case:{case_id}",
            details=details,
        )


async def draft_view(
    runtime: Runtime, case_id: str, kind: str, report: dict[str, Any], organisation: str
) -> dict[str, Any]:
    """A draft as saved, or prefilled from the case report until a person saves it."""
    if kind not in nis2.KINDS:
        raise ComplianceError(404, "no such draft")
    _mark, drafts = await _rows(runtime, case_id)
    row = drafts.get(kind)
    return {
        "kind": kind,
        "fields": dict(row.fields) if row is not None else nis2.prefill(kind, report, organisation),
        "saved": row is not None,
        "revision": row.revision if row is not None else 0,
        "updated_at": _iso(row.updated_at) if row is not None else None,
        "submitted_at": _iso(row.submitted_at) if row is not None else None,
    }


async def _editable(runtime: Runtime, case_id: str) -> CaseRef:
    ref = await case_ref(runtime, case_id)
    if not await enabled(runtime, ref.site_id):
        raise ComplianceError(409, _("The regulatory workflow is off for this site."), "off")
    return ref


async def save_draft(
    runtime: Runtime,
    case_id: str,
    kind: str,
    *,
    fields: dict[str, Any],
    revision: int,
    user_id: str,
) -> ComplianceDraft:
    if kind not in nis2.KINDS:
        raise ComplianceError(404, "no such draft")
    ref = await _editable(runtime, case_id)
    try:
        values = nis2.clean(kind, fields)
    except ValueError as exc:
        raise ComplianceError(
            422, _("A field is too long: {field}.").format(field=str(exc)), "too_long"
        ) from None
    now = datetime.now(UTC)
    async with chain.chain_lock(ref.site_id), runtime.sessionmaker.begin() as s:
        row = await s.scalar(
            select(ComplianceDraft).where(
                ComplianceDraft.case_id == case_id, ComplianceDraft.kind == kind
            )
        )
        if (row.revision if row is not None else 0) != revision:
            raise ComplianceError(
                409, _("The draft was changed meanwhile; reload the page."), "stale"
            )
        if row is None:
            row = ComplianceDraft(
                case_id=case_id,
                site_id=ref.site_id,
                kind=kind,
                fields={},
                revision=0,
                updated_by=user_id,
                updated_at=now,
            )
            s.add(row)
        before = dict(row.fields or {})
        merged = {**before, **values}
        changed = sorted(k for k in merged if merged.get(k) != before.get(k))
        if not changed and row.revision:
            return row
        row.fields = merged
        row.revision = (row.revision or 0) + 1
        row.updated_by, row.updated_at = user_id, now
        await s.flush()
        await runtime.writer.append_audit_in(
            s,
            chain_id=ref.site_id,
            site_id=ref.site_id,
            actor_type="user",
            actor_id=user_id,
            action="compliance.draft_saved",
            subject=f"case:{case_id}",
            details={"draft": kind, "revision": row.revision, "fields": changed},
        )
    return row


async def record_submitted(
    runtime: Runtime, case_id: str, kind: str, *, at: datetime | None, user_id: str
) -> ComplianceDraft:
    """A person records that they submitted the draft outside seetact (``at`` defaults to
    now; never in the future). seetact sends nothing; the stage's reminders stop."""
    if kind not in nis2.KINDS:
        raise ComplianceError(404, "no such draft")
    ref = await _editable(runtime, case_id)
    now = datetime.now(UTC)
    when = _utc(at) or now
    if when > now:
        raise ComplianceError(422, _("The time of submission cannot be in the future."), "future")
    async with chain.chain_lock(ref.site_id), runtime.sessionmaker.begin() as s:
        row = await s.scalar(
            select(ComplianceDraft).where(
                ComplianceDraft.case_id == case_id, ComplianceDraft.kind == kind
            )
        )
        if row is None:
            raise ComplianceError(
                409, _("Save the draft before recording its submission."), "unsaved"
            )
        row.submitted_at, row.submitted_by = when, user_id
        await s.flush()
        await runtime.writer.append_audit_in(
            s,
            chain_id=ref.site_id,
            site_id=ref.site_id,
            actor_type="user",
            actor_id=user_id,
            action="compliance.draft_submitted",
            subject=f"case:{case_id}",
            details={"draft": kind, "submitted_at": when.isoformat()},
        )
    return row


# --- reminders and housekeeping ----------------------------------------------------------------


def reminder_text(kind: str, when: str, stamp: str, short_id: str) -> str:
    """The reminder's sentence: the module's own words, no value from ingested data."""
    title = _(nis2.KIND_TITLES[kind])
    if when == "overdue":
        return _(
            "The {draft} of case {case} was due at {due}. seetact does not submit it: if it "
            "was submitted, record it on the case."
        ).format(draft=title, case=short_id, due=stamp)
    return _(
        "The {draft} of case {case} is due at {due}. seetact does not submit it: a person "
        "decides and submits it."
    ).format(draft=title, case=short_id, due=stamp)


async def run_once(runtime: Runtime, now: datetime) -> int:
    """Send the reminders that are due, once each; remove rows whose case is gone."""
    sent = 0
    async with runtime.sessionmaker() as s:
        on = {
            r.site_id for r in await s.scalars(select(ComplianceSite).where(ComplianceSite.enabled))
        }
        marks = list(
            await s.scalars(
                select(ComplianceCase).where(
                    ComplianceCase.significant, ComplianceCase.site_id.in_(on)
                )
            )
        )
    names = {v: k for k, v in runtime.site_ids.items()}
    for m in marks:
        site = names.get(m.site_id)
        if site is None:
            continue
        try:
            ref = await case_ref(runtime, m.case_id)
        except ComplianceError:
            continue
        if ref.state in ENDED:
            continue
        _mark, drafts = await _rows(runtime, m.case_id)
        for stage in stages(m, drafts, now):
            if stage["state"] not in ("due_soon", "overdue"):
                continue
            sent += await _remind(runtime, site, m, stage, now)
    await purge(runtime)
    return sent


async def _remind(
    runtime: Runtime, site: str, m: ComplianceCase, stage: dict[str, Any], now: datetime
) -> int:
    kind, when = stage["kind"], stage["state"]
    keys = [f"{kind}.{when}"]
    if when == "overdue":
        keys.append(f"{kind}.due_soon")  # never a "due soon" after the deadline
    due_at = datetime.fromisoformat(stage["due_at"])
    token = localtime.use(localtime.site_zone(runtime, site))
    try:
        stamp = localtime.stamp(due_at)
    finally:
        localtime.reset(token)
    text = reminder_text(kind, when, stamp, m.case_id[:8])
    try:
        async with runtime.sessionmaker.begin() as s:
            done = set(
                await s.scalars(
                    select(ComplianceReminder.key).where(
                        ComplianceReminder.case_id == m.case_id,
                        ComplianceReminder.key.in_(keys),
                    )
                )
            )
            if keys[0] in done:
                return 0
            for key in keys:
                if key not in done:
                    s.add(
                        ComplianceReminder(
                            case_id=m.case_id, site_id=m.site_id, key=key, sent_at=now
                        )
                    )
            service = getattr(runtime, "engine_service", None)
            outbox = service.outbox if service is not None else None
            rows = (
                outbox.reminder_rows(
                    m.site_id,
                    site,
                    now,
                    key=f"compliance.{kind}.{when}",
                    text=text,
                    case_id=m.case_id,
                )
                if outbox is not None
                else []
            )
            s.add_all(rows)
    except IntegrityError:  # another instance sent it first
        return 0
    log.info("compliance_reminder", site=site, draft=kind, when=when, channels=len(rows))
    return 1


async def purge(runtime: Runtime) -> None:
    """Rows about cases the core has deleted (retention) go too: drafts may hold
    personal data, kept no longer than their case."""
    gone = select(Case.id)
    async with runtime.sessionmaker.begin() as s:
        for model in (ComplianceDraft, ComplianceReminder, ComplianceCase):
            await s.execute(delete(model).where(model.case_id.not_in(gone)))
