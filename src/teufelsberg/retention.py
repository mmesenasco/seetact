# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""What the nightly retention run deletes or erases (ADR 0012, 0031).

``plan`` counts, without changing anything, what a run with given windows would
remove: the Retention and privacy page shows it before a window is shortened.
``RetentionJob`` is the run itself and uses the same cut-offs:

- events whose last occurrence is older than ``events_days`` (cut at a whole
  rollup window, and only in windows already rolled up), their raw bodies, and
  engine inputs already covered by the engine snapshot; each site's chain gets a
  ``retention.purged`` entry with the occurrences removed, so the ingest check
  (``verify_ingest``) keeps adding up;
- assets (ADR 0035) not seen within ``events_days``, with an ``assets.purged`` entry;
- raw bodies older than ``raw_days``; signals expired more than ``signals_days`` ago;
- discarded case drafts closed before the events cutoff, closed cases (incident
  records, ADR 0071) closed more than ``evidence_days`` ago, with a ``cases.purged``
  entry;
- vault values not seen for ``pseudonymize_after_days``: the token stays, the
  value is gone, and nothing in the evidence changes;
- seetact's own system log (ADR 0067) older than ``system_log_days``;
- evidence older than ``evidence_days``, only as a whole chain prefix, after a
  ``chain.truncated`` entry that records the last deleted hash and the ingest
  totals the prefix held. The chain stays verifiable from that point on.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

from sqlalchemy import and_, delete, func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from teufelsberg.campaign_book import purge as purge_campaigns
from teufelsberg.config import RetentionSettings
from teufelsberg.db.models import (
    CORE_ORIGIN,
    ActionExecution,
    ActionProposal,
    AiCheck,
    AiTriage,
    Asset,
    AuditEntry,
    Case,
    CaseLink,
    CaseNote,
    CaseReport,
    CaseTask,
    CaseVerification,
    ChainHead,
    ConfidenceChange,
    EngineInput,
    EngineSnapshot,
    Event,
    LevelChange,
    PersonalData,
    RollupState,
    Signal,
    Source,
    SystemLogEntry,
)
from teufelsberg.evidence.chain import GLOBAL_CHAIN, chain_lock
from teufelsberg.ingest.pipeline import window_start
from teufelsberg.level_shadow import purge as purge_comparison
from teufelsberg.logging import get_logger

if TYPE_CHECKING:
    from teufelsberg.assets import AssetBook
    from teufelsberg.evidence.writer import EvidenceWriter
    from teufelsberg.ingest.raw import RawStore
    from teufelsberg.settings_store import SettingsStore

log = get_logger(__name__)
from teufelsberg.ingest.rollup import PURGED, TRUNCATED  # noqa: E402

LIVE_EXECUTIONS = ("queued", "executing", "succeeded", "reverting", "held")
RUN = "retention.run"
EVIDENCE = (AuditEntry, LevelChange, ConfidenceChange)


@dataclass(frozen=True)
class Cutoffs:
    events: datetime
    raw: datetime
    signals: datetime
    pseudonymize: datetime
    evidence: datetime
    system_log: datetime

    @classmethod
    def at(cls, r: RetentionSettings, now: datetime) -> Cutoffs:
        return cls(
            # a whole rollup window, so a purged row never sits in a window still checked
            events=window_start(now - timedelta(days=r.events_days)),
            raw=now - timedelta(days=r.raw_days),
            signals=now - timedelta(days=r.signals_days),
            pseudonymize=now - timedelta(days=r.pseudonymize_after_days),
            evidence=now - timedelta(days=r.evidence_days),
            system_log=now - timedelta(days=r.system_log_days),
        )


@dataclass(frozen=True)
class Plan:
    events: int
    raw: int
    engine_inputs: int
    signals: int
    personal_data: int
    evidence: int
    assets: int = 0
    system_log: int = 0

    def public(self) -> dict[str, int]:
        return dict(self.__dict__)


async def plan(s: AsyncSession, r: RetentionSettings, now: datetime) -> Plan:
    c = Cutoffs.at(r, now)

    async def count(q: object) -> int:
        return int(await s.scalar(q) or 0)  # type: ignore[call-overload]

    evidence = 0
    for model in (AuditEntry, LevelChange, ConfidenceChange):
        evidence += await count(
            select(func.count()).select_from(model).where(model.at < c.evidence)
        )
    return Plan(
        events=await count(
            select(func.count()).select_from(Event).where(Event.last_seen_at < c.events)
        ),
        raw=await count(
            select(func.count())
            .select_from(Event)
            .where(Event.raw_ref.is_not(None), Event.received_at < c.raw)
        ),
        engine_inputs=await count(
            select(func.count()).select_from(EngineInput).where(EngineInput.at < c.events)
        ),
        signals=await count(
            select(func.count()).select_from(Signal).where(Signal.expires_at < c.signals)
        ),
        personal_data=await count(
            select(func.count())
            .select_from(PersonalData)
            .where(PersonalData.erased_at.is_(None), PersonalData.last_seen_at < c.pseudonymize)
        ),
        evidence=evidence,
        assets=await count(
            select(func.count())
            .select_from(Asset)
            .where(Asset.last_seen_at < c.events, Asset.declared_at.is_(None))
        ),
        system_log=await count(
            select(func.count())
            .select_from(SystemLogEntry)
            .where(SystemLogEntry.last_at < c.system_log)
        ),
    )


async def kept(s: AsyncSession) -> dict[str, int]:
    """What retention keeps on purpose: devices a person declared, until they remove
    them (ADR 0053)."""
    n = await s.scalar(
        select(func.count()).select_from(Asset).where(Asset.declared_at.is_not(None))
    )
    return {"declared_devices": int(n or 0)}


def _rowcount(result: Any) -> int:
    """Rows a bulk DELETE/UPDATE touched (a CursorResult; typed loosely by SQLAlchemy)."""
    return int(getattr(result, "rowcount", 0) or 0)


def _iso(at: datetime) -> str:
    return at.strftime("%Y-%m-%dT%H:%M:%SZ")


def latest_truncation(entries: list[AuditEntry]) -> AuditEntry | None:
    """The truncation entry that defines where a chain starts now (highest ``through_seq``)."""
    marks = [e for e in entries if e.action == TRUNCATED]
    return max(marks, key=lambda e: int(e.details["through_seq"]), default=None)


@dataclass
class Report:
    events: int = 0
    occurrences: int = 0
    raw: int = 0
    engine_inputs: int = 0
    signals: int = 0
    personal_data: int = 0
    evidence: int = 0
    assets: int = 0
    ai_triages: int = 0
    system_log: int = 0
    cases: int = 0
    truncated: dict[str, int] = field(default_factory=dict)  # chain -> through_seq

    def public(self) -> dict[str, Any]:
        return dict(self.__dict__)


@dataclass
class RetentionJob:
    sessionmaker: async_sessionmaker[AsyncSession]
    writer: EvidenceWriter
    raw: RawStore
    store: SettingsStore
    site_ids: dict[str, str]  # site name -> id
    assets: AssetBook | None = None

    async def last_run(self) -> datetime | None:
        async with self.sessionmaker() as s:
            at = await s.scalar(
                select(func.max(AuditEntry.at)).where(
                    AuditEntry.chain_id == GLOBAL_CHAIN, AuditEntry.action == RUN
                )
            )
        return None if at is None else at.replace(tzinfo=at.tzinfo or UTC)

    async def due(self, now: datetime, every: timedelta = timedelta(hours=23)) -> bool:
        last = await self.last_run()
        return last is None or now - last >= every

    async def run_once(self, now: datetime) -> Report:
        r = self.store.retention()
        c = Cutoffs.at(r, now)
        report = Report()
        for site_id in sorted(self.site_ids.values()):
            await self._purge_site(site_id, c, report)
        report.raw += await self._purge_raw(c)
        report.personal_data = await self._erase_vault(c, now)
        async with self.sessionmaker.begin() as s:
            report.system_log = _rowcount(
                await s.execute(delete(SystemLogEntry).where(SystemLogEntry.last_at < c.system_log))
            )
        async with self.sessionmaker() as s:
            chains = sorted(
                {cid for m in EVIDENCE for cid in (await s.scalars(select(m.chain_id))).all()}
            )
        for chain_id in chains:
            await self._truncate(chain_id, c, report)
        await self.writer.append_audit(
            chain_id=GLOBAL_CHAIN,
            site_id=None,
            actor_type="system",
            actor_id="retention",
            action=RUN,
            subject="retention",
            details={"windows": r.model_dump(), **report.public()},
        )
        log.info("retention_run", **report.public())
        await self.log_heads()
        return report

    async def log_heads(self) -> None:
        """The daily anchor (ADR 0012): every chain head in the log, for copying elsewhere."""
        async with self.sessionmaker() as s:
            heads = (await s.scalars(select(ChainHead).order_by(ChainHead.chain_id))).all()
        log.info(
            "chain_heads", heads={h.chain_id: {"seq": h.seq, "hash": h.head_hash} for h in heads}
        )

    async def _purge_site(self, site_id: str, c: Cutoffs, report: Report) -> None:
        async with chain_lock(site_id), self.sessionmaker.begin() as s:
            rollup = await s.get(RollupState, site_id)
            # Only rows in windows already rolled up: their digest is on the chain.
            bound = c.events if rollup is None else min(c.events, rollup.next_window_start)
            rows = (
                await s.execute(
                    select(Event.id, Event.count, Event.raw_ref, Source.origin)
                    .join(Source, Source.id == Event.source_id)
                    .where(Event.site_id == site_id, Event.last_seen_at < bound)
                )
            ).all()
            ids = [r[0] for r in rows]
            # Row.count is a method. seetact's own events were never counted at ingest, so
            # the entry tells them apart: the ingest check subtracts the others only.
            own = sum(int(r[1]) for r in rows if r[3] == CORE_ORIGIN)
            occurrences = sum(int(r[1]) for r in rows) - own
            for i in range(0, len(ids), 500):
                await s.execute(delete(Event).where(Event.id.in_(ids[i : i + 500])))
            await purge_comparison(s, site_id, bound)
            await purge_campaigns(s, ids, site_id)  # they hold references only (ADR 0077)
            snap = await s.get(EngineSnapshot, site_id)
            inputs = 0
            if snap is not None:  # the engine restarts from its snapshot: keep what follows
                inputs = _rowcount(
                    await s.execute(
                        delete(EngineInput).where(
                            EngineInput.site_id == site_id,
                            EngineInput.at < c.events,
                            EngineInput.seq <= snap.input_seq,
                        )
                    )
                )
            signals = _rowcount(
                await s.execute(
                    delete(Signal).where(Signal.site_id == site_id, Signal.expires_at < c.signals)
                )
            )
            # AI triages follow the events they read (ADR 0047): aliases only, but kept
            # no longer than the episode they describe.
            # an investigation's checks go with it (ADR 0060)
            await s.execute(
                delete(AiCheck).where(AiCheck.site_id == site_id, AiCheck.created_at < c.events)
            )
            triages = _rowcount(
                await s.execute(
                    delete(AiTriage).where(
                        AiTriage.site_id == site_id, AiTriage.created_at < c.events
                    )
                )
            )
            # Cases (ADR 0071): a discarded draft goes with the events it was about; a
            # closed case is an incident record, kept as long as the evidence.
            old_cases = list(
                await s.scalars(
                    select(Case.id).where(
                        Case.site_id == site_id,
                        or_(
                            and_(Case.state == "discarded", Case.closed_at < c.events),
                            and_(Case.state == "closed", Case.closed_at < c.evidence),
                        ),
                    )
                )
            )
            # a case with an action still in place or waiting keeps it: its undo is due
            live = set(
                await s.scalars(
                    select(ActionExecution.case_id).where(
                        ActionExecution.site_id == site_id,
                        ActionExecution.state.in_(LIVE_EXECUTIONS),
                    )
                )
            )
            old_cases = [x for x in old_cases if x not in live]
            for i in range(0, len(old_cases), 500):
                part = old_cases[i : i + 500]
                await s.execute(delete(CaseNote).where(CaseNote.case_id.in_(part)))
                await s.execute(delete(CaseReport).where(CaseReport.case_id.in_(part)))
                await s.execute(delete(ActionExecution).where(ActionExecution.case_id.in_(part)))
                await s.execute(delete(CaseVerification).where(CaseVerification.case_id.in_(part)))
                await s.execute(delete(CaseTask).where(CaseTask.case_id.in_(part)))
                await s.execute(delete(ActionProposal).where(ActionProposal.case_id.in_(part)))
                await s.execute(delete(CaseLink).where(CaseLink.case_id.in_(part)))
                await s.execute(delete(Case).where(Case.id.in_(part)))
            if old_cases:
                await self.writer.append_audit_in(
                    s,
                    chain_id=site_id,
                    site_id=site_id,
                    actor_type="system",
                    actor_id="retention",
                    action="cases.purged",
                    subject="cases",
                    details={
                        "discarded_before": _iso(c.events),
                        "closed_before": _iso(c.evidence),
                        "cases": len(old_cases),
                    },
                )
            # Devices not seen for as long as events are kept: their addresses go too.
            # A device a person declared stays until they remove it (ADR 0053).
            assets = _rowcount(
                await s.execute(
                    delete(Asset).where(
                        Asset.site_id == site_id,
                        Asset.last_seen_at < c.events,
                        Asset.declared_at.is_(None),
                    )
                )
            )
            if assets:
                await self.writer.append_audit_in(
                    s,
                    chain_id=site_id,
                    site_id=site_id,
                    actor_type="system",
                    actor_id="retention",
                    action="assets.purged",
                    subject="inventory",
                    details={"not_seen_since": _iso(c.events), "assets": assets},
                )
            if ids:
                await self.writer.append_audit_in(
                    s,
                    chain_id=site_id,
                    site_id=site_id,
                    actor_type="system",
                    actor_id="retention",
                    action=PURGED,
                    subject="ingest",
                    details={
                        "events_before": _iso(bound),
                        "events": len(ids),
                        "occurrences": occurrences,
                        **({"own_occurrences": own} if own else {}),
                    },
                )
        # Files go after the commit: a failed transaction must not lose bodies of kept rows.
        for row in rows:
            if row[2]:
                self.raw.delete(row[2])
        report.events += len(ids)
        report.occurrences += occurrences + own
        report.engine_inputs += inputs
        report.signals += signals
        report.ai_triages += triages
        report.assets += assets
        report.cases += len(old_cases)
        if assets and self.assets is not None:
            self.assets.forget()

    async def _purge_raw(self, c: Cutoffs) -> int:
        async with self.sessionmaker.begin() as s:
            rows = (
                await s.execute(
                    select(Event.id, Event.raw_ref).where(
                        Event.raw_ref.is_not(None), Event.received_at < c.raw
                    )
                )
            ).all()
            ids = [r.id for r in rows]
            for i in range(0, len(ids), 500):
                await s.execute(
                    update(Event).where(Event.id.in_(ids[i : i + 500])).values(raw_ref=None)
                )
        for row in rows:
            self.raw.delete(row.raw_ref)
        self.raw.purge_before(c.raw)  # bodies no row points to any more
        return len(rows)

    async def _erase_vault(self, c: Cutoffs, now: datetime) -> int:
        async with self.sessionmaker.begin() as s:
            result = await s.execute(
                update(PersonalData)
                .where(PersonalData.erased_at.is_(None), PersonalData.last_seen_at < c.pseudonymize)
                .values(value=None, lookup_hash=None, erased_at=now)
            )
        return _rowcount(result)

    async def _truncate(self, chain_id: str, c: Cutoffs, report: Report) -> None:
        async with chain_lock(chain_id), self.sessionmaker.begin() as s:
            first_kept: int | None = None
            for m in EVIDENCE:
                seq = await s.scalar(
                    select(func.min(m.seq)).where(m.chain_id == chain_id, m.at >= c.evidence)
                )
                if seq is not None and (first_kept is None or seq < first_kept):
                    first_kept = seq
            if first_kept is None:  # everything is old: keep the last entry as the anchor
                first_kept = max(
                    [
                        await s.scalar(select(func.max(m.seq)).where(m.chain_id == chain_id)) or 0
                        for m in EVIDENCE
                    ]
                )
            audit = list(
                (
                    await s.scalars(
                        select(AuditEntry).where(
                            AuditEntry.chain_id == chain_id,
                            AuditEntry.action.in_((TRUNCATED, "ingest.rollup", PURGED)),
                        )
                    )
                ).all()
            )
            mark = latest_truncation(audit)
            base = int(mark.details["through_seq"]) if mark is not None else 0
            through = first_kept - 1
            if through <= base:
                return
            last_hash: str | None = None
            for m in EVIDENCE:
                h = await s.scalar(
                    select(m.row_hash).where(m.chain_id == chain_id, m.seq == through)
                )
                last_hash = h or last_hash
            if last_hash is None:
                return
            carried = dict(mark.details.get("carried", {})) if mark is not None else {}
            rollups = carried.get("rollup_occurrences", 0)
            purged = carried.get("purged_occurrences", 0)
            for e in audit:
                if not base < e.seq <= through:
                    continue
                if e.action == "ingest.rollup":
                    for counts in e.details["sources"].values():
                        rollups += (
                            counts["accepted"] + counts["deduplicated"] + counts["aggregated"]
                        )
                elif e.action == PURGED:
                    purged += int(e.details["occurrences"])
            await self.writer.append_audit_in(
                s,
                chain_id=chain_id,
                site_id=None if chain_id == GLOBAL_CHAIN else chain_id,
                actor_type="system",
                actor_id="retention",
                action=TRUNCATED,
                subject="evidence",
                details={
                    "through_seq": through,
                    "last_hash": last_hash,
                    "before": _iso(c.evidence),
                    "carried": {"rollup_occurrences": rollups, "purged_occurrences": purged},
                },
            )
            deleted = 0
            for m in EVIDENCE:  # bulk statements: the ORM guards refuse row deletes (ADR 0012)
                result = await s.execute(delete(m).where(m.chain_id == chain_id, m.seq <= through))
                deleted += _rowcount(result)
        report.evidence += deleted
        report.truncated[chain_id] = through
