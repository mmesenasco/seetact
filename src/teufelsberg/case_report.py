# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The report of a case (ADR 0008, 0071).

Its **facts** are assembled by code each time the report is read: the case's own times
and who set them, its episodes, the level changes while it ran, the AI readings (marked
as such), the proposals and who decided them, what ran and what was undone, the
verifications, and people's notes. Its **sections** are a person's words: what
happened, the impact, what was done, what is still open. *Finalise* keeps the facts as
they were then, so a final report does not change when events leave with retention.

Values are shown in clear to who reads the case, as on the case page; the report holds
personal data like the case itself and goes with it (retention). The audit records which
sections changed and the revision, never their words (ADR 0012).
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from teufelsberg.ai.episode_source import episode_head
from teufelsberg.campaign_facts import campaigns_of
from teufelsberg.db.models import AiTriage, CaseReport, LevelChange, Source
from teufelsberg.episodes import happened
from teufelsberg.evidence import chain
from teufelsberg.outcome import outcome
from teufelsberg.plugins.registry import available_plugins

if TYPE_CHECKING:
    from teufelsberg.runtime import Runtime

SCHEMA = "teufelsberg.case-report/1"
SECTIONS = ("what_happened", "impact", "what_was_done", "open_points")
SECTION_MAX = 4000
MAX_LEVEL_CHANGES = 50
STATES = ("draft", "final")


class ReportError(Exception):
    def __init__(self, status: int, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail


def _iso(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value
    at: datetime = value if value.tzinfo else value.replace(tzinfo=UTC)
    return at.isoformat()


async def _tools(runtime: Runtime, source_ids: set[str]) -> dict[str, str]:
    """The tool behind each source, by its product name ("CrowdSec"), never the name a
    person gave the source."""
    async with runtime.sessionmaker() as s:
        rows = (
            await s.execute(select(Source.id, Source.plugin_type).where(Source.id.in_(source_ids)))
        ).all()
    plugins = available_plugins()
    return {
        str(i): (plugins[kind].title or kind) if kind in plugins else str(kind) for i, kind in rows
    }


async def _episode(runtime: Runtime, link: dict[str, Any]) -> dict[str, Any]:
    """One episode of the case in numbers: its events may have left with retention."""
    head = await episode_head(runtime, link["first_event_id"])
    if head is None:
        return {"first_event_id": link["first_event_id"], "kept": False}
    events = head.events
    outcomes = {"blocked": 0, "not_blocked": 0, "unknown": 0}
    for e in events:
        result = outcome(e.attributes or {})
        outcomes[result if result in outcomes else "unknown"] += max(int(e.count or 1), 1)
    first = events[0]
    tools = await _tools(runtime, {e.source_id for e in events})
    blocking = {e.source_id for e in events if outcome(e.attributes or {}) == "blocked"}
    return {
        "first_event_id": head.first_event_id,
        "kept": True,
        "actor": first.actor,
        "actor_internal": bool(first.actor_internal),
        "events": sum(max(int(e.count or 1), 1) for e in events),
        "types": sorted({e.type for e in events})[:20],
        "targets": sorted({e.target for e in events if e.target})[:20],
        "max_severity": max(int(e.severity) for e in events),
        "first_at": _iso(happened(first.received_at, first.observed_at)),
        "last_at": _iso(max(e.last_seen_at or e.received_at for e in events)),
        "outcomes": outcomes,
        # who saw it and who says it was blocked: the tools, never seetact (ADR 0072:
        # what seetact did is in the proposals)
        "reported_by": sorted(set(tools.values())),
        "blocked_by": sorted({tools[i] for i in blocking if i in tools}),
        "event_ids": [e.id for e in events],
    }


async def _readings(
    runtime: Runtime, site_id: str, episodes: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """The latest triage and investigation that answered, per episode: AI readings, shown
    as such, never facts."""
    ids = [i for ep in episodes for i in ep.get("event_ids", [])]
    if not ids:
        return []
    async with runtime.sessionmaker() as s:
        rows = list(
            await s.scalars(
                select(AiTriage)
                .where(
                    AiTriage.site_id == site_id,
                    AiTriage.first_event_id.in_(ids),
                    AiTriage.role.in_(("triage", "investigation")),
                    AiTriage.status == "ok",
                )
                .order_by(AiTriage.created_at.desc())
                .limit(200)
            )
        )
    by_event = {i: ep["first_event_id"] for ep in episodes for i in ep.get("event_ids", [])}
    seen: set[tuple[str, str]] = set()
    out = []
    for r in rows:
        key = (by_event.get(r.first_event_id, r.first_event_id), r.role)
        if key in seen:
            continue
        seen.add(key)
        answer = r.answer or {}
        out.append(
            {
                "episode": key[0],
                "role": r.role,
                "hypothesis": str(answer.get("hypothesis") or "") or None,
                "confidence": str(answer.get("confidence") or "") or None,
                "model": r.model,
                "at": _iso(r.created_at),
            }
        )
    return out


async def _level_changes(
    runtime: Runtime, site_id: str, since: datetime, until: datetime
) -> list[dict[str, Any]]:
    async with runtime.sessionmaker() as s:
        rows = list(
            await s.scalars(
                select(LevelChange)
                .where(
                    LevelChange.site_id == site_id,
                    LevelChange.at >= since,
                    LevelChange.at <= until,
                )
                .order_by(LevelChange.at)
                .limit(MAX_LEVEL_CHANGES)
            )
        )
    return [{"at": _iso(r.at), "from": r.from_level, "to": r.to_level} for r in rows]


def _when(value: str | None) -> datetime | None:
    if not value:
        return None
    at = datetime.fromisoformat(value)
    return at if at.tzinfo else at.replace(tzinfo=UTC)


async def facts(
    runtime: Runtime, site_id: str, detail: dict[str, Any], now: datetime
) -> dict[str, Any]:
    """The facts of a case, from its detail as the case page reads it
    (``cases_api.case_detail``): everything code knows, nothing a model wrote except
    the AI readings, which say so."""
    episodes = [await _episode(runtime, link) for link in detail["episodes"]]
    starts = [
        x
        for x in (_when(detail["created_at"]), *(_when(ep.get("first_at")) for ep in episodes))
        if x is not None
    ]
    since = min(starts) if starts else now
    until = _when(detail["closed_at"]) or now
    tied = await campaigns_of(
        runtime, site_id, [str(ep["first_event_id"]) for ep in episodes if ep["kept"]]
    )
    campaigns = []
    for c in tied:
        members = {m["first_event_id"] for m in c["members"]}
        inside = [ep["first_event_id"] for ep in episodes if ep["first_event_id"] in members]
        campaigns.append(
            {
                "id": c["id"],
                "episodes": c["episodes"],
                "events": c["events"],
                "in_case": inside,
                "addresses": c["actor_count"],
                "first_at": c["first_seen_at"],
                "last_at": c["last_seen_at"],
                "outcome": c["outcome"],
                "tied_by": c["kinds"],
                "by_person": c["by_person"],
            }
        )
    readings = await _readings(runtime, site_id, episodes)
    for ep in episodes:
        ep.pop("event_ids", None)
    proposals = [
        {
            "action": p["action"],
            "target": p["target"] if p["target"] is not None else p["target_alias"],
            "state": p["state"],
            "refused": p["refused"],
            "autonomy": p["autonomy"],
            "decided_by": p["decided_by"],
            "decided_at": p["decided_at"],
            "created_at": p["created_at"],
            "execution": (
                {
                    "state": p["execution"]["state"],
                    "dry_run": p["execution"]["dry_run"],
                    "duration_s": p["execution"]["duration_s"],
                    "started_at": p["execution"]["started_at"],
                    "reverted_at": p["execution"]["reverted_at"],
                }
                if p["execution"]
                else None
            ),
        }
        for p in reversed(detail["proposals"])  # oldest first
    ]
    verifications = [
        {
            "kind": v["kind"],
            "fix_kind": v["fix_kind"],
            "state": v["state"],
            "verdict": v["verdict"],
            "verdict_by": v["verdict_by"],
            "due_at": v["due_at"],
            "done_at": v["done_at"],
        }
        for v in reversed(detail["verifications"])
    ]
    return {
        "schema": SCHEMA,
        "assembled_at": now.isoformat(),
        "case": {
            k: detail[k]
            for k in (
                "id",
                "title",
                "question",
                "state",
                "origin",
                "site",
                "manager",
                "created_by",
                "created_at",
                "became_aware_at",
                "contained_at",
                "containment",
                "closed_at",
                "outcome",
                "reason",
            )
        },
        "episodes": episodes,
        # the story each belongs to (ADR 0077): it may hold episodes the case does not
        "campaigns": campaigns,
        "level_changes": await _level_changes(runtime, site_id, since, until),
        "ai_readings": readings,
        "proposals": proposals,
        "verifications": verifications,
        "notes": [
            {"author": n["author"], "at": n["created_at"], "text": n["text"]}
            for n in detail["notes"]
        ],
    }


def view(row: CaseReport | None, names: dict[str, str]) -> dict[str, Any]:
    if row is None:
        return {
            "state": "draft",
            "revision": 0,
            "sections": dict.fromkeys(SECTIONS, ""),
            "updated_by": None,
            "updated_at": None,
            "finalised_by": None,
            "finalised_at": None,
            "ai_sections": [],
        }
    return {
        "state": row.state,
        "revision": row.revision,
        "sections": {k: str((row.sections or {}).get(k) or "") for k in SECTIONS},
        "updated_by": names.get(row.updated_by or "") if row.updated_by else None,
        "updated_at": _iso(row.updated_at),
        "finalised_by": names.get(row.finalised_by or "") if row.finalised_by else None,
        "finalised_at": _iso(row.finalised_at),
        # sections a model drafted that no person has edited since (AI-generated)
        "ai_sections": [k for k in SECTIONS if k in (row.ai_sections or [])],
    }


def digest(text: str) -> str:
    """A short fingerprint of a section as a form showed it, to tell what a person
    changed from what changed meanwhile."""
    clean = text.replace("\r\n", "\n").strip()
    return hashlib.sha256(clean.encode()).hexdigest()[:16]


def merge(
    row: CaseReport | None, texts: dict[str, str], seen: dict[str, str]
) -> tuple[dict[str, str], list[str]]:
    """What a person changed in a form, against the report as it is now: the sections to
    save, and the ones another person changed meanwhile. ``seen`` holds the fingerprint of
    each section as the form showed it. A model's draft that came meanwhile gives way to a
    person's words, and a section the person left alone is never touched."""
    current = {k: str(((row.sections if row else None) or {}).get(k) or "") for k in SECTIONS}
    drafted = set((row.ai_sections if row else None) or [])
    changed: dict[str, str] = {}
    conflicts: list[str] = []
    for key in SECTIONS:
        if key not in texts or digest(texts[key]) in (seen.get(key), digest(current[key])):
            continue
        if digest(current[key]) == seen.get(key) or key in drafted:
            changed[key] = texts[key]
        else:
            conflicts.append(key)
    return changed, conflicts


async def _row(s: AsyncSession, case_id: str) -> CaseReport | None:
    found: CaseReport | None = await s.scalar(
        select(CaseReport).where(CaseReport.case_id == case_id)
    )
    return found


async def load(runtime: Runtime, case_id: str) -> CaseReport | None:
    async with runtime.sessionmaker() as s:
        return await _row(s, case_id)


def _clean(sections: dict[str, Any]) -> dict[str, str]:
    unknown = set(sections) - set(SECTIONS)
    if unknown:
        raise ReportError(422, f"unknown section: {sorted(unknown)[0]}")
    out: dict[str, str] = {}
    for key, value in sections.items():
        if not isinstance(value, str):
            raise ReportError(422, f"{key}: text")
        text = value.replace("\r\n", "\n").strip()
        if len(text) > SECTION_MAX:
            raise ReportError(422, f"{key}: at most {SECTION_MAX} characters")
        out[key] = text
    return out


async def _audit(
    runtime: Runtime, s: Any, site_id: str, user_id: str, action: str, case_id: str, **details: Any
) -> None:
    await runtime.writer.append_audit_in(
        s,
        chain_id=site_id,
        site_id=site_id,
        actor_type="user",
        actor_id=user_id,
        action=action,
        subject=f"case:{case_id}",
        details=details,
    )


async def save(
    runtime: Runtime,
    site_id: str,
    case_id: str,
    sections: dict[str, Any],
    revision: int,
    user_id: str,
    now: datetime,
) -> CaseReport:
    """Save the sections of a draft. A stale revision or a final report: 409."""
    clean = _clean(sections)
    async with chain.chain_lock(site_id), runtime.sessionmaker.begin() as s:
        row = await _row(s, case_id)
        current = row.revision if row is not None else 0
        if revision != current:
            raise ReportError(409, "the report was changed meanwhile; reload and try again")
        if row is not None and row.state == "final":
            raise ReportError(409, "the report is final; reopen it to change it")
        if row is None:
            row = CaseReport(
                case_id=case_id, site_id=site_id, state="draft", revision=0, sections={}
            )
            s.add(row)
        before = dict(row.sections or {})
        merged = {**before, **clean}
        changed = sorted(k for k in SECTIONS if merged.get(k, "") != before.get(k, ""))
        row.sections = merged
        # a section a person edited is theirs: no longer marked as a model's
        row.ai_sections = [k for k in (row.ai_sections or []) if k not in changed] or None
        row.revision = current + 1
        row.updated_by, row.updated_at = user_id, now
        await s.flush()
        # which sections changed, never their words (ADR 0012)
        await _audit(
            runtime,
            s,
            site_id,
            user_id,
            "case.report_saved",
            case_id,
            revision=row.revision,
            sections=changed,
        )
    return row


async def finalise(
    runtime: Runtime,
    site_id: str,
    case_id: str,
    snapshot: dict[str, Any],
    revision: int,
    user_id: str,
    now: datetime,
) -> CaseReport:
    """Make the report final, keeping the facts as they are now."""
    async with chain.chain_lock(site_id), runtime.sessionmaker.begin() as s:
        row = await _row(s, case_id)
        current = row.revision if row is not None else 0
        if revision != current:
            raise ReportError(409, "the report was changed meanwhile; reload and try again")
        if row is not None and row.state == "final":
            raise ReportError(409, "the report is already final")
        if row is None:
            row = CaseReport(
                case_id=case_id, site_id=site_id, state="draft", revision=0, sections={}
            )
            s.add(row)
        row.state, row.snapshot = "final", snapshot
        row.revision = current + 1
        row.finalised_by, row.finalised_at = user_id, now
        row.updated_by, row.updated_at = user_id, now
        await s.flush()
        await _audit(
            runtime, s, site_id, user_id, "case.report_finalised", case_id, revision=row.revision
        )
    return row


async def reopen(
    runtime: Runtime, site_id: str, case_id: str, revision: int, user_id: str, now: datetime
) -> CaseReport:
    """A final report back to a draft: its facts are read live again."""
    async with chain.chain_lock(site_id), runtime.sessionmaker.begin() as s:
        row = await _row(s, case_id)
        if row is None or row.state != "final":
            raise ReportError(409, "only a final report can be reopened")
        if revision != row.revision:
            raise ReportError(409, "the report was changed meanwhile; reload and try again")
        row.state, row.snapshot = "draft", None
        row.revision += 1
        row.finalised_by = row.finalised_at = None
        row.updated_by, row.updated_at = user_id, now
        await s.flush()
        await _audit(
            runtime, s, site_id, user_id, "case.report_reopened", case_id, revision=row.revision
        )
    return row


async def draft_in(
    runtime: Runtime,
    s: AsyncSession,
    site_id: str,
    case_id: str,
    sections: dict[str, str],
    ai_id: str,
    now: datetime,
) -> list[str]:
    """Put a model's draft into the sections nobody wrote, inside the caller's
    transaction (which holds the chain lock). A final report is left alone. Returns the
    sections filled."""
    row = await _row(s, case_id)
    if row is not None and row.state == "final":
        return []
    if row is None:
        row = CaseReport(case_id=case_id, site_id=site_id, state="draft", revision=0, sections={})
        s.add(row)
    current = dict(row.sections or {})
    filled = [
        k
        for k in SECTIONS
        if not str(current.get(k) or "").strip() and str(sections.get(k) or "").strip()
    ]
    if not filled:
        return []
    for k in filled:
        current[k] = str(sections[k])[:SECTION_MAX]
    row.sections = current
    row.ai_id = ai_id
    row.ai_sections = sorted(set(row.ai_sections or []) | set(filled))
    row.revision = (row.revision or 0) + 1
    row.updated_at = now
    await s.flush()
    await runtime.writer.append_audit_in(
        s,
        chain_id=site_id,
        site_id=site_id,
        actor_type="system",
        actor_id="ai_reporting",
        action="case.report_drafted",
        subject=f"case:{case_id}",
        details={"revision": row.revision, "sections": filled, "reporting": ai_id},
    )
    return filled
