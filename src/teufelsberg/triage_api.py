# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The AI triage of an episode over the API (ADR 0047, points 3 and 6).

Asking spends budget and sends data out: ``admin``. Reading: ``read``. An episode is
named by any of its events; it shows the triages whose first event is among its events.
The input as sent stays in the database: the API returns the answer and the facts
around it, never the input.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select

from teufelsberg.ai.episode_source import load_episode
from teufelsberg.ai.investigation import ROLE as INVESTIGATION
from teufelsberg.ai.investigation import InvestigationJob
from teufelsberg.ai.presets import LOCATION_LABELS
from teufelsberg.ai.triage import TriageJob
from teufelsberg.auth.scopes import Principal, require_scope
from teufelsberg.auth.sites import ensure_site
from teufelsberg.db.models import AiCheck, AiTriage
from teufelsberg.i18n import _
from teufelsberg.runtime import Runtime, get_runtime

router = APIRouter(prefix="/api/v1")
AdminP = Annotated[Principal, Depends(require_scope("admin"))]
OperateP = Annotated[Principal, Depends(require_scope("operate"))]
ReadP = Annotated[Principal, Depends(require_scope("read"))]
MAX_LISTED = 20


def _iso(at: datetime | None) -> str | None:
    return at.isoformat() if at else None


def public(row: AiTriage, validation: AiTriage | None = None) -> dict[str, Any]:
    """A triage as shown: the answer, the model, where it ran, what it cost, and the
    validator's blind second opinion on it, if any."""
    location = row.location_requested
    out = {
        "id": row.id,
        "role": row.role,
        "verdict": row.verdict,
        "first_event_id": row.first_event_id,
        "event_ids": list(row.event_ids or []),
        "created_at": _iso(row.created_at),
        "trigger": row.trigger,
        "status": row.status,
        "reason": row.reason,
        "reason_detail": row.reason_detail,
        "connection": row.connection,
        "model": row.model,
        "location": {
            "requested": location,
            "label": _(LOCATION_LABELS[location]) if location in LOCATION_LABELS else None,
            "reported": row.location_reported,
            "check": row.location_check,
        },
        "answer": row.answer,
        "input_sha256": row.input_sha256,
        "answer_sha256": row.answer_sha256,
        "input_tokens": row.input_tokens,
        "output_tokens": row.output_tokens,
        "estimated_cost": row.cost_micros / 1_000_000 if row.cost_micros is not None else None,
        "latency_ms": row.latency_ms,
    }
    if row.role != "validator":
        out["validation"] = public(validation) if validation is not None else None
    return out


async def triages_of(
    runtime: Runtime, site_id: str, event_ids: list[str]
) -> list[tuple[AiTriage, AiTriage | None]]:
    """The triages of an episode, newest first, each with its latest validation: those
    whose first event is among its events."""
    async with runtime.sessionmaker() as s:
        rows = list(
            await s.scalars(
                select(AiTriage)
                .where(
                    AiTriage.site_id == site_id,
                    AiTriage.first_event_id.in_(event_ids),
                    AiTriage.role == "triage",
                )
                .order_by(AiTriage.created_at.desc())
                .limit(MAX_LISTED)
            )
        )
        checks: dict[str, AiTriage] = {}
        if rows:
            for v in await s.scalars(
                select(AiTriage)
                .where(AiTriage.validates_id.in_([r.id for r in rows]))
                .order_by(AiTriage.created_at)
            ):
                checks[str(v.validates_id)] = v
    return [(r, checks.get(r.id)) for r in rows]


@router.post("/episodes/{event_id}/triage", status_code=202)
async def ask_for_triage(request: Request, p: OperateP, event_id: str) -> dict[str, Any]:
    """Queue a triage of the episode this event belongs to; it runs in the background."""
    runtime = get_runtime(request)
    if not runtime.triager.configured():
        raise HTTPException(409, "no AI connection: add one in Settings, AI")
    episode = await load_episode(runtime, event_id)
    if episode is None:
        raise HTTPException(404, "no such event")
    ensure_site(p, episode.site_id, "operate", "no such event")
    job = TriageJob(episode.site_id, episode.first_event_id, "manual", p.user_id)
    if not runtime.triager.enqueue(job):
        raise HTTPException(503, "too many triages waiting: try again in a few minutes")
    return {"queued": True, "episode": episode.id, "first_event_id": episode.first_event_id}


@router.get("/episodes/{event_id}/triages")
async def list_triages(request: Request, p: ReadP, event_id: str) -> list[dict[str, Any]]:
    """The triages of the episode this event belongs to, newest first."""
    runtime = get_runtime(request)
    episode = await load_episode(runtime, event_id)
    if episode is None:
        raise HTTPException(404, "no such event")
    ensure_site(p, episode.site_id, missing="no such event")
    ids = [e["id"] for e in episode.events]
    return [public(r, v) for r, v in await triages_of(runtime, episode.site_id, ids)]


# --- investigations (ADR 0060) ------------------------------------------------------------

REFUSALS = {
    "no_triage": (404, "no successful triage with this id on this site"),
    "no_model": (409, "no model serves the investigation or the triage role"),
    "running": (409, "an investigation of this episode is already running"),
    "no_new_events": (
        409,
        "already investigated: a new investigation needs new events, "
        "or another connection, model or location",
    ),
    "hourly_cap": (429, "the limit of investigations per hour was reached"),
    "location_not_allowed": (
        409,
        "no model of the investigation role runs where this site allows AI inference",
    ),
    "queue_full": (503, "too many investigations waiting: try again in a few minutes"),
}


def public_investigation(row: AiTriage, checks: list[AiCheck]) -> dict[str, Any]:
    """An investigation as shown: like a triage, with the checks it ran (as asked and
    as sent, aliases only) and the triage it is based on."""
    out = public(row)
    out.pop("validation", None)
    out["based_on"] = row.based_on_id
    out["checks"] = [
        {"ref": c.ref, "round": c.round, "check": c.name, "params": c.params, "result": c.result}
        for c in checks
    ]
    return out


async def investigations_of(
    runtime: Runtime, site_id: str, event_ids: list[str]
) -> list[tuple[AiTriage, list[AiCheck]]]:
    """The investigations of an episode, newest first, with their checks in order."""
    async with runtime.sessionmaker() as s:
        rows = list(
            await s.scalars(
                select(AiTriage)
                .where(
                    AiTriage.site_id == site_id,
                    AiTriage.first_event_id.in_(event_ids),
                    AiTriage.role == INVESTIGATION,
                )
                .order_by(AiTriage.created_at.desc())
                .limit(MAX_LISTED)
            )
        )
        checks: dict[str, list[AiCheck]] = {r.id: [] for r in rows}
        if rows:
            for c in await s.scalars(
                select(AiCheck)
                .where(AiCheck.investigation_id.in_(list(checks)))
                .order_by(AiCheck.round, AiCheck.created_at)
            ):
                checks[c.investigation_id].append(c)
    return [(r, checks[r.id]) for r in rows]


@router.post("/triages/{triage_id}/investigation", status_code=202)
async def ask_for_investigation(request: Request, p: OperateP, triage_id: str) -> dict[str, Any]:
    """Queue an investigation that starts from this successful triage (ADR 0060); it runs
    in the background. Asking spends budget and sends data out: ``operate`` on the
    triage's site."""
    runtime = get_runtime(request)
    async with runtime.sessionmaker() as s:
        triage = await s.get(AiTriage, triage_id)
    if triage is None:
        raise HTTPException(404, REFUSALS["no_triage"][1])
    ensure_site(p, triage.site_id, "operate", REFUSALS["no_triage"][1])
    job = InvestigationJob(triage.site_id, triage.id, p.user_id)
    refused = await runtime.investigator.request(job, datetime.now(UTC))
    if refused is not None:
        status, message = REFUSALS.get(refused, (409, refused))
        raise HTTPException(status, message)
    return {"queued": True, "triage": triage.id, "first_event_id": triage.first_event_id}


@router.get("/episodes/{event_id}/investigations")
async def list_investigations(request: Request, p: ReadP, event_id: str) -> list[dict[str, Any]]:
    """The investigations of the episode this event belongs to, newest first."""
    runtime = get_runtime(request)
    episode = await load_episode(runtime, event_id)
    if episode is None:
        raise HTTPException(404, "no such event")
    ensure_site(p, episode.site_id, missing="no such event")
    ids = [e["id"] for e in episode.events]
    return [
        public_investigation(r, c)
        for r, c in await investigations_of(runtime, episode.site_id, ids)
    ]
