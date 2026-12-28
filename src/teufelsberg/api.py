# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""HTTP API v1. Every route declares its scope (ADR 0015)."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field
from sqlalchemy import func, select

from teufelsberg import __version__, build, credentials
from teufelsberg.auth.scopes import Principal, require_scope
from teufelsberg.auth.sites import check_new_on, ensure_site, site_id_for, visible_sites
from teufelsberg.auth.tokens import create_token
from teufelsberg.db.models import (
    ApiToken,
    ChainHead,
    ConfidenceChange,
    IngestToken,
    InventoryItem,
    LevelChange,
    Site,
    SiteState,
    Source,
    User,
)
from teufelsberg.engine.model import Acknowledge, IncidentDeclared
from teufelsberg.evidence.chain import GLOBAL_CHAIN
from teufelsberg.evidence.verify import verify_all
from teufelsberg.feeds.ioc import read_counts
from teufelsberg.ingest.liveness import heartbeat_step
from teufelsberg.ingest.onboarding import onboarding_status
from teufelsberg.ingest.registry import SourceError, public
from teufelsberg.ingest.rollup import recent_counts, unread_programs, verify_ingest
from teufelsberg.ingest.tokens import (
    RotationError,
    audit_rotation,
    create_ingest_token,
    rotate_ingest_token,
)
from teufelsberg.inventory import describe as describe_item
from teufelsberg.level_shadow import comparison
from teufelsberg.notify.outbox import status as notify_status
from teufelsberg.plugins.api import endpoint_url, file_options
from teufelsberg.plugins.registry import available_plugins, load_plugin
from teufelsberg.runtime import client_ip, get_runtime
from teufelsberg.vault import PII

router = APIRouter(prefix="/api/v1")

ReadP = Annotated[Principal, Depends(require_scope("read"))]
AdminP = Annotated[Principal, Depends(require_scope("admin"))]
# an admin of one site may call it; the handler checks the site (ADR 0062, point 3)
SiteAdminP = Annotated[Principal, Depends(require_scope("admin", any_site=True))]
OperateP = Annotated[Principal, Depends(require_scope("operate"))]


class TokenCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    scopes: list[Literal["read", "operate", "admin", "identity"]] = Field(min_length=1)
    # only these of the person's sites; none: all of them, now and later (ADR 0062, point 6)
    sites: list[str] | None = Field(default=None, min_length=1, max_length=200)


class TokenInfo(BaseModel):
    id: str
    name: str
    scopes: list[str]
    sites: list[str] | None
    created_at: datetime
    last_used_at: datetime | None
    revoked_at: datetime | None
    decoy: bool = False  # never accepted; any use is reported (ADR 0065)


class TokenCreated(TokenInfo):
    token: str  # shown once


@router.get("/status")
async def status(request: Request, p: ReadP) -> dict[str, Any]:
    runtime = get_runtime(request)
    mine = set(visible_sites(runtime, p).values())
    async with runtime.sessionmaker() as s:
        sites = [
            site
            for site in (await s.execute(select(Site).order_by(Site.name))).scalars()
            if site.id in mine
        ]
        states = {st.site_id: st for st in (await s.execute(select(SiteState))).scalars()}
        # the evidence chains and the delivery backlog are the instance's (ADR 0062)
        heads = (await s.execute(select(ChainHead))).scalars().all() if p.every_site else []
        channels = _channels_of(runtime, p, await notify_status(s, runtime.channels))
    tls = runtime.tls
    return {
        "version": __version__,
        "commit": build.commit(),
        # observe-only until a responder can change another system (ADR 0072)
        "mode": "acting" if runtime.actuators.acting() else "observe-only",
        "tls": None
        if tls is None
        else {
            "mode": tls.mode,
            "fingerprint_sha256": tls.fingerprint,
            "not_after": tls.not_after.isoformat(),
        },
        "sites": [
            {
                "name": site.name,
                "level": states[site.id].level if site.id in states else None,
                "confidence": states[site.id].confidence if site.id in states else "unknown",
                "mode": "acting" if runtime.actuators.acting(site.name) else "observe-only",
            }
            for site in sites
        ],
        "chains": {h.chain_id: {"seq": h.seq, "head_hash": h.head_hash} for h in heads},
        "notifications": {
            "pending": sum(c["pending"] for c in channels),
            "failed": sum(c["failed"] for c in channels),
        },
    }


@router.get("/tls/certificate")
async def tls_certificate(request: Request, _p: ReadP) -> Response:
    """The certificate seetact serves (PEM), for tools that must trust a self-signed one
    (ADR 0046). The key never leaves the data directory."""
    tls = get_runtime(request).tls
    if tls is None:
        raise HTTPException(404, "seetact does not serve HTTPS itself (server.tls.mode is off)")
    return Response(
        tls.pem(),
        media_type="application/x-pem-file",
        headers={"Content-Disposition": 'attachment; filename="seetact.crt"'},
    )


# --- notifications (ADR 0028) -----------------------------------------------------------


@router.get("/notifications")
async def notifications(request: Request, p: ReadP) -> list[dict[str, Any]]:
    """Each channel's delivery state: backlog, failures, last success, last error code.
    URLs and secrets are never returned."""
    runtime = get_runtime(request)
    async with runtime.sessionmaker() as s:
        return _channels_of(runtime, p, await notify_status(s, runtime.channels))


def _channels_of(runtime: Any, p: Principal, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The channels that serve one of the person's sites (ADR 0062); a channel for every
    site serves theirs too. One no longer configured is the instance's."""
    if p.every_site:
        return rows
    mine = set(visible_sites(runtime, p))
    out = []
    for row in rows:
        channel = runtime.channels.get(row["name"])
        if channel is None:
            continue
        sites = set(channel.settings.sites)
        if not sites or sites & mine:
            out.append(row)
    return out


# --- alert level (ADR 0022) -------------------------------------------------------------


class HumanDecision(BaseModel):
    reason: str = Field(min_length=1, max_length=500)


@router.get("/level")
async def level(request: Request, p: ReadP, site: str | None = None) -> list[dict[str, Any]]:
    """Current level and confidence per site, and why (live explanation)."""
    runtime = get_runtime(request)
    names = {site: site_id_for(runtime, p, site)} if site is not None else visible_sites(runtime, p)
    now = datetime.now(UTC)
    async with runtime.sessionmaker() as s:
        states = {st.site_id: st for st in (await s.execute(select(SiteState))).scalars()}
    out = []
    for name, site_id in names.items():
        st = states.get(site_id)
        service = runtime.engine_service
        out.append(
            {
                "site": name,
                "level": st.level if st else None,
                "confidence": st.confidence if st else "unknown",
                "calibrating": st.calibrating if st else True,
                "acknowledgement_pending": st.acknowledgement_pending if st else False,
                "updated_at": st.updated_at.isoformat() if st else None,
                "explanation": service.explain(site_id, now)
                if service is not None and site_id in service.sites
                else None,
            }
        )
    return out


@router.get("/level/comparison")
async def level_comparison(
    request: Request, p: ReadP, site: str, days: Annotated[int, Query(ge=1, le=90)] = 14
) -> dict[str, Any]:
    """The level beside the one the new count gives (ADR 0076): the share of time they
    agree, and each period they did not. The new count decides nothing."""
    runtime = get_runtime(request)
    site_id = site_id_for(runtime, p, site)
    async with runtime.sessionmaker() as s:
        found = await comparison(s, site_id, datetime.now(UTC), days)
    if found is None:
        raise HTTPException(status_code=404, detail="the new count has not run yet")
    return {"site": site, **found}


@router.get("/level/history")
async def level_history(
    request: Request, p: ReadP, site: str, limit: int = 50
) -> list[dict[str, Any]]:
    """Level and confidence changes, newest first, from the evidence chain."""
    site_id = site_id_for(get_runtime(request), p, site)
    limit = max(1, min(limit, 500))
    runtime = get_runtime(request)
    async with runtime.sessionmaker() as s:
        levels = (
            (
                await s.execute(
                    select(LevelChange)
                    .where(LevelChange.site_id == site_id)
                    .order_by(LevelChange.seq.desc())
                    .limit(limit)
                )
            )
            .scalars()
            .all()
        )
        confidences = (
            (
                await s.execute(
                    select(ConfidenceChange)
                    .where(ConfidenceChange.site_id == site_id)
                    .order_by(ConfidenceChange.seq.desc())
                    .limit(limit)
                )
            )
            .scalars()
            .all()
        )
        items: list[dict[str, Any]] = []
        for lc in levels:
            contributions = []
            for c in lc.contributions or []:
                entity = c.get("entity")
                shown = dict(c)
                if isinstance(entity, str) and entity.startswith("pd:"):
                    shown["entity_value"] = await runtime.vault.resolve(s, entity)  # None: erased
                contributions.append(shown)
            items.append(
                {
                    "kind": "level",
                    "seq": lc.seq,
                    "at": lc.at.isoformat(),
                    "from": lc.from_level,
                    "to": lc.to_level,
                    "reason_template": lc.reason_template,
                    "reason_params": lc.reason_params,
                    "contributions": contributions,
                    "config_version": lc.config_version,
                }
            )
        for cc in confidences:
            items.append(
                {
                    "kind": "confidence",
                    "seq": cc.seq,
                    "at": cc.at.isoformat(),
                    "from": cc.from_state,
                    "to": cc.to_state,
                    "reason_template": cc.reason_template,
                    "reason_params": cc.reason_params,
                    "stale_source_ids": cc.stale_source_ids,
                    "config_version": cc.config_version,
                }
            )
    items.sort(key=lambda i: i["seq"], reverse=True)
    return items[:limit]


async def _decision(
    request: Request, site: str, p: Principal, body: HumanDecision, action: str
) -> dict[str, Any]:
    runtime = get_runtime(request)
    service = runtime.engine_service
    if service is None:
        raise HTTPException(503, "the level engine is disabled")
    site_id = site_id_for(runtime, p, site, "operate")
    now = datetime.now(UTC)
    if action == "level.acknowledged":
        async with runtime.sessionmaker() as s:
            st = await s.get(SiteState, site_id)
        if st is None or not st.acknowledgement_pending:
            raise HTTPException(409, "no level-5 acknowledgement is pending for this site")
    await runtime.writer.append_audit(
        chain_id=site_id,
        site_id=site_id,
        actor_type="user",
        actor_id=p.user_id,
        action=action,
        subject=f"site:{site_id}",
        details={"reason": body.reason},
    )
    inp = (
        Acknowledge(at=now, by=p.user_id)
        if action == "level.acknowledged"
        else IncidentDeclared(at=now, by=p.user_id)
    )
    await service.submit(site_id, inp)
    case_id = None
    if action == "incident.declared" and runtime.coordinator is not None:
        # the newest draft opens, or a new case (ADR 0071)
        case_id = await runtime.coordinator.on_declared(site_id, p.user_id)
    async with runtime.sessionmaker() as s:
        st = await s.get(SiteState, site_id)
    out: dict[str, Any] = {
        "site": site,
        "level": st.level if st else None,
        "acknowledgement_pending": st.acknowledgement_pending if st else False,
    }
    if case_id is not None:
        out["case"] = case_id
    return out


@router.post("/sites/{site}/level/acknowledge")
async def acknowledge_level(
    request: Request, site: str, body: HumanDecision, p: OperateP
) -> dict[str, Any]:
    """Allow the descent from level 5 (ADR 0022). Never lowers below what the inputs justify."""
    return await _decision(request, site, p, body, "level.acknowledged")


@router.post("/sites/{site}/incident")
async def declare_incident(
    request: Request, site: str, body: HumanDecision, p: OperateP
) -> dict[str, Any]:
    """Declare an incident: level 5 until acknowledged (ADR 0022), and a case open for it:
    the newest draft, or a new one when no case is open (ADR 0071)."""
    return await _decision(request, site, p, body, "incident.declared")


async def _token_counts(s: Any) -> dict[str, int]:
    rows = await s.execute(
        select(IngestToken.source_id, func.count())
        .where(IngestToken.revoked_at.is_(None))
        .group_by(IngestToken.source_id)
    )
    return {source_id: int(n) for source_id, n in rows.all()}


@router.get("/sources")
async def sources(
    request: Request, p: ReadP, include: Literal["retired"] | None = None
) -> list[dict[str, Any]]:
    """Sources with origin, health and freshness (ui-ia.md, Sources; ADR 0020)."""
    runtime = get_runtime(request)
    async with runtime.sessionmaker() as s:
        query = (
            select(Source)
            .where(Source.site_id.in_(visible_sites(runtime, p).values()), Source.managed())
            .order_by(Source.config_ref)
        )
        if include != "retired":
            query = query.where(Source.status != "retired")
        rows = (await s.execute(query)).scalars().all()
        site_names = {site.id: site.name for site in (await s.execute(select(Site))).scalars()}
        counts = await _token_counts(s)
    return [public(r, site_names.get(r.site_id), counts.get(r.id, 0)) for r in rows]


def _source_error(exc: SourceError) -> Response:
    if exc.status == 412:
        return JSONResponse(
            {"detail": str(exc), **exc.extra},
            status_code=412,
            headers={"ETag": f'"{exc.extra["revision"]}"'},
        )
    raise HTTPException(exc.status, str(exc))


async def _detail(request: Request, name: str, p: Principal) -> tuple[dict[str, Any], int]:
    runtime = get_runtime(request)
    async with runtime.sessionmaker() as s:
        row = (
            await s.execute(select(Source).where(Source.config_ref == name, Source.managed()))
        ).scalar_one_or_none()
        if row is None:
            raise HTTPException(404, "source not found")
        ensure_site(p, row.site_id, missing="source not found")
        site = await s.get(Site, row.site_id)
        counts = await _token_counts(s)
        stored = await credentials.states(s, row.id)
        now = datetime.now(UTC)
        last_24h = await recent_counts(s, row.site_id, row.id, row.config_ref, now)
        unread = await unread_programs(s, row.id, now)
    data = public(row, site.name if site else None, counts.get(row.id, 0))
    data["definition"] = row.definition or {}
    # accepted: new events; deduplicated: repeats merged into an event; aggregated:
    # counted into a flood summary; filtered: not security events; not_recognised: lines
    # the plugin does not understand; rejected: refused.
    data["last_24h"] = last_24h
    # whose lines they are: names and counts, never the text
    data["unread_programs"] = unread
    cls = available_plugins().get(row.plugin_type)
    if cls is not None and cls.source_class == "ioc-feed":
        # what the last good read kept and skipped, by reason: counts only (ADR 0052)
        data["indicators"] = read_counts(row.plugin_state)
    # Write-only (ADR 0020): whether each credential is set and when, never the value.
    data["credentials"] = {
        option: {"set": True, "changed_at": st.changed_at.isoformat(), "changed_by": st.changed_by}
        for option, st in sorted(stored.items())
    }
    return data, row.revision


@router.get("/sources/{name}")
async def source_detail(request: Request, name: str, p: ReadP) -> Response:
    """Definition (never a secret), status and revision; the revision is the ETag."""
    data, revision = await _detail(request, name, p)
    return JSONResponse(data, headers={"ETag": f'"{revision}"'})


def _setup(request: Request, name: str, plugin_type: str, token: str) -> list[dict[str, Any]]:
    """The plugin's ready-to-paste steps, with this token embedded."""
    runtime = get_runtime(request)
    active = runtime.sources.get(name)
    plugin = active.plugin if active else load_plugin(plugin_type)()
    options = active.options if active else {}
    url = endpoint_url(runtime.settings.server.public_url, name)
    steps = list(plugin.setup(url, token, options))
    if plugin.mode == "push" and token:  # a sign of life besides events (ADR 0050)
        steps.append(heartbeat_step(url, token))
    return [step.model_dump() for step in steps]


@router.post("/sources", status_code=201)
async def create_source(request: Request, body: dict[str, Any], p: SiteAdminP) -> Response:
    """Create a source; with ``issue_token`` (a token name) the response also carries the
    token, shown once, and the setup steps with it embedded: one step to connect."""
    runtime = get_runtime(request)
    check_new_on(runtime, p, body.get("site", "default"))
    body = dict(body)
    token_name = body.pop("issue_token", None)
    if token_name is not None and not (isinstance(token_name, str) and 0 < len(token_name) <= 100):
        raise HTTPException(422, "issue_token: a token name of 1 to 100 characters")
    try:
        row = await runtime.registry.create(body, p.user_id)
    except SourceError as exc:
        return _source_error(exc)
    data, revision = await _detail(request, row.config_ref, p)
    if token_name is not None and row.mode == "push":
        issued = await _issue_token(
            request, _SourceRef(row.id, row.site_id, row.config_ref), token_name, None, p.user_id
        )
        data["token"] = issued["token"]
        data["setup"] = _setup(request, row.config_ref, row.plugin_type, issued["token"])
    elif row.mode == "syslog":  # no token: the device is bound by its address or certificate
        data["setup"] = _setup(request, row.config_ref, row.plugin_type, "")
    return JSONResponse(data, status_code=201, headers={"ETag": f'"{revision}"'})


@router.patch("/sources/{name}")
async def update_source(
    request: Request, name: str, body: dict[str, Any], p: SiteAdminP
) -> Response:
    await administered_source(request, name, p)
    try:
        await get_runtime(request).registry.update(
            name, body, p.user_id, request.headers.get("if-match")
        )
    except SourceError as exc:
        return _source_error(exc)
    data, revision = await _detail(request, name, p)
    return JSONResponse(data, headers={"ETag": f'"{revision}"'})


class FetchRefused(Exception):
    """Why a read cannot be started now; ``code`` for the API, ``until`` when to retry."""

    def __init__(self, code: str, message: str, until: datetime | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.until = until


async def administered_source(request: Request, name: str, p: Principal) -> Source:
    """A source the person administers (ADR 0062, point 3): another site's is not found,
    one of a site they only read is refused."""
    async with get_runtime(request).sessionmaker() as s:
        row = (
            await s.execute(select(Source).where(Source.config_ref == name, Source.managed()))
        ).scalar_one_or_none()
    if row is None:
        raise HTTPException(404, "source not found")
    ensure_site(p, row.site_id, "admin", "source not found")
    return row


async def start_fetch(request: Request, name: str, p: Principal) -> None:
    """Wake a reading source now ("Fetch now"); audited. Refused while the provider asks to
    wait (Retry-After): reading anyway would only make the wait longer."""
    runtime = get_runtime(request)
    row = await administered_source(request, name, p)
    until = row.retry_after_until
    if until is not None and until.tzinfo is None:
        until = until.replace(tzinfo=UTC)
    if until is not None and until > datetime.now(UTC):
        raise FetchRefused("provider_asked_to_wait", "the provider asked to wait", until)
    if row.status in ("disabled", "retired") or not runtime.plugin_host.fetch_now(name):
        raise FetchRefused("not_fetchable", "this source reads nothing seetact can start now")
    await runtime.writer.append_audit(
        chain_id=row.site_id,
        site_id=row.site_id,
        actor_type="user",
        actor_id=p.user_id,
        action="source.fetch_requested",
        subject=f"source:{row.config_ref}",
        details={"source": row.config_ref},
    )


@router.post("/sources/{name}/fetch", status_code=202)
async def fetch_source(request: Request, name: str, p: SiteAdminP) -> Response:
    """Read a source now instead of at its next interval (feeds: lists, catalogues)."""
    try:
        await start_fetch(request, name, p)
    except FetchRefused as exc:
        body: dict[str, Any] = {"detail": str(exc), "code": exc.code}
        if exc.until is not None:
            body["retry_after_until"] = exc.until.isoformat()
        return JSONResponse(body, status_code=409)
    return JSONResponse({"status": "requested"}, status_code=202)


class CredentialBody(BaseModel):
    value: str = Field(min_length=1, max_length=16 * 1024)


@router.put("/sources/{name}/credentials/{option}", status_code=204)
async def set_source_credential(
    request: Request, name: str, option: str, body: CredentialBody, p: SiteAdminP
) -> Response:
    """Store or replace an outbound credential (ADR 0020); never returned."""
    await administered_source(request, name, p)
    try:
        await get_runtime(request).registry.set_credential(name, option, body.value, p.user_id)
    except SourceError as exc:
        return _source_error(exc)
    return Response(status_code=204)


@router.delete("/sources/{name}/credentials/{option}", status_code=204)
async def clear_source_credential(
    request: Request, name: str, option: str, p: SiteAdminP
) -> Response:
    await administered_source(request, name, p)
    try:
        await get_runtime(request).registry.clear_credential(name, option, p.user_id)
    except SourceError as exc:
        return _source_error(exc)
    return Response(status_code=204)


@router.delete("/sources/{name}", status_code=204)
async def retire_source(request: Request, name: str, p: SiteAdminP) -> Response:
    """Retire: history kept, tokens revoked, name reserved (ADR 0020)."""
    await administered_source(request, name, p)
    try:
        await get_runtime(request).registry.retire(name, p.user_id, request.headers.get("if-match"))
    except SourceError as exc:
        return _source_error(exc)
    return Response(status_code=204)


@router.post("/sources/{name}/restore")
async def restore_source(request: Request, name: str, p: SiteAdminP) -> Response:
    await administered_source(request, name, p)
    try:
        await get_runtime(request).registry.restore(
            name, p.user_id, request.headers.get("if-match")
        )
    except SourceError as exc:
        return _source_error(exc)
    data, revision = await _detail(request, name, p)
    return JSONResponse(data, headers={"ETag": f'"{revision}"'})


def _info(
    t: ApiToken, names: Mapping[str, str], owners: dict[str, str] | None = None
) -> dict[str, Any]:
    """``names``: site id -> name. A site since removed is left out."""
    info = TokenInfo(
        id=t.id,
        name=t.name,
        scopes=list(t.scopes),
        sites=None if t.site_ids is None else sorted(names[s] for s in t.site_ids if s in names),
        created_at=t.created_at,
        last_used_at=t.last_used_at,
        revoked_at=t.revoked_at,
        decoy=bool(t.decoy),
    ).model_dump(mode="json")
    if owners is not None:
        info["user_id"] = t.user_id
        info["owner"] = owners.get(t.user_id)
    return info


async def token_list(runtime: Any, p: Principal, *, everyone: bool = False) -> list[dict[str, Any]]:
    """The person's own API tokens; with ``everyone``, an admin of all sites gets every
    token and its owner (ADR 0062)."""
    q = select(ApiToken).order_by(ApiToken.created_at)
    if not (everyone and p.instance_admin):
        q = q.where(ApiToken.user_id == p.user_id)
    async with runtime.sessionmaker() as s:
        tokens = (await s.execute(q)).scalars().all()
        owners = None
        if everyone and p.instance_admin:
            owners = {u.id: u.login for u in (await s.execute(select(User))).scalars()}
    names = {site_id: name for name, site_id in runtime.site_ids.items()}
    return [_info(t, names, owners) for t in tokens]


async def make_token(
    request: Request,
    p: Principal,
    name: str,
    scopes: list[str],
    sites: list[str] | None = None,
) -> tuple[dict[str, Any], str]:
    """A token for the person, with at most what they hold, on all their sites or on
    ``sites`` (names of sites they read; another answers 404) (ADR 0062); audited."""
    runtime = get_runtime(request)
    beyond = sorted(set(scopes) - p.scopes)
    if beyond:  # a token never holds more than its owner (ADR 0062)
        raise HTTPException(403, f"you do not hold: {', '.join(beyond)}")
    site_ids = None if sites is None else sorted({site_id_for(runtime, p, site) for site in sites})
    async with runtime.sessionmaker.begin() as s:
        token, raw = await create_token(
            s, user_id=p.user_id, name=name, scopes=list(set(scopes)), site_ids=site_ids
        )
    await runtime.writer.append_audit(
        chain_id=GLOBAL_CHAIN,
        site_id=None,
        actor_type="user",
        actor_id=p.user_id,
        action="token.created",
        subject=f"token:{token.id}",
        details={
            "scopes": list(token.scopes),
            "sites": None if sites is None else sorted(set(sites)),
            "client_ip": PII("ip", client_ip(request)),
        },
    )
    names = {site_id: n for n, site_id in runtime.site_ids.items()}
    return _info(token, names), raw


async def end_token(request: Request, p: Principal, token_id: str) -> None:
    """Revoke a token: one's own, or any for an admin of all sites; another person's is
    not found. Audited."""
    runtime = get_runtime(request)
    async with runtime.sessionmaker.begin() as s:
        token = await s.get(ApiToken, token_id)
        if token is None or (token.user_id != p.user_id and not p.instance_admin):
            raise HTTPException(404, "token not found")
        if token.revoked_at is None:
            token.revoked_at = datetime.now(UTC)
    await runtime.writer.append_audit(
        chain_id=GLOBAL_CHAIN,
        site_id=None,
        actor_type="user",
        actor_id=p.user_id,
        action="token.revoked",
        subject=f"token:{token_id}",
        details={"client_ip": PII("ip", client_ip(request))},
    )


@router.get("/tokens")
async def list_tokens(
    request: Request, p: ReadP, all: Literal["1"] | None = None
) -> list[dict[str, Any]]:
    """Your API tokens; ``?all=1`` for an admin of all sites: every person's, with the
    owner. Never the token itself."""
    if all and not p.instance_admin:
        raise HTTPException(403, "every person's tokens are for an admin of all sites")
    return await token_list(get_runtime(request), p, everyone=bool(all))


@router.post("/tokens", status_code=201)
async def new_token(request: Request, body: TokenCreate, p: ReadP) -> dict[str, Any]:
    """A token for yourself, with scopes you hold; the token is shown once."""
    info, raw = await make_token(request, p, body.name, list(body.scopes), body.sites)
    return {**info, "token": raw}


@router.delete("/tokens/{token_id}", status_code=204)
async def revoke_token(request: Request, token_id: str, p: ReadP) -> Response:
    await end_token(request, p, token_id)
    return Response(status_code=204)


class IngestTokenCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    expires_days: int | None = Field(default=None, ge=1, le=3650)


class IngestTokenRotate(BaseModel):
    token_id: str | None = None  # needed when the source has several active tokens
    name: str | None = Field(default=None, min_length=1, max_length=100)
    grace_hours: int = Field(default=24, ge=0, le=168)  # 0 revokes the old token at once


def _ingest_info(t: IngestToken) -> dict[str, Any]:
    def iso(value: datetime | None) -> str | None:
        return value.isoformat() if value else None

    return {
        "id": t.id,
        "name": t.name,
        "created_at": iso(t.created_at),
        "created_by": t.created_by,
        "expires_at": iso(t.expires_at),
        "last_used_at": iso(t.last_used_at),
        "revoked_at": iso(t.revoked_at),
        "replaced_by": t.replaced_by,
    }


@dataclass
class _SourceRef:
    id: str
    site_id: str
    name: str


async def _push_source(request: Request, name: str, *, for_new_token: bool = False) -> _SourceRef:
    """The push source's row, whatever its status (tokens of paused or retired sources
    stay listable); a new token needs a source that is not retired."""
    async with get_runtime(request).sessionmaker() as s:
        row = (
            await s.execute(select(Source).where(Source.config_ref == name, Source.managed()))
        ).scalar_one_or_none()
    if row is None or row.mode != "push":
        raise HTTPException(404, "source not found")
    if for_new_token and row.status == "retired":
        raise HTTPException(409, "the source is retired; restore it first")
    return _SourceRef(row.id, row.site_id, row.config_ref)


@router.get("/sources/{name}/onboarding")
async def source_onboarding(
    request: Request, name: str, p: ReadP, token_id: str | None = None
) -> dict[str, Any]:
    """Waiting for the first push with the newest token, received, or rejected with
    the reason (and the address seen, which is what ``allowed_ips`` needs).
    For a syslog source: waiting or received, the ports, and the senders bound to no
    source seen in the last hour (a device sending from another address)."""
    runtime = get_runtime(request)
    async with runtime.sessionmaker() as s:
        found = (
            await s.execute(select(Source).where(Source.config_ref == name, Source.managed()))
        ).scalar_one_or_none()
    if found is not None:
        ensure_site(p, found.site_id, missing="source not found")
    if found is not None and found.mode == "syslog":
        from teufelsberg.web.sources import syslog_status

        return {"source": name, **syslog_status(request, found).public()}
    src = await _push_source(request, name)
    async with get_runtime(request).sessionmaker() as s:
        row = await s.get(Source, src.id)
        status = await onboarding_status(s, row, token_id) if row else None
    if status is None:
        raise HTTPException(404, "token not found")
    return {"source": name, **status.public()}


@router.get("/sources/{name}/tokens")
async def list_ingest_tokens(request: Request, name: str, p: ReadP) -> list[dict[str, Any]]:
    """Token metadata only: never the token or its hash (ADR 0020)."""
    src = await _push_source(request, name)
    ensure_site(p, src.site_id, missing="source not found")
    async with get_runtime(request).sessionmaker() as s:
        rows = (
            await s.execute(
                select(IngestToken)
                .where(IngestToken.source_id == src.id)
                .order_by(IngestToken.created_at)
            )
        ).scalars()
        return [_ingest_info(t) for t in rows]


async def _issue_token(
    request: Request,
    src: _SourceRef,
    name: str,
    expires_days: int | None,
    user_id: str,
) -> dict[str, Any]:
    runtime = get_runtime(request)
    expires = datetime.now(UTC) + timedelta(days=expires_days) if expires_days else None
    async with runtime.sessionmaker.begin() as s:
        token, raw = await create_ingest_token(
            s,
            site_id=src.site_id,
            source_id=src.id,
            name=name,
            created_by=user_id,
            expires_at=expires,
        )
    await runtime.writer.append_audit(
        chain_id=src.site_id,
        site_id=src.site_id,
        actor_type="user",
        actor_id=user_id,
        action="ingest_token.created",
        subject=f"source:{src.name}",
        details={
            "token_id": token.id,
            "name": token.name,
            "expires_at": expires.isoformat() if expires else None,
            "client_ip": PII("ip", client_ip(request)),
        },
    )
    return {**_ingest_info(token), "token": raw}  # shown once


@router.post("/sources/{name}/tokens", status_code=201)
async def new_ingest_token(
    request: Request, name: str, body: IngestTokenCreate, p: SiteAdminP
) -> dict[str, Any]:
    await administered_source(request, name, p)
    src = await _push_source(request, name, for_new_token=True)
    issued = await _issue_token(request, src, body.name, body.expires_days, p.user_id)
    async with get_runtime(request).sessionmaker() as s:
        plugin_type = (await s.get(Source, src.id)).plugin_type  # type: ignore[union-attr]
    issued["setup"] = _setup(request, src.name, plugin_type, issued["token"])
    return issued


@router.post("/sources/{name}/tokens/rotate", status_code=201)
async def rotate_ingest_token_route(
    request: Request, name: str, body: IngestTokenRotate, p: SiteAdminP
) -> Response:
    """A new token with a fresh setup; the old one keeps working for ``grace_hours``
    so the tool can be updated without a gap, then expires by itself."""
    runtime = get_runtime(request)
    await administered_source(request, name, p)
    src = await _push_source(request, name, for_new_token=True)
    async with runtime.sessionmaker.begin() as s:
        try:
            rotation = await rotate_ingest_token(
                s,
                source_id=src.id,
                site_id=src.site_id,
                token_id=body.token_id,
                created_by=p.user_id,
                grace=timedelta(hours=body.grace_hours),
                name=body.name,
                now=datetime.now(UTC),
            )
        except RotationError as exc:  # nothing was changed; describe while attached
            content: dict[str, Any] = {"detail": str(exc)}
            if exc.candidates:
                content["active_tokens"] = [_ingest_info(t) for t in exc.candidates]
            return JSONResponse(content, status_code=exc.status)
    await audit_rotation(
        runtime.writer,
        src.site_id,
        src.name,
        rotation,
        "user",
        p.user_id,
        PII("ip", client_ip(request)),
    )
    async with runtime.sessionmaker() as s:
        plugin_type = (await s.get(Source, src.id)).plugin_type  # type: ignore[union-attr]
    data = {
        **_ingest_info(rotation.new),
        "token": rotation.raw,  # shown once
        "replaces": _ingest_info(rotation.old),
        "setup": _setup(request, src.name, plugin_type, rotation.raw),
    }
    return JSONResponse(data, status_code=201)


@router.delete("/sources/{name}/tokens/{token_id}", status_code=204)
async def revoke_ingest_token(
    request: Request, name: str, token_id: str, p: SiteAdminP
) -> Response:
    runtime = get_runtime(request)
    await administered_source(request, name, p)
    src = await _push_source(request, name)
    async with runtime.sessionmaker.begin() as s:
        token = await s.get(IngestToken, token_id)
        if token is None or token.source_id != src.id:
            raise HTTPException(404, "token not found")
        if token.revoked_at is None:
            token.revoked_at = datetime.now(UTC)
    await runtime.writer.append_audit(
        chain_id=src.site_id,
        site_id=src.site_id,
        actor_type="user",
        actor_id=p.user_id,
        action="ingest_token.revoked",
        subject=f"source:{src.name}",
        details={"token_id": token_id, "client_ip": PII("ip", client_ip(request))},
    )
    return Response(status_code=204)


@router.get("/inventory")
async def inventory(request: Request, p: ReadP, site: str | None = None) -> list[dict[str, Any]]:
    """Declared products per site (YAML, or imported from CSV: ADR 0035), for KEV matching,
    with the addresses and hostnames that bind them to assets."""
    runtime = get_runtime(request)
    names = {site_id: name for name, site_id in runtime.site_ids.items()}
    query = select(InventoryItem).order_by(InventoryItem.vendor, InventoryItem.product)
    if site is not None:
        query = query.where(InventoryItem.site_id == site_id_for(runtime, p, site))
    else:
        query = query.where(InventoryItem.site_id.in_(visible_sites(runtime, p).values()))
    async with runtime.sessionmaker() as s:
        rows = (await s.execute(query)).scalars().all()
    return [{"id": r.id, "site": names.get(r.site_id), **describe_item(r)} for r in rows]


@router.get("/plugins")
async def plugins(request: Request, _p: ReadP) -> list[dict[str, Any]]:
    """Installed collector plugins and their typed options, for forms (ADR 0020)."""
    result = []
    for name, cls in sorted(available_plugins().items()):
        result.append(
            {
                "name": name,
                "version": cls.version,
                "mode": cls.mode,
                "title": cls.title or name,
                "summary": cls.summary,
                "source_class": cls.source_class,
                "options_schema": cls.options_model.model_json_schema(),
                "file_options": sorted(file_options(cls.options_model)),
            }
        )
    return result


@router.get("/evidence/verify")
async def verify(request: Request, _p: AdminP) -> dict[str, Any]:
    runtime = get_runtime(request)
    results = await verify_all(runtime.sessionmaker)
    ingest = await verify_ingest(
        runtime.sessionmaker, runtime.settings_store.retention().events_days
    )
    return {
        "ok": all(r.ok for r in results) and ingest["ok"],
        "chains": [r.as_dict() for r in results],
        "ingest": ingest,
    }
