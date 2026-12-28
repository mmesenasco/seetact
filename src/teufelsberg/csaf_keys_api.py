# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The signing keys of a CSAF source's providers (ADR 0036): see, accept, forget.

``GET /api/v1/sources/{name}/csaf-keys`` needs ``read``. Accepting a proposed key
and forgetting a pinned one need ``admin`` and are audited on the site's chain
(``csaf.key_accepted``, ``csaf.key_forgotten``). A provider whose keys are listed
in the configuration (``fingerprints``) is managed there: both answer 409.
Fingerprints are public key identifiers, not personal data.
"""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import delete, select

from teufelsberg.auth.scopes import Principal, require_scope
from teufelsberg.auth.sites import ensure_site
from teufelsberg.db.models import CsafProviderKey, Source
from teufelsberg.feeds.csaf import CsafOptions
from teufelsberg.feeds.openpgp import normalise_fingerprint
from teufelsberg.runtime import Runtime, get_runtime

router = APIRouter(prefix="/api/v1")
ReadP = Annotated[Principal, Depends(require_scope("read"))]
# an admin of the source's site (ADR 0062, point 3)
AdminP = Annotated[Principal, Depends(require_scope("admin", any_site=True))]


async def _source(runtime: Runtime, name: str) -> tuple[Source, CsafOptions]:
    async with runtime.sessionmaker() as s:
        row = (
            await s.execute(select(Source).where(Source.config_ref == name, Source.managed()))
        ).scalar_one_or_none()
    if row is None:
        raise HTTPException(404, "source not found")
    if row.plugin_type != "csaf":
        raise HTTPException(404, "not a CSAF source")
    active = runtime.sources.get(name)
    raw = dict(active.options) if active else dict((row.definition or {}).get("options") or {})
    return row, CsafOptions.model_validate(raw)


async def key_state(runtime: Runtime, name: str) -> list[dict[str, Any]]:
    row, options = await _source(runtime, name)
    async with runtime.sessionmaker() as s:
        keys = (
            await s.scalars(
                select(CsafProviderKey)
                .where(CsafProviderKey.source_id == row.id)
                .order_by(CsafProviderKey.first_seen_at)
            )
        ).all()
    out = []
    for provider in options.providers:
        mine = [k for k in keys if k.provider == provider.name]

        def listed(status: str, found: list[CsafProviderKey] = mine) -> list[dict[str, str]]:
            return [
                {"fingerprint": k.fingerprint, "since": k.first_seen_at.isoformat()}
                for k in found
                if k.status == status
            ]

        out.append(
            {
                "provider": provider.name,
                "configured": list(provider.fingerprints),
                "pinned": [] if provider.fingerprints else listed("pinned"),
                "proposed": listed("proposed"),
            }
        )
    return out


@router.get("/sources/{name}/csaf-keys")
async def list_keys(request: Request, p: ReadP, name: str) -> dict[str, Any]:
    """Per provider: fingerprints from the configuration, pinned on first use, and
    proposed (a valid signature by another key, waiting for a person)."""
    runtime = get_runtime(request)
    row, _options = await _source(runtime, name)
    ensure_site(p, row.site_id, missing="source not found")
    return {"providers": await key_state(runtime, name)}


class AcceptKey(BaseModel):
    model_config = ConfigDict(extra="forbid")
    # The proposed fingerprint the person checked: accepting never takes another one.
    fingerprint: str = Field(min_length=40, max_length=100)


async def _provider(runtime: Runtime, name: str, provider: str, p: Principal) -> Source:
    row, options = await _source(runtime, name)
    ensure_site(p, row.site_id, "admin", "source not found")
    found = next((p for p in options.providers if p.name == provider), None)
    if found is None:
        raise HTTPException(404, "provider not found")
    if found.fingerprints:
        raise HTTPException(
            409, "this provider's keys are set in the configuration file: change them there"
        )
    return row


@router.post("/sources/{name}/csaf-keys/{provider}/accept")
async def accept_key(
    request: Request, p: AdminP, name: str, provider: str, body: AcceptKey
) -> dict[str, Any]:
    """Replace the pinned key with a proposed one. Check the fingerprint with the
    vendor through another channel first. Audited."""
    runtime = get_runtime(request)
    row = await _provider(runtime, name, provider, p)
    fingerprint = normalise_fingerprint(body.fingerprint)
    if fingerprint is None:
        raise HTTPException(422, "not an OpenPGP fingerprint")
    async with runtime.sessionmaker.begin() as s:
        keys = (
            await s.scalars(
                select(CsafProviderKey).where(
                    CsafProviderKey.source_id == row.id, CsafProviderKey.provider == provider
                )
            )
        ).all()
        chosen = next(
            (k for k in keys if k.status == "proposed" and k.fingerprint == fingerprint), None
        )
        if chosen is None:
            raise HTTPException(409, "this key is not waiting for acceptance")
        before = sorted(k.fingerprint for k in keys if k.status == "pinned")
        for key in keys:
            if key is not chosen:
                await s.delete(key)
        chosen.status = "pinned"
    await runtime.writer.append_audit(
        chain_id=row.site_id,
        site_id=row.site_id,
        actor_type="user",
        actor_id=p.user_id,
        action="csaf.key_accepted",
        subject=f"source:{row.id}",
        details={"provider": provider, "from": before, "to": fingerprint},
    )
    return {"providers": await key_state(runtime, name)}


@router.post("/sources/{name}/csaf-keys/{provider}/forget")
async def forget_keys(request: Request, p: AdminP, name: str, provider: str) -> dict[str, Any]:
    """Forget the pinned and proposed keys: the next valid signature is pinned again.
    Audited."""
    runtime = get_runtime(request)
    row = await _provider(runtime, name, provider, p)
    async with runtime.sessionmaker.begin() as s:
        keys = (
            await s.scalars(
                select(CsafProviderKey.fingerprint).where(
                    CsafProviderKey.source_id == row.id, CsafProviderKey.provider == provider
                )
            )
        ).all()
        await s.execute(
            delete(CsafProviderKey).where(
                CsafProviderKey.source_id == row.id, CsafProviderKey.provider == provider
            )
        )
    if keys:
        await runtime.writer.append_audit(
            chain_id=row.site_id,
            site_id=row.site_id,
            actor_type="user",
            actor_id=p.user_id,
            action="csaf.key_forgotten",
            subject=f"source:{row.id}",
            details={"provider": provider, "fingerprints": sorted(keys)},
        )
    return {"providers": await key_state(runtime, name)}
