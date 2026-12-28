# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The local helper model's switch (ADR 0064): for an admin of all sites.

Turning it on downloads and checks the model in the background; the state says how far
it got. Turning it off drops it from memory and keeps its files.
"""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict

from teufelsberg.auth.scopes import Principal, require_scope
from teufelsberg.evidence.chain import GLOBAL_CHAIN
from teufelsberg.runtime import Runtime, get_runtime

router = APIRouter(prefix="/api/v1")
AdminP = Annotated[Principal, Depends(require_scope("admin"))]


class LocalModelBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool


def local_model_view(runtime: Runtime) -> dict[str, Any]:
    if runtime.local_model is None:
        raise HTTPException(503, "starting")
    return runtime.local_model.status()


async def set_local_model(runtime: Runtime, enabled: bool, actor: str) -> None:
    if runtime.local_model is None:
        raise HTTPException(503, "starting")
    if await runtime.local_model.set_enabled(enabled, actor):
        await runtime.writer.append_audit(
            chain_id=GLOBAL_CHAIN,
            site_id=None,
            actor_type="system" if actor == "cli" else "user",
            actor_id=actor,
            action="local_model.changed",
            subject="local_model",
            details={"enabled": enabled, "model": runtime.local_model.status()["model"]},
        )


@router.get("/settings/local-model")
async def get_local_model(request: Request, _p: AdminP) -> dict[str, Any]:
    """Whether the local helper model is on, and its state."""
    return local_model_view(get_runtime(request))


@router.put("/settings/local-model")
async def put_local_model(request: Request, body: LocalModelBody, p: AdminP) -> dict[str, Any]:
    """Turn the local helper model on (downloaded and checked in the background) or off."""
    runtime = get_runtime(request)
    await set_local_model(runtime, body.enabled, p.user_id)
    return local_model_view(runtime)
