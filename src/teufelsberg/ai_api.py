# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""AI connections and role assignments from the API (ADR 0047).

Connections in the YAML are listed read-only; runtime connections are created, changed
and deleted here with ``admin``. The key goes in ``api_key`` and is never returned. Every
change is audited with field names only. A test lists the provider's models and makes
one tiny call, which counts in the connection's budget.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from teufelsberg.ai.connections import MAX_ROLE_TOKENS, WARN_SHARE, AiStore
from teufelsberg.ai.presets import LOCATION_LABELS, presets
from teufelsberg.ai.spec import MAX_MODELS_PER_ROLE, ROLES, AiError
from teufelsberg.auth.scopes import Principal, require_scope
from teufelsberg.evidence.chain import GLOBAL_CHAIN
from teufelsberg.i18n import _
from teufelsberg.runtime import Runtime, get_runtime

router = APIRouter(prefix="/api/v1")
AdminP = Annotated[Principal, Depends(require_scope("admin"))]
ReadP = Annotated[Principal, Depends(require_scope("read"))]


class ConnectionCreate(BaseModel):
    model_config = ConfigDict(extra="allow")  # the ConnectionSpec fields, checked by the store
    name: str = Field(max_length=63)
    api_key: str | None = Field(default=None, max_length=4096)


class ConnectionPatch(BaseModel):
    """Only the settings given change; ``revision`` is the one last read (409)."""

    model_config = ConfigDict(extra="allow")
    revision: int = Field(ge=0)
    api_key: str | None = Field(default=None, max_length=4096)


class KeyPut(BaseModel):
    model_config = ConfigDict(extra="forbid")
    value: str = Field(max_length=4096)
    revision: int = Field(ge=0)


class RolePut(BaseModel):
    model_config = ConfigDict(extra="forbid")
    models: list[dict[str, Any]] = Field(max_length=MAX_MODELS_PER_ROLE)
    revision: int = Field(ge=0)


class RoleBudgetPut(BaseModel):
    """A role's monthly tokens on top of its connections' budgets (ADR 0071); null: none."""

    model_config = ConfigDict(extra="forbid")
    monthly_tokens: int | None = Field(default=None, ge=1_000, le=MAX_ROLE_TOKENS)


def _http(exc: AiError) -> HTTPException:
    return HTTPException(exc.status, str(exc))


def _store(request: Request) -> AiStore:
    return get_runtime(request).ai_store


async def audit(
    runtime: Runtime, action: str, user_id: str, subject: str, details: dict[str, Any]
) -> None:
    await runtime.writer.append_audit(
        chain_id=GLOBAL_CHAIN,
        site_id=None,
        actor_type="user",
        actor_id=user_id,
        action=action,
        subject=subject,
        details=details,
    )


# --- shared by the API and the Settings page -----------------------------------------------


async def create_connection(
    runtime: Runtime, name: str, data: dict[str, Any], api_key: str | None, user_id: str
) -> dict[str, Any]:
    details = await runtime.ai_store.create(name, data, api_key, user_id)
    await audit(runtime, "ai.connection_created", user_id, f"ai_connection:{name}", details)
    return details


async def update_connection(
    runtime: Runtime,
    name: str,
    changes: dict[str, Any],
    api_key: str | None,
    revision: int,
    user_id: str,
) -> dict[str, Any] | None:
    details = await runtime.ai_store.update(name, changes, api_key, revision, user_id)
    if details is not None:
        await audit(runtime, "ai.connection_changed", user_id, f"ai_connection:{name}", details)
    return details


async def delete_connection(runtime: Runtime, name: str, revision: int, user_id: str) -> None:
    details = await runtime.ai_store.delete(name, revision, user_id)
    await audit(runtime, "ai.connection_deleted", user_id, f"ai_connection:{name}", details)


async def keep_global(runtime: Runtime, name: str, user_id: str) -> dict[str, Any] | None:
    """Keep a connection on its provider's global endpoint knowingly."""
    details = await runtime.ai_store.keep_global(name, user_id)
    if details is not None:
        await audit(runtime, "ai.location_kept", user_id, f"ai_connection:{name}", details)
    return details


async def set_role(
    runtime: Runtime, role: str, models: list[dict[str, Any]], revision: int, user_id: str
) -> dict[str, Any] | None:
    details = await runtime.ai_store.set_role(role, models, revision, user_id)
    if details is not None:
        await audit(runtime, "ai.role_changed", user_id, f"ai_role:{role}", details)
    return details


async def set_role_budget(
    runtime: Runtime, role: str, tokens: int | None, user_id: str
) -> dict[str, Any] | None:
    store = runtime.ai_store
    if role in ROLES and store.role_budgets.get(role) == tokens:
        return None  # unchanged
    details = await store.set_role_budget(role, tokens, user_id)
    await audit(runtime, "ai.role_budget_changed", user_id, f"ai_role:{role}", details)
    return details


async def role_usage(runtime: Runtime, now: datetime) -> dict[str, dict[str, Any]]:
    """Each role's tokens this month against its own budget, if it has one."""
    store = runtime.ai_store
    out: dict[str, dict[str, Any]] = {}
    for role in ROLES:
        used = await store.role_used(role, now)
        limit = store.role_budgets.get(role)
        out[role] = {
            "tokens": used,
            "monthly_tokens": limit,
            "state": "none"
            if limit is None
            else "exhausted"
            if used >= limit
            else "warning"
            if used >= limit * WARN_SHARE
            else "ok",
        }
    return out


def presets_view() -> list[dict[str, Any]]:
    return [
        {
            "id": p.id,
            "title": p.title,
            "kind": p.kind,
            "key_required": p.key_required,
            "default_location": p.default_location,
            "locations": [
                {
                    "location": loc.location,
                    "label": _(LOCATION_LABELS[loc.location]),
                    "base_url": str(loc.base_url).rstrip("/"),
                    "price_factor": loc.price_factor,
                    "geography": loc.geography,
                    "address_editable": loc.address_editable,
                }
                for loc in p.locations
            ],
            "default_model": p.default_model,
            "models": [m.model_dump() for m in p.models],
        }
        for p in presets().values()
    ]


# --- endpoints -------------------------------------------------------------------------------


@router.get("/ai/presets")
async def list_presets(_p: ReadP) -> list[dict[str, Any]]:
    """The providers seetact knows and where each can run inference."""
    return presets_view()


@router.get("/ai/connections")
async def list_connections(request: Request, _p: AdminP) -> list[dict[str, Any]]:
    """Every connection with its origin (config or runtime); keys are never returned."""
    return await _store(request).public(datetime.now(UTC))


@router.get("/ai/connections/{name}")
async def get_connection(request: Request, name: str, _p: AdminP) -> dict[str, Any]:
    try:
        return await _store(request).one(name, datetime.now(UTC))
    except AiError as exc:
        raise _http(exc) from None


@router.post("/ai/connections", status_code=201)
async def post_connection(request: Request, body: ConnectionCreate, p: AdminP) -> dict[str, Any]:
    runtime = get_runtime(request)
    try:
        await create_connection(
            runtime, body.name, dict(body.model_extra or {}), body.api_key, p.user_id
        )
        return await runtime.ai_store.one(body.name, datetime.now(UTC))
    except AiError as exc:
        raise _http(exc) from None


@router.patch("/ai/connections/{name}")
async def patch_connection(
    request: Request, name: str, body: ConnectionPatch, p: AdminP
) -> dict[str, Any]:
    runtime = get_runtime(request)
    try:
        await update_connection(
            runtime, name, dict(body.model_extra or {}), body.api_key, body.revision, p.user_id
        )
        return await runtime.ai_store.one(name, datetime.now(UTC))
    except AiError as exc:
        raise _http(exc) from None


@router.put("/ai/connections/{name}/key")
async def put_key(request: Request, name: str, body: KeyPut, p: AdminP) -> dict[str, Any]:
    runtime = get_runtime(request)
    try:
        await update_connection(runtime, name, {}, body.value, body.revision, p.user_id)
        return await runtime.ai_store.one(name, datetime.now(UTC))
    except AiError as exc:
        raise _http(exc) from None


@router.delete("/ai/connections/{name}", status_code=204)
async def remove_connection(request: Request, name: str, revision: int, p: AdminP) -> None:
    try:
        await delete_connection(get_runtime(request), name, revision, p.user_id)
    except AiError as exc:
        raise _http(exc) from None


@router.post("/ai/connections/{name}/test")
async def post_test(request: Request, name: str, _p: AdminP) -> dict[str, Any]:
    try:
        return await _store(request).test(name, datetime.now(UTC))
    except AiError as exc:
        raise _http(exc) from None


@router.post("/ai/connections/{name}/keep-global", status_code=204)
async def post_keep_global(request: Request, name: str, p: AdminP) -> None:
    """The connection stays on the global endpoint although its provider offers a regional
    one: the reminder in *Needs attention* closes until its location changes."""
    try:
        await keep_global(get_runtime(request), name, p.user_id)
    except AiError as exc:
        raise _http(exc) from None


@router.get("/ai/roles")
async def get_roles(request: Request, _p: AdminP) -> dict[str, Any]:
    """The models serving each role, in order (ADR 0009, 0047)."""
    return _store(request).roles_view()


@router.get("/ai/roles/budgets")
async def get_role_budgets(request: Request, _p: AdminP) -> dict[str, Any]:
    """Each role's tokens this month and its own monthly budget (ADR 0071)."""
    return {"roles": await role_usage(get_runtime(request), datetime.now(UTC))}


@router.put("/ai/roles/{role}/budget")
async def put_role_budget(
    request: Request, role: str, body: RoleBudgetPut, p: AdminP
) -> dict[str, Any]:
    runtime = get_runtime(request)
    try:
        await set_role_budget(runtime, role, body.monthly_tokens, p.user_id)
    except AiError as exc:
        raise _http(exc) from None
    return {"roles": await role_usage(runtime, datetime.now(UTC))}


@router.put("/ai/roles/{role}")
async def put_role(request: Request, role: str, body: RolePut, p: AdminP) -> dict[str, Any]:
    runtime = get_runtime(request)
    try:
        await set_role(runtime, role, body.models, body.revision, p.user_id)
        return runtime.ai_store.roles_view()
    except AiError as exc:
        raise _http(exc) from None
