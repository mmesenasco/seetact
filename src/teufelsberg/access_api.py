# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Settings → Access (ADR 0063): the single sign-on provider. For an admin of all sites.

A provider in the configuration file is shown read-only. The client secret is write-only:
sent to set or replace it, ``null`` to drop it, left out to keep it. The test reads the
provider's discovery document and key set, and sends no secret.
"""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from teufelsberg.auth import access
from teufelsberg.auth.oidc import OidcError
from teufelsberg.auth.scopes import Principal, require_scope
from teufelsberg.auth.sso import KEEP, SsoError
from teufelsberg.auth.sso_routes import redirect_uri
from teufelsberg.config import GroupRole
from teufelsberg.runtime import Runtime, get_runtime

router = APIRouter(prefix="/api/v1")
AdminP = Annotated[Principal, Depends(require_scope("admin"))]


class AccessBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    issuer: str = Field(max_length=500)
    client_id: str = Field(max_length=300)
    client_secret: str | None = Field(default="", max_length=2000)  # "": keep
    label: str = Field(default="single sign-on", max_length=60)
    scopes: str = Field(default="openid email profile", max_length=300)
    groups_claim: str = Field(default="groups", max_length=100)
    create_people: bool = False
    group_roles: list[GroupRole] = Field(default_factory=list, max_length=200)
    revision: int = Field(ge=0)


class LocalSignInBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    on: bool
    revision: int = Field(ge=0)


def access_view(runtime: Runtime, request: Request) -> dict[str, Any]:
    store = runtime.settings_store
    return {
        **runtime.sso.view(),
        "redirect_uri": redirect_uri(request),
        "local_sign_in": {
            "on": store.local_sign_in(),
            "origin": store.local_sign_in_origin(),
            "revision": store.local_sign_in_revision(),
        },
    }


async def remove_provider(runtime: Runtime, p: Principal, revision: int) -> None:
    if not runtime.settings_store.local_sign_in():
        raise HTTPException(
            409, "sign-in with a password is off: turn it on before removing single sign-on"
        )
    try:
        await runtime.sso.delete(revision, p.user_id)
    except SsoError as exc:
        raise HTTPException(exc.status, str(exc)) from None


async def save_access(runtime: Runtime, p: Principal, body: AccessBody) -> None:
    for rule in body.group_roles:
        if rule.site is not None and rule.site not in runtime.site_ids:
            raise HTTPException(422, f"no such site {rule.site!r}")
    data = body.model_dump(exclude={"client_secret", "revision"}, mode="json")
    secret: object = KEEP if body.client_secret == "" else body.client_secret
    try:
        await runtime.sso.save(data, secret, body.revision, p.user_id)
    except SsoError as exc:
        raise HTTPException(exc.status, str(exc)) from None


async def test_access(runtime: Runtime) -> dict[str, Any]:
    client = runtime.sso.client()
    if client is None:
        return {"ok": False, "error": "not_configured"}
    try:
        provider = await client.provider()
    except OidcError as exc:
        return {"ok": False, "error": exc.code, "message": str(exc)}
    return {"ok": True, "authorization_endpoint": provider.authorization_endpoint}


@router.get("/settings/access")
async def get_access(request: Request, _p: AdminP) -> dict[str, Any]:
    return access_view(get_runtime(request), request)


@router.put("/settings/access")
async def put_access(request: Request, body: AccessBody, p: AdminP) -> dict[str, Any]:
    runtime = get_runtime(request)
    await save_access(runtime, p, body)
    return access_view(runtime, request)


@router.delete("/settings/access", status_code=204)
async def delete_access(request: Request, revision: int, p: AdminP) -> Response:
    await remove_provider(get_runtime(request), p, revision)
    return Response(status_code=204)


@router.get("/settings/access/local-sign-in/problems")
async def get_problems(request: Request, _p: AdminP) -> dict[str, Any]:
    """Why sign-in with a password cannot be turned off now; empty when it can."""
    return {"problems": await access.turn_off_problems(get_runtime(request))}


@router.put("/settings/access/local-sign-in")
async def put_local_sign_in(request: Request, body: LocalSignInBody, p: AdminP) -> dict[str, Any]:
    """Turn sign-in with a password on or off (ADR 0063, point 4). Off needs working single
    sign-on and a usable emergency account, and ends every other password session."""
    runtime = get_runtime(request)
    await access.set_local_sign_in(runtime, body.on, body.revision, p.user_id)
    return access_view(runtime, request)


@router.post("/settings/access/test")
async def post_test(request: Request, _p: AdminP) -> dict[str, Any]:
    """Read the provider's discovery document; no secret is sent."""
    return await test_access(get_runtime(request))
