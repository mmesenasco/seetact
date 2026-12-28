# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Actuators, the kill switch and undo (ADR 0007, 0072, point 5).

- ``/api/v1/actuators``: an admin of a site manages that site's actuators; credentials
  are set apart and never shown.
- ``/api/v1/actions/switch``: anyone who reads sees it; an admin of all sites turns it.
- ``/api/v1/executions/{id}/undo``: who may operate on the site undoes an action now.
"""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from teufelsberg import actions, autonomy
from teufelsberg.actuators import ActuatorStoreError
from teufelsberg.auth.scopes import Principal, require_scope
from teufelsberg.auth.sites import check_new_on, ensure_site, site_id_for, visible_site_ids
from teufelsberg.db.models import ActionExecution
from teufelsberg.executions import ExecutionError, set_switch, switch_on, view
from teufelsberg.plugins.actuators import available_actuators
from teufelsberg.runtime import Runtime, get_runtime

router = APIRouter(prefix="/api/v1", tags=["actions"])
ReadP = Annotated[Principal, Depends(require_scope("read"))]
OperateP = Annotated[Principal, Depends(require_scope("operate"))]
AdminP = Annotated[Principal, Depends(require_scope("admin"))]
SiteAdminP = Annotated[Principal, Depends(require_scope("admin", any_site=True))]
NOT_FOUND = "actuator not found"


class SwitchPut(BaseModel):
    model_config = ConfigDict(extra="forbid")
    on: bool


class ActuatorPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    revision: int = Field(ge=0)
    enabled: bool | None = None
    dry_run: bool | None = None
    options: dict[str, Any] | None = None


class CredentialPut(BaseModel):
    model_config = ConfigDict(extra="forbid")
    value: str = Field(min_length=1, max_length=16 * 1024)


def _http(exc: ActuatorStoreError | ExecutionError) -> HTTPException:
    return HTTPException(exc.status, str(exc))


async def audit(
    runtime: Runtime, site_id: str, user_id: str, action: str, name: str, details: dict[str, Any]
) -> None:
    await runtime.writer.append_audit(
        chain_id=site_id,
        site_id=site_id,
        actor_type="user",
        actor_id=user_id,
        action=action,
        subject=f"actuator:{name}",
        details=details,
    )


def _mine(runtime: Runtime, p: Principal, name: str) -> Any:
    """The actuator, on a site where the person is admin; 404 on another site."""
    entry = runtime.actuators.entries.get(name)
    if entry is None:
        raise HTTPException(404, NOT_FOUND)
    ensure_site(p, entry.site_id, "admin", missing=NOT_FOUND)
    return entry


# --- the shared actions of the API and the page -----------------------------------------------


async def create_actuator(runtime: Runtime, p: Principal, data: dict[str, Any]) -> dict[str, Any]:
    check_new_on(runtime, p, data.get("site"))
    try:
        details = await runtime.actuators.create(data, p.user_id)
    except ActuatorStoreError as exc:
        raise _http(exc) from None
    site_id = runtime.actuators.get(details["name"]).site_id
    await audit(runtime, site_id, p.user_id, "actuator.created", details["name"], details)
    return runtime.actuators.one(details["name"])


async def change_actuator(
    runtime: Runtime, p: Principal, name: str, changes: dict[str, Any], revision: int
) -> dict[str, Any]:
    entry = _mine(runtime, p, name)
    armed_before = entry.enabled and not entry.dry_run
    try:
        details = await runtime.actuators.update(name, changes, revision, p.user_id)
    except ActuatorStoreError as exc:
        raise _http(exc) from None
    if details is not None:
        now = runtime.actuators.get(name)
        # it may now act for real on another system: an event about seetact (ADR 0065)
        details["armed"] = bool(now.enabled and not now.dry_run and not armed_before)
        await audit(runtime, entry.site_id, p.user_id, "actuator.changed", name, details)
    return runtime.actuators.one(name)


async def delete_actuator(runtime: Runtime, p: Principal, name: str, revision: int) -> None:
    entry = _mine(runtime, p, name)
    try:
        details = await runtime.actuators.delete(name, revision, p.user_id)
    except ActuatorStoreError as exc:
        raise _http(exc) from None
    await audit(runtime, entry.site_id, p.user_id, "actuator.deleted", name, details)


async def set_credential(
    runtime: Runtime, p: Principal, name: str, option: str, value: str
) -> dict[str, Any]:
    entry = _mine(runtime, p, name)
    try:
        await runtime.actuators.set_credential(name, option, value, p.user_id)
    except ActuatorStoreError as exc:
        raise _http(exc) from None
    await audit(
        runtime, entry.site_id, p.user_id, "actuator.credential_set", name, {"option": option}
    )
    return runtime.actuators.one(name)


async def clear_credential(runtime: Runtime, p: Principal, name: str, option: str) -> None:
    entry = _mine(runtime, p, name)
    try:
        removed = await runtime.actuators.clear_credential(name, option, p.user_id)
    except ActuatorStoreError as exc:
        raise _http(exc) from None
    if removed:
        await audit(
            runtime,
            entry.site_id,
            p.user_id,
            "actuator.credential_cleared",
            name,
            {"option": option},
        )


async def check_actuator(runtime: Runtime, p: Principal, name: str) -> dict[str, Any]:
    _mine(runtime, p, name)
    result = await runtime.actuators.check(name)
    return {"ok": result.ok, "code": result.code}


async def undo_execution(runtime: Runtime, p: Principal, execution_id: str) -> dict[str, Any]:
    async with runtime.sessionmaker() as s:
        row = await s.get(ActionExecution, execution_id)
    if row is None or row.site_id not in visible_site_ids(runtime, p):
        raise HTTPException(404, "execution not found")
    ensure_site(p, row.site_id, "operate", missing="execution not found")
    if runtime.executor is None:
        raise HTTPException(503, "actions are not running")
    try:
        done = await runtime.executor.undo(execution_id, p.user_id)
    except ExecutionError as exc:
        raise _http(exc) from None
    out = view(done)
    assert out is not None
    return out


async def autonomy_view(runtime: Runtime, site_id: str) -> list[dict[str, Any]]:
    """Each action that may run on its own, with its envelope; the others say why not."""
    rows = await autonomy.envelopes(runtime, site_id)
    out = []
    for action in (*autonomy.ALLOWED, *autonomy.NOT_YET):
        spec = actions.CATALOGUE[action]
        entry = runtime.actuators.for_action(site_id, action)
        item = autonomy.view(rows.get(action), action)
        item["allowed"] = action in autonomy.ALLOWED
        item["responder"] = entry.name if entry is not None else None
        item["label"] = spec.label
        out.append(item)
    return out


# --- routes ---------------------------------------------------------------------------------


@router.get("/actions/switch")
async def get_switch(request: Request, _p: ReadP) -> dict[str, Any]:
    """Whether approved actions may run (ADR 0007's kill switch)."""
    return {"on": await switch_on(get_runtime(request))}


@router.put("/actions/switch")
async def put_switch(request: Request, body: SwitchPut, p: AdminP) -> dict[str, Any]:
    """Off: nothing new runs, what is in place stays until its time ends or is undone."""
    runtime = get_runtime(request)
    await set_switch(runtime, body.on, "user", p.user_id)
    return {"on": await switch_on(runtime)}


@router.post("/executions/{execution_id}/undo")
async def post_undo(request: Request, execution_id: str, p: OperateP) -> dict[str, Any]:
    """Undo an action now, before its time ends (also with the switch off)."""
    return await undo_execution(get_runtime(request), p, execution_id)


@router.get("/sites/{site}/autonomy")
async def get_autonomy(request: Request, site: str, p: SiteAdminP) -> list[dict[str, Any]]:
    """What seetact may do on its own on the site (ADR 0048; experimental)."""
    runtime = get_runtime(request)
    return await autonomy_view(runtime, site_id_for(runtime, p, site, "admin"))


@router.put("/sites/{site}/autonomy/{action}")
async def put_autonomy(
    request: Request, site: str, action: str, body: autonomy.EnvelopeIn, p: SiteAdminP
) -> dict[str, Any]:
    """Set it for one action. The person who sets it owns what runs inside it."""
    runtime = get_runtime(request)
    site_id = site_id_for(runtime, p, site, "admin")
    try:
        return await autonomy.set_envelope(runtime, site_id, action, body, p.user_id)
    except autonomy.AutonomyError as exc:
        raise HTTPException(exc.status, str(exc)) from None


@router.get("/actuators/plugins")
async def get_plugins(request: Request, _p: SiteAdminP) -> list[dict[str, Any]]:
    """The actuator plugins installed, with the actions each carries out."""
    return [
        {
            "name": name,
            "title": cls.title or name,
            "summary": cls.summary,
            "actions": {
                a: {"default_s": lim.default_s, "max_s": lim.max_s}
                for a, lim in cls.actions.items()
            },
            "options": cls.options_model.model_json_schema(),
        }
        for name, cls in sorted(available_actuators().items())
    ]


@router.get("/actuators")
async def get_actuators(request: Request, p: SiteAdminP) -> list[dict[str, Any]]:
    runtime = get_runtime(request)
    return runtime.actuators.public(visible_site_ids(runtime, p, "admin"))


@router.post("/actuators", status_code=201)
async def post_actuator(request: Request, p: SiteAdminP) -> dict[str, Any]:
    """Create an actuator, off. Set its credential, then enable it."""
    body = await request.json()
    if not isinstance(body, dict):
        raise HTTPException(422, "an object is expected")
    return await create_actuator(get_runtime(request), p, body)


@router.get("/actuators/{name}")
async def get_actuator(request: Request, name: str, p: SiteAdminP) -> dict[str, Any]:
    runtime = get_runtime(request)
    _mine(runtime, p, name)
    return runtime.actuators.one(name)


@router.patch("/actuators/{name}")
async def patch_actuator(
    request: Request, name: str, body: ActuatorPatch, p: SiteAdminP
) -> dict[str, Any]:
    changes = body.model_dump(exclude_none=True, exclude={"revision"})
    return await change_actuator(get_runtime(request), p, name, changes, body.revision)


@router.delete("/actuators/{name}", status_code=204)
async def remove_actuator(request: Request, name: str, revision: int, p: SiteAdminP) -> None:
    await delete_actuator(get_runtime(request), p, name, revision)


@router.put("/actuators/{name}/credentials/{option}")
async def put_credential(
    request: Request, name: str, option: str, body: CredentialPut, p: SiteAdminP
) -> dict[str, Any]:
    """Store the write credential; it is never shown again."""
    return await set_credential(get_runtime(request), p, name, option, body.value)


@router.delete("/actuators/{name}/credentials/{option}", status_code=204)
async def delete_credential(request: Request, name: str, option: str, p: SiteAdminP) -> None:
    """Remove it; an enabled actuator is turned off with it."""
    await clear_credential(get_runtime(request), p, name, option)


@router.post("/actuators/{name}/check")
async def post_check(request: Request, name: str, p: SiteAdminP) -> dict[str, Any]:
    """Reach the system and log in, writing nothing."""
    return await check_actuator(get_runtime(request), p, name)
