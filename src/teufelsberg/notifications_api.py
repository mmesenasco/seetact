# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Notification channels and the digest schedule from the API (ADR 0045).

Channels in the YAML are listed read-only; runtime channels are created, changed and
deleted here by an admin of every site the channel serves; a channel for every site, and
the digest schedule, are for an admin of all sites (ADR 0062, point 3). Secrets go in
``credentials`` and are never returned. Every change is audited with field names only:
values, recipients included, never enter the evidence. A test sends the sample
notification to any channel at once.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from teufelsberg.auth.scopes import Forbidden, Principal, require_scope
from teufelsberg.auth.sites import visible_sites
from teufelsberg.evidence.chain import GLOBAL_CHAIN
from teufelsberg.notify.channels import send
from teufelsberg.notify.event import sample_event
from teufelsberg.notify.store import ChannelError, ChannelSpec
from teufelsberg.runtime import Runtime, get_runtime
from teufelsberg.settings_store import SettingsError

router = APIRouter(prefix="/api/v1")
AdminP = Annotated[Principal, Depends(require_scope("admin"))]
# an admin of the channel's sites; each handler checks them (ADR 0062, point 3)
SiteAdminP = Annotated[Principal, Depends(require_scope("admin", any_site=True))]
ReadP = Annotated[Principal, Depends(require_scope("read"))]


class ChannelCreate(ChannelSpec):
    name: str = Field(max_length=63)
    credentials: dict[str, str] = Field(default_factory=dict, max_length=3)


class ChannelPatch(BaseModel):
    """Only the settings given change; ``revision`` is the one last read (409)."""

    model_config = ConfigDict(extra="allow")
    revision: int = Field(ge=0)
    credentials: dict[str, str] = Field(default_factory=dict, max_length=3)


class CredentialPut(BaseModel):
    model_config = ConfigDict(extra="forbid")
    value: str = Field(max_length=4096)
    revision: int = Field(ge=0)


class DigestPut(BaseModel):
    model_config = ConfigDict(extra="forbid")
    weekday: str
    hour: int
    revision: int = Field(ge=0)


def _http(exc: ChannelError | SettingsError) -> HTTPException:
    return HTTPException(exc.status, str(exc))


async def audit(runtime: Runtime, action: str, user_id: str, details: dict[str, Any]) -> None:
    await runtime.writer.append_audit(
        chain_id=GLOBAL_CHAIN,
        site_id=None,
        actor_type="user",
        actor_id=user_id,
        action=action,
        subject=f"notification_channel:{details['name']}",
        details=details,
    )


# --- who manages a channel (ADR 0062, point 3) ----------------------------------------------


def manages(runtime: Runtime, p: Principal, sites: list[str]) -> bool:
    """An admin of all sites manages every channel; an admin of some sites, the channels
    that serve only sites they administer. A channel for every site lists none."""
    if p.instance_admin:
        return True
    return bool(sites) and set(sites) <= set(visible_sites(runtime, p, "admin"))


def administered_channel(runtime: Runtime, name: str, p: Principal) -> dict[str, Any]:
    """A channel the person manages. One that serves none of their sites is not found;
    one that also serves a site they do not administer is refused."""
    try:
        channel = runtime.channel_store.one(name)
    except ChannelError as exc:
        raise _http(exc) from None
    sites = list(channel.get("sites") or [])
    if manages(runtime, p, sites):
        return channel
    mine = set(visible_sites(runtime, p))
    if sites and not set(sites) & mine:
        raise HTTPException(404, f"{name}: no such notification channel")
    raise Forbidden("this channel also serves sites you do not administer")


def check_sites(runtime: Runtime, p: Principal, sites: Any) -> None:
    """The sites a created or changed channel will serve: the person must manage them."""
    if not isinstance(sites, list) or not manages(runtime, p, [str(x) for x in sites]):
        raise Forbidden("a channel can serve only sites you administer")


# --- shared by the API and the Settings page -----------------------------------------------


async def create_channel(
    runtime: Runtime, name: str, spec: ChannelSpec, credentials: dict[str, Any], user_id: str
) -> dict[str, Any]:
    details = await runtime.channel_store.create(name, spec, credentials, user_id)
    await audit(runtime, "notification.channel_created", user_id, details)
    return details


async def update_channel(
    runtime: Runtime,
    name: str,
    changes: dict[str, Any],
    credentials: dict[str, Any],
    revision: int,
    user_id: str,
) -> dict[str, Any] | None:
    details = await runtime.channel_store.update(name, changes, credentials, revision, user_id)
    if details is not None:
        await audit(runtime, "notification.channel_changed", user_id, details)
    return details


async def delete_channel(runtime: Runtime, name: str, revision: int, user_id: str) -> None:
    details = await runtime.channel_store.delete(name, revision, user_id)
    await audit(runtime, "notification.channel_deleted", user_id, details)


async def test_channel(runtime: Runtime, name: str) -> dict[str, Any]:
    """Send the sample notification now; the result is an error code, never a receiver's
    text (ADR 0028)."""
    channel = runtime.channels.get(name)
    if channel is None:
        runtime.channel_store.one(name)  # 404 when there is no such channel at all
        return {"name": name, "delivered": False, "error": "channel_not_usable"}
    sites = channel.settings.sites or [s.name for s in runtime.settings.sites]
    event = sample_event(sites[0], datetime.now(UTC), runtime.settings.server.public_url)
    error = await send(channel, event, "test")
    return {"name": name, "delivered": error is None, "error": error}


def digest_view(runtime: Runtime) -> dict[str, Any]:
    store = runtime.settings_store
    return {
        **store.digest().model_dump(),
        "origin": store.digest_origin(),
        "revision": store.digest_revision(),
    }


async def set_digest(
    runtime: Runtime, value: dict[str, Any], revision: int, user_id: str
) -> dict[str, Any]:
    change = await runtime.settings_store.set_digest(value, revision, user_id)
    if change is not None:
        await runtime.writer.append_audit(
            chain_id=GLOBAL_CHAIN,
            site_id=None,
            actor_type="user",
            actor_id=user_id,
            action="setting.changed",
            subject="settings",
            details={"changes": [change]},
        )
    return digest_view(runtime)


# --- channels ------------------------------------------------------------------------------


@router.get("/notifications/channels")
async def list_channels(request: Request, p: SiteAdminP) -> list[dict[str, Any]]:
    """Every channel the person manages, with its origin (config or runtime); secrets are
    never returned."""
    runtime = get_runtime(request)
    return [c for c in runtime.channel_store.public() if manages(runtime, p, c["sites"])]


@router.get("/notifications/channels/{name}")
async def get_channel(request: Request, name: str, p: SiteAdminP) -> dict[str, Any]:
    return administered_channel(get_runtime(request), name, p)


@router.post("/notifications/channels", status_code=201)
async def post_channel(request: Request, body: ChannelCreate, p: SiteAdminP) -> dict[str, Any]:
    runtime = get_runtime(request)
    check_sites(runtime, p, list(body.sites))
    spec = ChannelSpec.model_validate(body.model_dump(exclude={"name", "credentials"}))
    try:
        await create_channel(runtime, body.name, spec, body.credentials, p.user_id)
        return runtime.channel_store.one(body.name)
    except ChannelError as exc:
        raise _http(exc) from None


@router.patch("/notifications/channels/{name}")
async def patch_channel(
    request: Request, name: str, body: ChannelPatch, p: SiteAdminP
) -> dict[str, Any]:
    runtime = get_runtime(request)
    administered_channel(runtime, name, p)
    changes = dict(body.model_extra or {})
    if "sites" in changes:
        check_sites(runtime, p, changes["sites"])
    try:
        await update_channel(runtime, name, changes, body.credentials, body.revision, p.user_id)
        return runtime.channel_store.one(name)
    except ChannelError as exc:
        raise _http(exc) from None


@router.put("/notifications/channels/{name}/credentials/{field}")
async def put_credential(
    request: Request, name: str, field: str, body: CredentialPut, p: SiteAdminP
) -> dict[str, Any]:
    runtime = get_runtime(request)
    administered_channel(runtime, name, p)
    try:
        await update_channel(runtime, name, {}, {field: body.value}, body.revision, p.user_id)
        return runtime.channel_store.one(name)
    except ChannelError as exc:
        raise _http(exc) from None


@router.delete("/notifications/channels/{name}", status_code=204)
async def remove_channel(request: Request, name: str, revision: int, p: SiteAdminP) -> None:
    administered_channel(get_runtime(request), name, p)
    try:
        await delete_channel(get_runtime(request), name, revision, p.user_id)
    except ChannelError as exc:
        raise _http(exc) from None


@router.post("/notifications/channels/{name}/test")
async def post_test(request: Request, name: str, p: SiteAdminP) -> dict[str, Any]:
    administered_channel(get_runtime(request), name, p)
    try:
        return await test_channel(get_runtime(request), name)
    except ChannelError as exc:
        raise _http(exc) from None


# --- the digest schedule -------------------------------------------------------------------


@router.get("/settings/digest")
async def get_digest(request: Request, _p: ReadP) -> dict[str, Any]:
    """When the weekly digest goes out, in each site's own time zone (ADR 0044, 0045)."""
    return digest_view(get_runtime(request))


@router.put("/settings/digest")
async def put_digest(request: Request, body: DigestPut, p: AdminP) -> dict[str, Any]:
    runtime = get_runtime(request)
    try:
        return await set_digest(
            runtime, {"weekday": body.weekday, "hour": body.hour}, body.revision, p.user_id
        )
    except SettingsError as exc:
        raise _http(exc) from None
