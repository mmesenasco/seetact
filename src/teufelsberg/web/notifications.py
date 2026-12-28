# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Settings → Notifications (ADR 0045): channels and the weekly digest's schedule.

Admins only: the page lists recipients and controls where alerts go. Channels from
the configuration file are shown read-only. Secrets are typed into password fields,
stored encrypted and never shown again; leaving such a field empty keeps the secret.
"""

from __future__ import annotations

from typing import Annotated, Any
from urllib.parse import quote

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse, Response
from pydantic import ValidationError
from starlette.datastructures import FormData

from teufelsberg.auth.scopes import Principal, require_scope
from teufelsberg.auth.sites import visible_sites
from teufelsberg.config import CHANGE_KINDS, WEEKDAYS
from teufelsberg.i18n import _
from teufelsberg.notifications_api import (
    administered_channel,
    check_sites,
    create_channel,
    delete_channel,
    digest_view,
    manages,
    set_digest,
    test_channel,
    update_channel,
)
from teufelsberg.notify.outbox import status as notify_status
from teufelsberg.notify.store import KINDS, ChannelError, ChannelSpec, secret_fields
from teufelsberg.runtime import get_runtime
from teufelsberg.settings_store import SettingsError
from teufelsberg.web.sources import page_ctx as _ctx
from teufelsberg.web.templating import render

router = APIRouter()
# channels: an admin of the channel's sites, checked per channel (ADR 0062, point 3);
# the digest schedule is the instance's
AdminP = Annotated[Principal, Depends(require_scope("admin", any_site=True))]
InstanceAdminP = Annotated[Principal, Depends(require_scope("admin"))]
MAX_RECIPIENTS = 20


def kind_label(kind: str) -> str:
    return {
        "webhook": _("Webhook"),
        "teams": _("Microsoft Teams"),
        "slack": _("Slack"),
        "email": _("Email"),
        "syslog": _("Syslog"),
    }.get(kind, kind)


def kind_line(kind: str) -> str:
    """One line under each kind of channel in "Add a channel"."""
    return {
        "webhook": _("Any service that accepts a JSON post"),
        "teams": _("A channel's incoming webhook"),
        "slack": _("A channel's incoming webhook"),
        "email": _("Through your own mail server"),
    }.get(kind, "")


def kind_icon(kind: str) -> str:
    return {"webhook": "link", "teams": "chat", "slack": "chat", "email": "mail"}.get(kind, "link")


def change_label(change: str) -> str:
    return {
        "level": _("Alert level changes"),
        "confidence": _("Confidence changes (data missing or back)"),
        "exception": _("Exceptions added, renewed or removed"),
    }[change]


def weekday_label(day: str) -> str:
    return {
        "monday": _("Monday"),
        "tuesday": _("Tuesday"),
        "wednesday": _("Wednesday"),
        "thursday": _("Thursday"),
        "friday": _("Friday"),
        "saturday": _("Saturday"),
        "sunday": _("Sunday"),
    }[day]


def error_label(code: str | None) -> str:
    return {
        None: "",
        "channel_not_usable": _("A secret of this channel is missing; enter it again."),
        "timeout": _("The receiver did not answer in time."),
        "connect_error": _("seetact could not connect to the receiver."),
        "smtp_auth": _("The mail server refused the user name or password."),
        "tls_error": _("The secure connection failed."),
    }.get(code, _("The receiver refused it ({code}).").format(code=code or ""))


SECRET_INPUTS = ("secret", "url_secret", "smtp_password", "csrf_token")


def _typed(form: FormData) -> dict[str, Any]:
    """What was typed, to show again after an error; secrets are never sent back."""
    out: dict[str, Any] = {}
    for key, value in form.multi_items():
        if key in SECRET_INPUTS:
            continue
        if key in ("sites", "changes"):
            out.setdefault(key, []).append(str(value))
        else:
            out[key] = str(value)
    return out


def _back(**params: str) -> RedirectResponse:
    query = "&".join(f"{k}={quote(v)}" for k, v in params.items())
    return RedirectResponse(f"/settings/notifications?{query}", status_code=303)


def _spec_from_form(kind: str, form: FormData) -> tuple[dict[str, Any], dict[str, str]]:
    """The settings and the secrets typed into the form; empty secrets are left out."""
    data: dict[str, Any] = {
        "kind": kind,
        "sites": [str(v) for v in form.getlist("sites")],
        "changes": [str(v) for v in form.getlist("changes")],
        "min_level": int(str(form.get("min_level") or "1")),
        "include_personal_data": form.get("include_personal_data") == "on",
        "digest": form.get("digest") == "on",
    }
    secrets: dict[str, str] = {}
    if kind == "webhook":
        data["url"] = str(form.get("url") or "").strip() or None
        data["allow_http"] = form.get("allow_http") == "on"
        if str(form.get("secret") or "").strip():
            secrets["secret"] = str(form.get("secret"))
    elif kind in ("teams", "slack"):
        if str(form.get("url_secret") or "").strip():
            secrets["url"] = str(form.get("url_secret"))
    elif kind == "email":
        recipients = [
            line.strip() for line in str(form.get("to") or "").splitlines() if line.strip()
        ]
        data["to"] = recipients[: MAX_RECIPIENTS + 1]
        username = str(form.get("smtp_username") or "").strip() or None
        data["smtp"] = {
            "host": str(form.get("smtp_host") or "").strip(),
            "port": int(str(form.get("smtp_port") or "587")),
            "security": str(form.get("smtp_security") or "starttls"),
            "username": username,
            "sender": str(form.get("smtp_sender") or "").strip(),
        }
        if username and str(form.get("smtp_password") or ""):
            secrets["smtp_password"] = str(form.get("smtp_password"))
    return data, secrets


async def _page(
    request: Request,
    principal: Principal,
    *,
    error: str | None = None,
    typed: dict[str, Any] | None = None,
    status_code: int = 200,
) -> Response:
    runtime = get_runtime(request)
    params = request.query_params
    channels = [
        c for c in runtime.channel_store.public() if manages(runtime, principal, c["sites"])
    ]
    shown = {c["name"] for c in channels}
    async with runtime.sessionmaker() as s:
        delivery = {
            row["name"]: row
            for row in await notify_status(s, runtime.channels)
            if row["name"] in shown
        }
    new_kind = params.get("new") if params.get("new") in KINDS else None
    editing = next(
        (c for c in channels if c["origin"] == "runtime" and c["name"] == params.get("edit")),
        None,
    )
    if typed is not None:
        new_kind = typed.get("new_kind", new_kind)
        if typed.get("edit"):
            editing = next((c for c in channels if c["name"] == typed["edit"]), editing)
    ctx = await _ctx(
        request,
        principal,
        channels=channels,
        delivery=delivery,
        kinds=KINDS,
        new_kind=new_kind,
        editing=editing,
        deleting=params.get("delete"),
        form=(typed or {}).get("values") or _form_values(editing),
        sites=list(visible_sites(runtime, principal, "admin")),
        change_kinds=CHANGE_KINDS,
        weekdays=WEEKDAYS,
        digest=digest_view(runtime),
        kind_label=kind_label,
        kind_line=kind_line,
        kind_icon=kind_icon,
        change_label=change_label,
        weekday_label=weekday_label,
        secret_fields=lambda c: secret_fields(ChannelSpec.model_validate(_spec_only(c))),
        saved=params.get("saved"),
        tested=params.get("tested"),
        test_error=error_label(params.get("test_error")) if "test_error" in params else None,
        error=error,
    )
    return render(request, "settings_notifications.html", ctx, status_code=status_code)


def _form_values(channel: dict[str, Any] | None) -> dict[str, Any]:
    """The form's fields: a channel's current settings, or a new channel's defaults."""
    if channel is None:
        return {"changes": list(CHANGE_KINDS), "sites": [], "min_level": "1", "smtp_port": "587"}
    smtp = channel.get("smtp") or {}
    on = {True: "on", False: ""}
    return {
        "name": channel["name"],
        "sites": channel["sites"],
        "changes": channel["changes"],
        "min_level": str(channel["min_level"]),
        "include_personal_data": on[bool(channel["include_personal_data"])],
        "digest": on[bool(channel["digest"])],
        "url": channel.get("url") or "",
        "allow_http": on[bool(channel.get("allow_http"))],
        "to": "\n".join(channel.get("to") or []),
        "smtp_host": smtp.get("host", ""),
        "smtp_port": str(smtp.get("port", 587)),
        "smtp_security": smtp.get("security", "starttls"),
        "smtp_username": smtp.get("username") or "",
        "smtp_sender": smtp.get("sender", ""),
    }


def _spec_only(c: dict[str, Any]) -> dict[str, Any]:
    keys = set(ChannelSpec.model_fields)
    return {k: v for k, v in c.items() if k in keys}


@router.get("/settings/notifications")
async def page(request: Request, principal: AdminP) -> Response:
    return await _page(request, principal)


@router.post("/settings/notifications/new")
async def new_channel(request: Request, principal: AdminP) -> Response:
    runtime = get_runtime(request)
    form = await request.form()
    kind = str(form.get("kind") or "")
    name = str(form.get("name") or "").strip().lower()
    if kind not in KINDS:
        return await _page(
            request, principal, error=_("Choose a kind of channel."), status_code=422
        )
    try:
        data, secrets = _spec_from_form(kind, form)
        spec = ChannelSpec.model_validate(data)
        check_sites(runtime, principal, list(spec.sites))
        await create_channel(runtime, name, spec, secrets, principal.user_id)
    except (ValueError, ValidationError, ChannelError) as exc:
        status = exc.status if isinstance(exc, ChannelError) else 422
        values = _typed(form)
        return await _page(
            request,
            principal,
            error=str(exc),
            typed={"new_kind": kind, "values": values},
            status_code=status,
        )
    return _back(saved=name)


@router.post("/settings/notifications/{name}/edit")
async def edit_channel(request: Request, name: str, principal: AdminP) -> Response:
    runtime = get_runtime(request)
    administered_channel(runtime, name, principal)
    form = await request.form()
    current = next(
        (
            c
            for c in runtime.channel_store.public()
            if c["name"] == name and c["origin"] == "runtime"
        ),
        None,
    )
    if current is None:
        return await _page(
            request, principal, error=_("No such channel can be changed here."), status_code=404
        )
    try:
        data, secrets = _spec_from_form(current["kind"], form)
        revision = int(str(form.get("revision") or "-1"))
        data.pop("kind")
        check_sites(runtime, principal, data.get("sites", current["sites"]))
        await update_channel(runtime, name, data, secrets, revision, principal.user_id)
    except (ValueError, ValidationError, ChannelError) as exc:
        status = exc.status if isinstance(exc, ChannelError) else 422
        values = _typed(form)
        return await _page(
            request,
            principal,
            error=str(exc),
            typed={"edit": name, "values": values},
            status_code=status,
        )
    return _back(saved=name)


@router.post("/settings/notifications/{name}/delete")
async def remove_channel(request: Request, name: str, principal: AdminP) -> Response:
    runtime = get_runtime(request)
    administered_channel(runtime, name, principal)
    form = await request.form()
    try:
        await delete_channel(
            runtime, name, int(str(form.get("revision") or "-1")), principal.user_id
        )
    except (ValueError, ChannelError) as exc:
        status = exc.status if isinstance(exc, ChannelError) else 422
        return await _page(request, principal, error=str(exc), status_code=status)
    return _back(deleted=name)


@router.post("/settings/notifications/{name}/test")
async def send_test(request: Request, name: str, principal: AdminP) -> Response:
    runtime = get_runtime(request)
    administered_channel(runtime, name, principal)
    try:
        result = await test_channel(runtime, name)
    except ChannelError as exc:
        return await _page(request, principal, error=str(exc), status_code=exc.status)
    if result["delivered"]:
        return _back(tested=name)
    return _back(tested=name, test_error=str(result["error"]))


@router.post("/settings/notifications/digest")
async def digest(request: Request, principal: InstanceAdminP) -> Response:
    runtime = get_runtime(request)
    form = await request.form()
    try:
        await set_digest(
            runtime,
            {"weekday": str(form.get("weekday") or ""), "hour": int(str(form.get("hour") or "-1"))},
            int(str(form.get("revision") or "-1")),
            principal.user_id,
        )
    except (ValueError, SettingsError) as exc:
        status = exc.status if isinstance(exc, SettingsError) else 422
        return await _page(request, principal, error=str(exc), status_code=status)
    return _back(saved="digest")
