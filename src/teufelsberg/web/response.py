# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Settings → Response (ADR 0072): the actuators that carry out approved actions, and the
kill switch.

An admin of a site manages that site's actuators; the kill switch is the instance's.
Write credentials are typed into password fields, stored encrypted and never shown
again. Actuators from the configuration file are shown read-only.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated, Any
from urllib.parse import quote

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse, Response

from teufelsberg import actions, actions_api, autonomy
from teufelsberg.auth.scopes import Principal, require_scope
from teufelsberg.auth.sites import site_id_for, visible_site_ids, visible_sites
from teufelsberg.executions import set_switch, switch_on
from teufelsberg.i18n import _
from teufelsberg.plugins.actuators import available_actuators
from teufelsberg.runtime import get_runtime
from teufelsberg.web import views
from teufelsberg.web.cases import duration_text
from teufelsberg.web.sources import option_fields
from teufelsberg.web.sources import page_ctx as _ctx
from teufelsberg.web.templating import render

router = APIRouter()
AdminP = Annotated[Principal, Depends(require_scope("admin", any_site=True))]
InstanceAdminP = Annotated[Principal, Depends(require_scope("admin"))]
PAGE = "/settings/response"


def check_text(code: str | None) -> str:
    return {
        "credential_missing": _("The credential is not set."),
        "unknown_plugin": _("The plugin is not installed."),
        "invalid_options": _("The options are not valid for the plugin."),
        "check_failed": _("The check failed; the log has the details."),
        "unauthorized": _("The system refused the credential."),
        "unreachable": _("seetact could not reach the system."),
        "dns_failed": _(
            "seetact could not find that name. From inside seetact's container, a service "
            "name works only on a network shared with the system: try its IP address."
        ),
        "connection_refused": _(
            "The address answered, but nothing listens on that port. Check the port, and "
            "that the system is running."
        ),
        "tls_failed": _(
            "The secure connection failed. Check http or https in the address, and the "
            "system's certificate."
        ),
        "no_route": _("There is no route to that address from seetact."),
        "timeout": _("The system did not answer in time."),
        "refused": _("The system refused the request. Check the address and its path."),
        "bad_answer": _("The system answered something seetact did not expect."),
        "server_error": _("The system failed while answering."),
    }.get(code or "", code or "")


def _back(anchor: str | None = None, **params: str) -> RedirectResponse:
    """Back to the page, at the part that changed (``anchor``), where its notice is."""
    query = "&".join(f"{k}={quote(v)}" for k, v in params.items())
    target = f"{PAGE}?{query}" if query else PAGE
    return RedirectResponse(target + (f"#{quote(anchor)}" if anchor else ""), status_code=303)


async def _page(
    request: Request,
    principal: Principal,
    *,
    error: str | None = None,
    status_code: int = 200,
    form: dict[str, Any] | None = None,
    form_error: str | None = None,
) -> Response:
    runtime = get_runtime(request)
    store = runtime.actuators
    mine = visible_site_ids(runtime, principal, "admin")
    rows = store.public(mine)
    for r in rows:
        entry = store.get(r["name"])
        r["setup"] = (
            [
                {"title": st.title, "content": st.content}
                for st in entry.plugin.setup(entry.raw_options)
            ]
            if entry.plugin is not None
            else []
        )
        schema = entry.plugin.options_model.model_json_schema() if entry.plugin else {}
        props = schema.get("properties") or {}
        r["credential_rows"] = [
            {
                "option": k,
                "title": _(props.get(k, {}).get("title") or k),
                "set": c["set"],
            }
            for k, c in sorted(r["credentials"].items())
        ]
        found, _complex = option_fields(schema) if entry.plugin else ([], [])
        r["fields"] = [f for f in found if not f["file"]]
        r["option_rows"] = [
            {
                "label": _(f["label"]),
                "value": r["options"].get(f["key"], f["default"]),
                "unit": f["unit_text"],  # "10 seconds", not a bare 10
                "help": _(f["help"]) if f["help"] else None,
            }
            for f in r["fields"]
            if r["options"].get(f["key"], f["default"]) not in (None, "")
        ]
        r["action_rows"] = [
            {
                "label": _(actions.CATALOGUE[a].label) if a in actions.CATALOGUE else a,
                "default": duration_text(d["default_s"]),
                "max": duration_text(d["max_s"]),
            }
            for a, d in r["actions"].items()
        ]
    plugins = available_actuators()
    chosen = request.query_params.get("plugin") or (form or {}).get("plugin")
    if chosen is None and len(plugins) == 1:
        chosen = next(iter(plugins))  # one plugin: nothing to choose
    fields: list[dict[str, Any]] = []
    if chosen in plugins:
        found, _complex = option_fields(plugins[chosen].options_model.model_json_schema())
        fields = [f for f in found if not f["file"]]  # credentials are set apart
    autonomy_sites = []
    for site in visible_sites(runtime, principal, "admin"):
        items = await actions_api.autonomy_view(runtime, runtime.site_ids[site])
        for it in items:
            it["label_text"] = _(it["label"])
            it["sentence"] = autonomy.describe(it, it["label_text"])
            it["set_text"] = (
                views.clock(datetime.fromisoformat(it["set_at"]), datetime.now(UTC))
                if it["set_at"]
                else None
            )
        autonomy_sites.append({"name": site, "items": items})
    params = request.query_params
    ctx = await _ctx(
        request,
        principal,
        actuators=rows,
        plugins=[
            {"name": n, "title": c.title or n, "summary": c.summary}
            for n, c in sorted(plugins.items())
        ],
        chosen=chosen if chosen in plugins else None,
        fields=fields,
        form=form or {},
        sites=list(visible_sites(runtime, principal, "admin")),
        actions_on=await switch_on(runtime),
        error=error,
        form_error=form_error,
        editing=params.get("edit"),
        saved=params.get("saved"),
        checked=params.get("checked"),
        check_ok=params.get("check_ok") == "1",
        check_code=check_text(params.get("check_code")),
        deleting=params.get("delete"),
        check_text=check_text,
        autonomy_sites=autonomy_sites,
    )
    return render(request, "settings_response.html", ctx, status_code=status_code)


def _error(exc: HTTPException) -> str:
    return str(exc.detail)


@router.get(PAGE)
async def response_page(request: Request, principal: AdminP) -> Response:
    return await _page(request, principal)


@router.post(f"{PAGE}/switch")
async def switch(
    request: Request, principal: InstanceAdminP, on: Annotated[str, Form(max_length=3)]
) -> Response:
    await set_switch(get_runtime(request), on == "on", "user", principal.user_id)
    return _back("switch", saved="switch")


@router.post(f"{PAGE}/actuators")
async def create(request: Request, principal: AdminP) -> Response:
    form = await request.form()
    values = {k: str(v) for k, v in form.items() if k != "csrf_token"}
    plugin = values.get("plugin", "")
    cls = available_actuators().get(plugin)
    options: dict[str, Any] = {}
    if cls is not None:
        fields, _complex = option_fields(cls.options_model.model_json_schema())
        options = _options_from(fields, values)
    data = {
        "name": values.get("name", "").strip(),
        "plugin": plugin,
        "site": values.get("site", ""),
        "dry_run": values.get("dry_run") == "on",
        "options": options,
    }
    try:
        made = await actions_api.create_actuator(get_runtime(request), principal, data)
    except HTTPException as exc:
        if exc.status_code == 404:
            raise
        message = (
            _(
                "A responder named {name} exists already. Choose another name, or delete "
                "{name} first."
            ).format(name=data["name"])
            if exc.status_code == 409
            else _error(exc)
        )
        # shown at the top and next to the form, which stays filled in
        return await _page(
            request,
            principal,
            error=message,
            form_error=message,
            status_code=exc.status_code,
            form=values,
        )
    return _back(f"responder-{made['name']}", saved=made["name"])


def _options_from(fields: list[dict[str, Any]], values: dict[str, str]) -> dict[str, Any]:
    """The options a form sets: every field shown, credentials apart."""
    options: dict[str, Any] = {}
    for f in fields:
        if f["file"]:
            continue
        raw = values.get(f"opt_{f['key']}", "").strip()
        if f["kind"] == "boolean":
            options[f["key"]] = raw == "on"
        elif raw:
            options[f["key"]] = int(raw) if f["kind"] == "integer" and raw.isdigit() else raw
    return options


@router.post(f"{PAGE}/actuators/{{name}}/options")
async def change_options(request: Request, principal: AdminP, name: str) -> Response:
    """Change a responder's settings (its address, for one) without deleting it."""
    runtime = get_runtime(request)
    form = await request.form()
    values = {k: str(v) for k, v in form.items() if k != "csrf_token"}
    entry = runtime.actuators.entries.get(name)
    if entry is None or entry.plugin is None:
        raise HTTPException(404, "responder not found")
    fields, _complex = option_fields(type(entry.plugin).options_model.model_json_schema())
    try:
        revision = int(values.get("revision") or 0)
        await actions_api.change_actuator(
            runtime, principal, name, {"options": _options_from(fields, values)}, revision
        )
    except HTTPException as exc:
        if exc.status_code == 404:
            raise
        return await _page(request, principal, error=_error(exc), status_code=exc.status_code)
    except ValueError:
        return await _page(
            request, principal, error=_("The revision is not valid."), status_code=422
        )
    return _back(f"responder-{name}", saved=name)


@router.post(f"{PAGE}/actuators/{{name}}/state")
async def change_state(
    request: Request,
    principal: AdminP,
    name: str,
    revision: Annotated[int, Form(ge=0)],
    enabled: Annotated[str | None, Form(max_length=5)] = None,
    dry_run: Annotated[str | None, Form(max_length=5)] = None,
) -> Response:
    changes: dict[str, Any] = {}
    if enabled is not None:
        changes["enabled"] = enabled == "true"
    if dry_run is not None:
        changes["dry_run"] = dry_run == "true"
    try:
        await actions_api.change_actuator(get_runtime(request), principal, name, changes, revision)
    except HTTPException as exc:
        if exc.status_code == 404:
            raise
        return await _page(request, principal, error=_error(exc), status_code=exc.status_code)
    return _back(f"responder-{name}", saved=name)


@router.post(f"{PAGE}/actuators/{{name}}/credential")
async def credential(
    request: Request,
    principal: AdminP,
    name: str,
    option: Annotated[str, Form(max_length=64)],
    value: Annotated[str, Form(max_length=16 * 1024)] = "",
    clear: Annotated[str | None, Form(max_length=3)] = None,
) -> Response:
    runtime = get_runtime(request)
    try:
        if clear:
            await actions_api.clear_credential(runtime, principal, name, option)
        else:
            await actions_api.set_credential(runtime, principal, name, option, value)
    except HTTPException as exc:
        if exc.status_code == 404:
            raise
        return await _page(request, principal, error=_error(exc), status_code=exc.status_code)
    return _back(f"responder-{name}", saved=name)


@router.post(f"{PAGE}/actuators/{{name}}/check")
async def check(request: Request, principal: AdminP, name: str) -> Response:
    result = await actions_api.check_actuator(get_runtime(request), principal, name)
    params = {"checked": name, "check_ok": "1" if result["ok"] else "0"}
    if result["code"]:
        params["check_code"] = str(result["code"])
    return _back(f"responder-{name}", **params)


@router.post(f"{PAGE}/actuators/{{name}}/delete")
async def delete(
    request: Request, principal: AdminP, name: str, revision: Annotated[int, Form(ge=0)]
) -> Response:
    try:
        await actions_api.delete_actuator(get_runtime(request), principal, name, revision)
    except HTTPException as exc:
        if exc.status_code == 404:
            raise
        return await _page(request, principal, error=_error(exc), status_code=exc.status_code)
    return _back(deleted=name)


@router.post(f"{PAGE}/autonomy/{{site}}/{{action}}")
async def set_autonomy(request: Request, principal: AdminP, site: str, action: str) -> Response:
    """Set what seetact may do on its own for one action of one site (experimental)."""
    runtime = get_runtime(request)
    site_id = site_id_for(runtime, principal, site, "admin")
    form = await request.form()
    values = {k: str(v) for k, v in form.items()}
    try:
        body = autonomy.EnvelopeIn.model_validate(
            {
                "mode": values.get("mode", "off"),
                "observe": values.get("observe") == "on",
                "delay_s": int(values.get("delay_minutes") or 15) * 60,
                "min_level": int(values.get("min_level") or 4),
                "duration_s": int(values.get("duration_hours") or 0) * 3600 or None,
                "max_per_hour": int(values.get("max_per_hour") or 5),
                "max_targets_per_day": int(values.get("max_targets_per_day") or 20),
                "revision": int(values.get("revision") or 0),
            }
        )
        await autonomy.set_envelope(runtime, site_id, action, body, principal.user_id)
    except autonomy.AutonomyError as exc:
        return await _page(request, principal, error=str(exc), status_code=exc.status)
    except ValueError:
        return await _page(
            request,
            principal,
            error=_("Check the values: whole numbers within the limits shown."),
            status_code=422,
        )
    return _back(f"autonomy-{site}-{action}", saved="autonomy", site=site, action=action)
