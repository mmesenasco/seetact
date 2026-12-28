# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Settings → AI (ADR 0047): connections to models, the models serving each role, and
their monthly token budget.

Admins only: a connection sends data to a provider and spends its budget. Connections
from the configuration file are shown read-only. The key is typed into a password field,
stored encrypted and never shown again; leaving the field empty keeps it.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Annotated, Any
from urllib.parse import quote

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse, Response
from starlette.datastructures import FormData

from teufelsberg.ai.connections import MAX_ROLE_TOKENS, MIN_ROLE_TOKENS, AiStore
from teufelsberg.ai.presets import LOCATION_LABELS, presets
from teufelsberg.ai.spec import MAX_MODELS_PER_ROLE, ROLES, AiError
from teufelsberg.ai_api import (
    create_connection,
    delete_connection,
    keep_global,
    presets_view,
    role_usage,
    set_role,
    set_role_budget,
    update_connection,
)
from teufelsberg.auth.scopes import Principal, require_scope
from teufelsberg.embed.model import BGE_SMALL
from teufelsberg.i18n import _
from teufelsberg.local_model_api import set_local_model
from teufelsberg.runtime import get_runtime
from teufelsberg.web.sources import page_ctx as _ctx
from teufelsberg.web.templating import render

router = APIRouter()
AdminP = Annotated[Principal, Depends(require_scope("admin"))]
CUSTOM = "custom"
SECRET_INPUTS = ("api_key", "csrf_token")


def role_label(role: str) -> str:
    return {
        "triage": _("Triage"),
        "validator": _("Second opinion (validator)"),
        "investigation": _("Investigation"),
        "response": _("Proposed actions (response)"),
        "verify": _("Verification summary (verify)"),
        "reporting": _("Case report draft (reporting)"),
    }.get(role, role)


def role_text(role: str) -> str:
    """What the role does, in one or two sentences."""
    return {
        "triage": _(
            "Reads one episode, with aliases only, and says what most likely happened and "
            "what to check."
        ),
        "validator": _(
            "Reads the same episode without seeing the triage's answer; seetact compares the two."
        ),
        "investigation": _(
            "Reads an episode in rounds of read-only checks after its triage, at a person's "
            "request. A more capable model suits it better."
        ),
        "response": _(
            "Proposes actions for a case after an intrusion hypothesis, from seetact's list. "
            "seetact checks each target, and a person approves or rejects."
        ),
        "verify": _(
            "Writes the summary of a verification from seetact's counts. It can only make a "
            "verdict more cautious: it never turns quiet into still there, nor the reverse."
        ),
        "reporting": _(
            "Drafts the sections of a case report nobody has written, from the facts seetact "
            "assembled, with aliases only: never the case's title, question or notes, never a "
            "name. A person corrects and finalises it."
        ),
    }.get(role, "")


def role_without_model(role: str) -> str:
    """What happens when the role has no model of its own."""
    return {
        "validator": _("No model: no second opinion."),
        "investigation": _("No model of its own: it uses the triage's."),
        "response": _("No model of its own: it uses the investigation's, then the triage's."),
        "verify": _("No model: seetact's own counts, without a summary."),
        "reporting": _("No model: people write the reports."),
    }.get(role, _("No model: it does not run."))


def preset_local(preset: Mapping[str, Any]) -> bool:
    """``preset`` as ``presets_view`` gives it."""
    return any(place["location"] == "local" for place in preset["locations"])


def preset_line(preset: Mapping[str, Any]) -> str:
    """One line under each provider in "Add a connection": where the model runs."""
    if preset_local(preset):
        return _("A model on your own network: nothing leaves it")
    if len(preset["locations"]) > 1:
        return _("Hosted by the provider; you choose where it runs")
    if preset["locations"][0]["location"] == "europe":
        return _("Hosted by the provider in Europe")
    return _("Hosted by the provider")


def kind_label(kind: str) -> str:
    return {
        "openai_compatible": _("OpenAI-compatible API"),
        "anthropic": _("Anthropic Messages API"),
    }.get(kind, kind)


def provider_label(row: dict[str, Any]) -> str:
    preset = presets().get(row.get("preset") or "")
    return preset.title if preset else _("Custom: {kind}").format(kind=kind_label(row["kind"]))


def test_error_label(code: str) -> str:
    return {
        "key_missing": _("The key is missing or cannot be read; enter it again."),
        "budget_exhausted": _("This month's token budget is used up; nothing was sent."),
        "role_budget_exhausted": _(
            "This role's own token budget for the month is used up; nothing was sent."
        ),
        "auth": _("The provider refused the key."),
        "billing": _("The provider refused the call for billing reasons; check the account."),
        "rate_limited": _("The provider asked to slow down; try again later."),
        "server_error": _("The provider had an error or was overloaded; try again later."),
        "unreachable": _("seetact could not connect to the provider."),
        "timeout": _("The provider did not answer in time."),
        "bad_request": _("The provider refused the request: check the model name."),
        "redirected": _("The provider answered with a redirect, which seetact never follows."),
        "too_large": _("The answer was too large."),
        "truncated": _("The answer was cut at the token limit."),
        "context_exceeded": _("The request did not fit the model."),
        "refused": _("The model declined to answer."),
        "invalid_answer": _("The answer did not follow the format seetact asked for."),
    }.get(code, _("The test failed ({code}).").format(code=code))


def location_check_label(check: str, requested: str | None = None) -> str:
    """What the location check means; ``requested``: the location the connection asked
    for. An unreported location is the address's on a regional endpoint, and none at
    all on a global one."""
    if check == "unverified" and requested == "global":
        return _("The provider commits to no location.")
    return {
        "confirmed": _("The provider confirmed where inference ran."),
        "unverified": _(
            "This follows from the address chosen; "
            "the provider does not report where inference ran."
        ),
        "declared": _("The location is declared by you; seetact cannot check it."),
        "mismatch": _(
            "The provider says inference ran somewhere other than the location asked for."
        ),
    }.get(check, check)


def regional_text(row: Mapping[str, Any]) -> str:
    """The provider offers a regional endpoint this connection
    does not use. An advice, not an error: without requirements on the place, global is
    fine. Empty when there is nothing to say."""
    offers = row.get("regional_offers") or []
    if not offers:
        return ""
    places = ", ".join(
        _("{where} (list price +{pct}%)").format(
            where=o["label"], pct=round((o["price_factor"] - 1) * 100)
        )
        if o["price_factor"] > 1
        else o["label"]
        for o in offers
    )
    return _(
        "{provider} also offers inference in: {places}. This connection uses the global "
        "endpoint, where the provider commits to no location."
    ).format(provider=provider_label(dict(row)), places=places)


def name_text(row: Mapping[str, Any]) -> str:
    """A name that suggests another place than where the connection runs."""
    hint = row.get("name_location")
    if not hint:
        return ""
    return _("The name suggests {named}, but this connection runs: {where}.").format(
        named=_(LOCATION_LABELS[hint]), where=row["location_label"]
    )


def _back(**params: str) -> RedirectResponse:
    query = "&".join(f"{k}={quote(v)}" for k, v in params.items())
    return RedirectResponse(f"/settings/ai?{query}", status_code=303)


def _typed(form: FormData) -> dict[str, Any]:
    """What was typed, to show again after an error; the key is never sent back."""
    return {k: str(v) for k, v in form.multi_items() if k not in SECRET_INPUTS}


def _number(value: object, kind: type[int] | type[float]) -> int | float | None:
    text = str(value or "").strip().replace(",", ".") if kind is float else str(value or "").strip()
    if not text:
        return None
    try:
        return kind(text)
    except ValueError:
        raise AiError(422, _("Not a number: {value}").format(value=text[:20])) from None


def _spec_from_form(form: FormData, preset: str | None) -> tuple[dict[str, Any], str | None]:
    """The settings and the key typed into the form; an empty key is left out."""
    data: dict[str, Any] = {
        "monthly_tokens": _number(form.get("monthly_tokens"), int),
        "location": str(form.get("location") or "").strip() or None,
        "model": str(form.get("model") or "").strip() or None,
        "timeout_s": _number(form.get("timeout_s"), int),
    }
    input_price = _number(form.get("input_price"), float)
    output_price = _number(form.get("output_price"), float)
    if input_price is not None or output_price is not None:
        data.update(
            input_price=input_price,
            output_price=output_price,
            currency=str(form.get("currency") or "") or None,
        )
    if preset is None:
        data["kind"] = str(form.get("kind") or "") or None
        data["base_url"] = str(form.get("base_url") or "").strip() or None
    else:
        data["preset"] = preset
        address = str(form.get("base_url") or "").strip()
        if address:
            data["base_url"] = address
    key = str(form.get("api_key") or "").strip() or None
    return {k: v for k, v in data.items() if v is not None}, key


def _form_values(row: dict[str, Any] | None, preset: str | None) -> dict[str, Any]:
    """The form's fields: a connection's current settings, or a new one's defaults."""
    if row is None:
        p = presets().get(preset or "")
        return {
            "location": p.default_location if p else "",
            "model": (p.default_model or "") if p else "",
            "monthly_tokens": "5000000",
            "currency": "EUR",
        }
    prices = row.get("prices") or {}
    return {
        "name": row["name"],
        "kind": row["kind"],
        "base_url": row["base_url"],
        "location": row["location"],
        "model": row["model"],
        "monthly_tokens": str(row["monthly_tokens"]),
        "input_price": "" if not prices else str(prices["input"]),
        "output_price": "" if not prices else str(prices["output"]),
        "currency": prices.get("currency", "EUR"),
        "timeout_s": "" if row["timeout_s"] is None else str(row["timeout_s"]),
    }


def _independence(store: AiStore) -> str | None:
    """A warning, not a block (ADR 0009): a second opinion is worth less from the same
    model, or from the same provider, as the triage."""
    triage, second = store.models_for("triage")[:1], store.models_for("validator")[:1]
    if not triage or not second:
        return None
    (t_entry, t_model), (v_entry, v_model) = triage[0], second[0]
    if t_model == v_model:
        return _(
            "The second opinion uses the same model as the triage: it is not independent. "
            "Choose a model of another family."
        )
    if t_entry.resolved.preset and t_entry.resolved.preset == v_entry.resolved.preset:
        return _(
            "The second opinion comes from the same provider as the triage. A model of "
            "another family, from another provider, is more independent."
        )
    return None


async def _page(
    request: Request,
    principal: Principal,
    *,
    error: str | None = None,
    typed: dict[str, Any] | None = None,
    status_code: int = 200,
    open_role: str | None = None,
) -> Response:
    runtime = get_runtime(request)
    store = runtime.ai_store
    params = request.query_params
    connections = await store.public(datetime.now(UTC))
    known = {p["id"]: p for p in presets_view()}
    new_preset = params.get("new") if params.get("new") in (*known, CUSTOM) else None
    editing = next(
        (c for c in connections if c["origin"] == "runtime" and c["name"] == params.get("edit")),
        None,
    )
    if typed is not None:
        new_preset = typed.get("new_preset", new_preset)
        if typed.get("edit"):
            editing = next((c for c in connections if c["name"] == typed["edit"]), editing)
    form_preset = editing["preset"] if editing else (None if new_preset == CUSTOM else new_preset)
    roles = store.roles_view()
    # sites that do not allow where a connection runs (ADR 0047, amended 2026-12-13)
    limits = {
        name: set(runtime.settings_store.ai_allowed_locations(name)) for name in runtime.site_ids
    }
    not_for = {
        c["name"]: sorted(
            n for n, allowed in limits.items() if allowed and c["location"] not in allowed
        )
        for c in connections
    }
    ctx = await _ctx(
        request,
        principal,
        connections=connections,
        presets=known,
        new_preset=new_preset,
        editing=editing,
        form_preset=known.get(form_preset or ""),
        deleting=params.get("delete"),
        form=(typed or {}).get("values") or _form_values(editing, form_preset),
        roles=[(r, roles["roles"][r]) for r in ROLES],
        roles_revision=roles["revision"],
        role_budgets=await role_usage(runtime, datetime.now(UTC)),
        independence=_independence(store),
        max_models=MAX_MODELS_PER_ROLE,
        location_labels={k: _(v) for k, v in LOCATION_LABELS.items()},
        role_label=role_label,
        role_text=role_text,
        role_without_model=role_without_model,
        open_role=open_role or next((r for r in ROLES if params.get("saved") == f"role:{r}"), None),
        kind_label=kind_label,
        preset_line=preset_line,
        preset_local=preset_local,
        provider_label=provider_label,
        regional_text=regional_text,
        not_for=not_for,
        name_text=name_text,
        kept=params.get("kept"),
        saved=params.get("saved"),
        tested=params.get("tested"),
        test_error=test_error_label(params["test_error"]) if params.get("test_error") else None,
        test_detail=params.get("test_detail"),
        test_model_missing=params.get("test_model") == "missing",
        test_location=location_check_label(
            params["test_location"],
            store.entries[params["tested"]].resolved.location
            if params.get("tested") in store.entries
            else None,
        )
        if params.get("test_location")
        else None,
        test_location_mismatch=params.get("test_location") == "mismatch",
        error=error,
        local_model=runtime.local_model.status() if runtime.local_model is not None else None,
        local_model_mb=f"{sum(f.size for f in BGE_SMALL.files) / 1_000_000:.0f}",
    )
    return render(request, "settings_ai.html", ctx, status_code=status_code)


@router.get("/settings/ai")
async def page(request: Request, principal: AdminP) -> Response:
    return await _page(request, principal)


@router.post("/settings/ai/local-model")
async def local_model_switch(request: Request, principal: AdminP) -> Response:
    """The local helper model (ADR 0064): on downloads it in the background."""
    form = await request.form()
    enabled = str(form.get("enabled") or "") == "on"
    await set_local_model(get_runtime(request), enabled, principal.user_id)
    return RedirectResponse("/settings/ai#local-model", status_code=303)


@router.post("/settings/ai/new")
async def new_connection(request: Request, principal: AdminP) -> Response:
    runtime = get_runtime(request)
    form = await request.form()
    chosen = str(form.get("preset") or "")
    name = str(form.get("name") or "").strip().lower()
    if chosen != CUSTOM and chosen not in presets():
        return await _page(request, principal, error=_("Choose a provider."), status_code=422)
    try:
        data, key = _spec_from_form(form, None if chosen == CUSTOM else chosen)
        await create_connection(runtime, name, data, key, principal.user_id)
    except AiError as exc:
        return await _page(
            request,
            principal,
            error=str(exc),
            typed={"new_preset": chosen, "values": _typed(form)},
            status_code=exc.status,
        )
    return _back(saved=name)


@router.post("/settings/ai/{name}/edit")
async def edit_connection(request: Request, name: str, principal: AdminP) -> Response:
    runtime = get_runtime(request)
    form = await request.form()
    current = runtime.ai_store.entries.get(name)
    if current is None or current.origin != "runtime":
        return await _page(
            request, principal, error=_("No such connection can be changed here."), status_code=404
        )
    try:
        data, key = _spec_from_form(form, current.spec.preset)
        data.pop("preset", None)
        # a field emptied in the form goes back to the preset's value, or away
        for field in ("location", "model", "input_price", "output_price", "currency", "timeout_s"):
            data.setdefault(field, None)
        revision = int(str(form.get("revision") or "-1"))
        await update_connection(runtime, name, data, key, revision, principal.user_id)
    except (AiError, ValueError) as exc:
        status = exc.status if isinstance(exc, AiError) else 422
        return await _page(
            request,
            principal,
            error=str(exc),
            typed={"edit": name, "values": _typed(form)},
            status_code=status,
        )
    return _back(saved=name)


@router.post("/settings/ai/{name}/delete")
async def remove_connection(request: Request, name: str, principal: AdminP) -> Response:
    runtime = get_runtime(request)
    form = await request.form()
    try:
        await delete_connection(
            runtime, name, int(str(form.get("revision") or "-1")), principal.user_id
        )
    except (AiError, ValueError) as exc:
        status = exc.status if isinstance(exc, AiError) else 422
        return await _page(request, principal, error=str(exc), status_code=status)
    return _back(deleted=name)


@router.post("/settings/ai/{name}/test")
async def test(request: Request, name: str, principal: AdminP) -> Response:
    try:
        result = await get_runtime(request).ai_store.test(name, datetime.now(UTC))
    except AiError as exc:
        return await _page(request, principal, error=str(exc), status_code=exc.status)
    params = {"tested": name}
    if result["error"]:
        params["test_error"] = str(result["error"])
        if result["detail"]:
            params["test_detail"] = str(result["detail"])
    else:
        params["test_location"] = str(result["location_check"])
        if result["model_available"] is False:
            params["test_model"] = "missing"
    return _back(**params)


@router.post("/settings/ai/{name}/keep-global")
async def keep_global_endpoint(request: Request, name: str, principal: AdminP) -> Response:
    """The person keeps the global endpoint knowingly: the reminder closes."""
    try:
        await keep_global(get_runtime(request), name, principal.user_id)
    except AiError as exc:
        return await _page(request, principal, error=str(exc), status_code=exc.status)
    return _back(kept=name)


@router.post("/settings/ai/roles/{role}")
async def assign_role(request: Request, role: str, principal: AdminP) -> Response:
    """A role's models, in order, and its own monthly tokens (ADR 0071), in one save.
    Both are read before either is written, so a mistyped budget changes nothing."""
    runtime = get_runtime(request)
    form = await request.form()
    models = []
    for i in range(MAX_MODELS_PER_ROLE):
        connection = str(form.get(f"connection_{i}") or "").strip()
        if connection:
            model = str(form.get(f"model_{i}") or "").strip() or None
            models.append({"connection": connection, "model": model})
    raw = str(form.get("monthly_tokens") or "").replace(",", "").replace(" ", "").strip()
    try:
        tokens = int(raw) if raw else None
        if tokens is not None and not MIN_ROLE_TOKENS <= tokens <= MAX_ROLE_TOKENS:
            raise ValueError
    except ValueError:
        return await _page(
            request,
            principal,
            error=_(
                "Monthly tokens of {role}: a whole number from {least}, or empty for no "
                "limit of the role's own. Nothing was saved."
            ).format(role=role_label(role), least=f"{MIN_ROLE_TOKENS:,}"),
            status_code=422,
            open_role=role,
        )
    try:
        await set_role(
            runtime, role, models, int(str(form.get("revision") or "-1")), principal.user_id
        )
        if "monthly_tokens" in form:
            await set_role_budget(runtime, role, tokens, principal.user_id)
    except (AiError, ValueError) as exc:
        status = exc.status if isinstance(exc, AiError) else 422
        return await _page(request, principal, error=str(exc), status_code=status, open_role=role)
    return RedirectResponse(f"/settings/ai?saved=role:{quote(role)}#role-{quote(role)}", 303)
