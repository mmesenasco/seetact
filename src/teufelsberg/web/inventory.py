# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Settings → Inventory (ADR 0035, ADR 0053): devices, their criticality, the devices
you declare and the declared products.

Reading needs ``read``. Declaring, changing or removing a device, changing a
criticality, importing products from CSV and removing an imported product need
``admin`` and a CSRF token; each goes through the same API function, so it is
audited the same way.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Annotated, Any
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import RedirectResponse, Response
from pydantic import ValidationError

from teufelsberg import api, inventory_api
from teufelsberg.assets import CRITICALITIES, ZONES, DeviceIn, DevicePatch
from teufelsberg.auth.scopes import Principal, require_scope
from teufelsberg.auth.sites import ensure_site, site_id_for, visible_site_ids, visible_sites
from teufelsberg.config import InventoryItemSettings, normalise_name
from teufelsberg.feeds import names as catalogue_names
from teufelsberg.i18n import _
from teufelsberg.inventory import (
    EDITABLE_ORIGINS,
    MAX_CSV_BYTES,
    InventoryError,
    create_item,
    first_error,
    update_item,
)
from teufelsberg.runtime import get_runtime
from teufelsberg.web import views
from teufelsberg.web.sources import page_ctx
from teufelsberg.web.templating import render

router = APIRouter()
ReadP = Annotated[Principal, Depends(require_scope("read"))]
# an admin of the record's site; each handler checks it (ADR 0062, point 3)
AdminP = Annotated[Principal, Depends(require_scope("admin", any_site=True))]
OperateP = Annotated[Principal, Depends(require_scope("operate"))]


def zone_labels() -> dict[str, str]:
    return {
        "internal": _("Internal"),
        "exposed": _("Reachable from the internet"),
        "ot": _("Industrial (OT)"),
    }


def criticality_labels() -> dict[str, str]:
    return {"low": _("Low"), "normal": _("Normal"), "high": _("High"), "critical": _("Critical")}


def basis_labels() -> dict[str, str]:
    return {
        "override": _("set by a person"),
        "ot": _("industrial network"),
        "exposed": _("reachable from the internet"),
        "product": _("a declared product runs on it"),
        "unclassified": _("not classified yet, so it counts as normal until someone decides"),
    }


def precision_label(value: float) -> str:
    if value >= 1.0:
        return _("product and version known")
    if value >= 0.7:
        return _("product known, version not")
    return _("only its existence is known")


def _when(iso: str) -> str:
    return views.stamp(datetime.fromisoformat(iso))


def device_errors() -> dict[str, str]:
    """What a device form says, by the field the problem is in (ADR 0053)."""
    return {
        "name": _("Give the device a name of at most 64 characters."),
        "ip": _("Write an IPv4 or IPv6 address inside your internal networks."),
        "mac": _("Write a MAC address such as 00:11:22:33:44:55."),
        "hostname": _("A host name has letters, digits, hyphens and dots only."),
        "identity": _("Give at least an address, a host name or a MAC address."),
        "address_taken": _("Another device already has this address, name or MAC address."),
        "criticality": _("Choose a criticality from the list."),
        "other_names": _("Other names: one host name or address per line, at most 50."),
        "serves": _("Sites it serves: one host name per line, at most 50, no addresses."),
    }


def _device_error(problem: str) -> str:
    """The message for an API or validation problem: its field, then its kind."""
    texts = device_errors()
    if "another device" in problem:
        return texts["address_taken"]
    if "an address, a host name or a MAC" in problem:
        return texts["identity"]
    for field in ("other_names", "serves", "name", "ip", "mac", "hostname", "criticality"):
        if problem.startswith(field) or f"'{field}'" in problem or f"{field}:" in problem:
            return texts[field]
    return texts["identity"]


def _validation_problem(exc: ValidationError) -> str:
    err = exc.errors(include_input=False, include_url=False)[0]
    where = ".".join(str(p) for p in err["loc"])
    return f"{where}: {err['msg']}" if where else str(err["msg"])


def _device_form(form: Any) -> dict[str, Any]:
    return {
        k: (str(form.get(k) or "").strip() or None) for k in ("name", "ip", "hostname", "mac")
    } | {
        "exposed": form.get("exposed") == "on",
        "criticality": form.get("criticality") or None,
        "other_names": _lines(form.get("other_names")),
        "serves": _lines(form.get("serves")),
    }


def _row(a: dict[str, Any], now: datetime) -> dict[str, Any]:
    return {
        **a,
        "zone_text": zone_labels()[a["zone"]],
        "criticality_text": criticality_labels().get(a["criticality"], a["criticality"]),
        "clock": views.clock(datetime.fromisoformat(a["last_seen_at"]), now),
        "ago": views.ago(now - datetime.fromisoformat(a["last_seen_at"])),
    }


_CRIT_RANK = {"critical": 0, "high": 1, "normal": 2, "low": 3}


def _order(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Devices to classify first, then by criticality, the most recently seen first."""
    rows = sorted(rows, key=lambda a: a["last_seen_at"], reverse=True)
    return sorted(rows, key=lambda a: (not a["unclassified"], _CRIT_RANK.get(a["criticality"], 9)))


def _chips(everything: list[dict[str, Any]], f: dict[str, Any]) -> list[dict[str, Any]]:
    """The filter links of the bar: one filter each, keeping the site; counts over all."""
    base = {"site": f["site"]} if f["site"] else {}

    def href(**kw: str) -> str:
        query = urlencode({**base, **kw})
        return "/settings/inventory" + (f"?{query}" if query else "")

    one = sum(bool(f[k]) for k in ("zone", "criticality", "unclassified"))

    def count(test: Any) -> int:
        return sum(1 for a in everything if test(a))

    n_open = count(lambda a: a["unclassified"])
    n_crit = count(lambda a: a["criticality"] == "critical")
    chips: list[dict[str, Any]] = [
        {"text": _("All {n}").format(n=len(everything)), "href": href(), "current": one == 0},
        {
            "text": _("To classify {n}").format(n=n_open),
            "n": n_open,
            "href": href(unclassified="1"),
            "current": one == 1 and f["unclassified"],
        },
        {
            "text": _("Critical {n}").format(n=n_crit),
            "href": href(criticality="critical"),
            "current": one == 1 and f["criticality"] == "critical",
        },
    ]
    for key, label in zone_labels().items():
        chips.append(
            {
                "text": _("{zone} {n}").format(
                    zone=label, n=count(lambda a, k=key: a["zone"] == k)
                ),
                "href": href(zone=key),
                "current": one == 1 and f["zone"] == key,
            }
        )
    return chips


@router.get("/settings/inventory")
async def inventory_page(
    request: Request,
    principal: ReadP,
    site: str | None = None,
    zone: str | None = None,
    criticality: str | None = None,
    unclassified: str | None = None,
    q: str | None = None,
    imported: str | None = None,
    removed: str | None = None,
    answered: str | None = None,
) -> Response:
    return await _inventory(
        request,
        principal,
        site,
        zone,
        criticality,
        unclassified,
        q,
        imported=imported == "1",
        removed=removed == "1",
        answered=answered == "1",
    )


async def _inventory(
    request: Request,
    principal: Principal,
    site: str | None = None,
    zone: str | None = None,
    criticality: str | None = None,
    unclassified: str | None = None,
    q: str | None = None,
    *,
    imported: bool = False,
    removed: bool = False,
    problems: list[str] | None = None,
    device: dict[str, Any] | None = None,
    device_error: str | None = None,
    name_error: str | None = None,
    answered: bool = False,
    status_code: int = 200,
) -> Response:
    runtime = get_runtime(request)
    mine = visible_sites(runtime, principal)
    site_f = site if site in mine else None
    zone_f = zone if zone in ZONES else None
    crit_f = criticality if criticality in CRITICALITIES else None
    only_unclassified = unclassified == "1"
    q_f = (q or "").strip()[:100] or None
    f: dict[str, Any] = {
        "site": site_f,
        "zone": zone_f,
        "criticality": crit_f,
        "unclassified": only_unclassified,
        "q": q_f,
    }
    page = await inventory_api.list_assets(
        request, principal, site_f, zone_f, crit_f, True if only_unclassified else None, q_f
    )
    now = datetime.now(UTC)
    everything = await inventory_api.asset_views(runtime, site_f, within=set(mine.values()))
    products = await api.inventory(request, principal, site_f)
    sites = list(mine)
    networks = {s.name: bool(s.internal_networks) for s in runtime.settings.sites}
    return render(
        request,
        "inventory.html",
        await page_ctx(
            request,
            principal,
            f=f,
            sites=sites,
            assets=[_row(a, now) for a in _order(page["items"])],
            chips=_chips(everything, f),
            truncated=page["truncated"],
            total=len(everything),
            to_classify=sum(1 for a in everything if a["unclassified"]),
            products=products,
            source_names=_source_names(runtime, set(mine.values())),
            zones=zone_labels(),
            criticalities=criticality_labels(),
            no_networks=[n for n in sites if not networks.get(n)],
            events_days=runtime.settings_store.retention().events_days,
            imported=imported,
            problems=problems or [],
            device=device or {},
            device_conflicts=get_runtime(request).device_conflicts,
            removed=removed,
            device_error=device_error,
            name_error=name_error,
            answered=answered,
            same_machine=await _same_machine(
                runtime, visible_sites(runtime, principal, "admin"), site_f, everything
            ),
            default_site=site_f or (sites[0] if sites else ""),
            # the sites whose devices and products the person may change (ADR 0062)
            admin_sites=list(visible_sites(runtime, principal, "admin")),
        ),
        status_code=status_code,
    )


@router.get("/settings/inventory/assets/{asset_id}")
async def asset_page(request: Request, principal: ReadP, asset_id: str) -> Response:
    return await _asset_page(request, principal, asset_id)


async def _asset_page(
    request: Request,
    principal: Principal,
    asset_id: str,
    *,
    device: dict[str, Any] | None = None,
    device_error: str | None = None,
) -> Response:
    detail = await inventory_api.get_asset(request, principal, asset_id)
    now = datetime.now(UTC)
    site_id = get_runtime(request).site_ids.get(detail["site"] or "", "")
    return render(
        request,
        "asset.html",
        await page_ctx(
            request,
            principal,
            can_operate=principal.can("operate", site_id),
            is_admin=principal.can("admin", site_id),
            a={
                **_row(detail, now),
                "first_seen_text": _when(detail["first_seen_at"]),
                "last_seen_text": _when(detail["last_seen_at"]),
                "basis_text": basis_labels()[detail["criticality_basis"]],
                "precision_text": precision_label(detail["precision"]),
            },
            events=[views.event_row(e, now) for e in detail["events"]],
            events_url=(
                "/events?"
                + urlencode({"view": "all", "site": detail["site"] or "", "actor": detail["ip"]})
                if detail["ip"]
                else None
            ),
            criticalities=criticality_labels(),
            device=device
            or {k: detail[k] for k in ("name", "ip", "hostname", "mac")}
            | {"exposed": detail["exposed_declared"]}
            | {k: detail[k] for k in ("other_names", "serves")},
            device_error=device_error,
            saved=request.query_params.get("saved") == "1",
            proposal=_proposal(detail),
        ),
        status_code=422 if device_error else 200,
    )


def _proposal(detail: dict[str, Any]) -> dict[str, Any] | None:
    """The product the device page proposes, with its basis in words and the link that
    opens the product form filled in."""
    found = detail.get("suggested_product")
    if not found:
        return None
    bind = (
        {"addresses": detail["ip"]}
        if detail.get("ip")
        else {"hostnames": detail.get("hostname") or ""}
    )
    return {
        **found,
        "basis_text": (
            _("the only product of the network card's vendor in the catalogues")
            if found["basis"] == "vendor"
            else _("from the host name")
        ),
        "url": "/settings/inventory/products/new?"
        + urlencode(
            {
                "site": detail.get("site") or "",
                "vendor": found["vendor"],
                "product": found["product"],
                **bind,
            }
        ),
    }


@router.post("/settings/inventory/assets")
async def device_add(request: Request, principal: AdminP) -> Response:
    """Declare a device from the inventory page (ADR 0053)."""
    runtime = get_runtime(request)
    form = await request.form()
    site = str(form.get("site") or "")
    site_id_for(runtime, principal, site, "admin")
    values = _device_form(form)
    try:
        device = DeviceIn.model_validate({k: v for k, v in values.items() if v is not None})
        asset_id = await inventory_api.declare_device(
            runtime, principal, runtime.site_ids[site], device
        )
    except ValidationError as exc:
        problem = _validation_problem(exc)
    except HTTPException as exc:
        if exc.status_code not in (409, 422):
            raise
        problem = str(exc.detail)
    else:
        return RedirectResponse(f"/settings/inventory/assets/{asset_id}?saved=1", status_code=303)
    return await _inventory(
        request,
        principal,
        site,
        device=values,
        device_error=_device_error(problem),
        status_code=422,
    )


async def _same_machine(
    runtime: Any, sites: dict[str, str], site: str | None, assets: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """What seetact proposes as one machine (ADR 0053, amended), for the sites the person
    may change, in words."""
    out = []
    for site_name, site_id in sites.items():
        if site is not None and site_name != site:
            continue
        devices = [
            {"id": a["id"], "name": a["name"]}
            for a in assets
            if a["site"] == site_name and a["name"] and a["managed_by"] != "config"
        ]
        for p in await inventory_api.name_proposals(runtime, site_id):
            out.append({**p, "other": p["with"], "site": site_name, "devices": devices})
    return out


@router.post("/settings/inventory/same-machine")
async def same_machine(request: Request, principal: AdminP) -> Response:
    """A person's answer to a proposal: the same machine, or not."""
    runtime = get_runtime(request)
    form = await request.form()
    site = str(form.get("site") or "")
    site_id = site_id_for(runtime, principal, site, "admin")
    name, other = str(form.get("name") or "")[:253], str(form.get("other") or "")[:64]
    proposed = await inventory_api.name_proposals(runtime, site_id)
    found = next((p for p in proposed if p["name"] == name and p["with"] == other), None)
    back = "/settings/inventory?" + urlencode({"site": site})
    if found is None:  # answered already, or no longer proposed
        return RedirectResponse(back, status_code=303)
    if form.get("answer") == "no":
        pair = inventory_api.NamePair(name=name, other=other)
        await inventory_api.refuse_name(runtime, principal, site_id, pair)
        return RedirectResponse(back + "&answered=1", status_code=303)
    device = found["device"]
    asset_id = device["id"] if device else str(form.get("device") or "")
    detail = await inventory_api.get_asset(request, principal, asset_id)
    if detail["site"] != site:
        raise HTTPException(404, "asset not found")
    added = [name] if device else [name, other]
    values: dict[str, Any] = {"other_names": [*detail["other_names"], *added]}
    if not detail["name"]:
        values["name"] = str(form.get("device_name") or "").strip() or None
    try:
        patch = DevicePatch.model_validate(values)
        await inventory_api.change_declared(runtime, principal, asset_id, patch)
    except ValidationError as exc:
        problem = _validation_problem(exc)
    except HTTPException as exc:
        if exc.status_code not in (409, 422):
            raise
        problem = str(exc.detail)
    else:
        return RedirectResponse(f"/settings/inventory/assets/{asset_id}?saved=1", status_code=303)
    return await _inventory(
        request, principal, site, name_error=_device_error(problem), status_code=422
    )


@router.post("/settings/inventory/assets/{asset_id}/edit")
async def device_edit(request: Request, principal: AdminP, asset_id: str) -> Response:
    """Change a device; naming a discovered one declares it (ADR 0053)."""
    form = await request.form()
    values = _device_form(form)
    values.pop("criticality")
    try:
        patch = DevicePatch.model_validate(values)
        await inventory_api.change_declared(get_runtime(request), principal, asset_id, patch)
    except ValidationError as exc:
        problem = _validation_problem(exc)
    except HTTPException as exc:
        if exc.status_code not in (409, 422):
            raise
        problem = str(exc.detail)
    else:
        return RedirectResponse(f"/settings/inventory/assets/{asset_id}?saved=1", status_code=303)
    return await _asset_page(
        request, principal, asset_id, device=values, device_error=_device_error(problem)
    )


@router.post("/settings/inventory/assets/{asset_id}/remove")
async def device_remove(request: Request, principal: AdminP, asset_id: str) -> Response:
    result = await inventory_api.remove_declared(get_runtime(request), principal, asset_id)
    if result["removed"]:
        return RedirectResponse("/settings/inventory?removed=1", status_code=303)
    return RedirectResponse(f"/settings/inventory/assets/{asset_id}?saved=1", status_code=303)


@router.post("/settings/inventory/assets/{asset_id}/criticality")
async def asset_criticality(
    request: Request,
    principal: OperateP,
    asset_id: str,
    criticality: Annotated[str, Form()] = "",
) -> Response:
    if criticality and criticality not in CRITICALITIES:
        raise HTTPException(422, "unknown criticality")
    body = inventory_api.CriticalityRequest(criticality=criticality or None)  # type: ignore[arg-type]
    await inventory_api.set_criticality(request, principal, asset_id, body)
    return RedirectResponse(f"/settings/inventory/assets/{asset_id}?saved=1", status_code=303)


@router.post("/settings/inventory/import")
async def inventory_import(
    request: Request,
    principal: AdminP,
    site: Annotated[str, Form()],
    file: Annotated[UploadFile, File()],
) -> Response:
    runtime = get_runtime(request)
    site_id_for(runtime, principal, site, "admin")
    data = await file.read(MAX_CSV_BYTES + 1)
    try:
        await inventory_api.run_import(runtime, principal, runtime.site_ids[site], data)
    except HTTPException as exc:
        if exc.status_code != 422:
            raise
        problems = exc.detail if isinstance(exc.detail, list) else [str(exc.detail)]
        return await _inventory(
            request, principal, site, problems=[str(p) for p in problems], status_code=422
        )
    return RedirectResponse(
        f"/settings/inventory?{urlencode({'site': site, 'imported': '1'})}#products",
        status_code=303,
    )


@router.post("/settings/inventory/items/{item_id}/remove")
async def inventory_remove(request: Request, principal: AdminP, item_id: str) -> Response:
    await inventory_api.delete_item(request, principal, item_id)
    return RedirectResponse("/settings/inventory#products", status_code=303)


def _source_names(runtime: Any, site_ids: set[str]) -> dict[str, str]:
    """Source ids to names, for products a source reports about itself (ADR 0061); only
    the sources of the person's sites (ADR 0062)."""
    return {
        src.id: src.name for src in runtime.registry.sources.values() if src.site_id in site_ids
    }


# --- products in the GUI: add, change, and a page per product -------------------------------

CATALOGUE_LABELS = {"kev": "KEV", "euvd": "EUVD", "csaf": "CSAF"}
_SPLIT = re.compile(r"[\s,;]+")


def _lines(value: Any) -> list[str]:
    return [x for x in _SPLIT.split(str(value or "")) if x]


def _aliases_of(text: str) -> list[dict[str, str]]:
    out = []
    for line in str(text or "").splitlines():
        if not line.strip():
            continue
        vendor, sep, product = line.partition(":")
        if not sep or not vendor.strip() or not product.strip():
            raise ValueError(
                _("aliases: one per line, written as vendor: product ({line}).").format(
                    line=line.strip()[:80]
                )
            )
        out.append({"vendor": vendor.strip(), "product": product.strip()})
    return out


def _fields(form: Any) -> dict[str, Any]:
    """The product as the form sent it; ValueError names what is wrong."""
    version = str(form.get("version") or "").strip()
    return {
        "vendor": str(form.get("vendor") or "").strip(),
        "product": str(form.get("product") or "").strip(),
        "version": version or None,
        "aliases": _aliases_of(str(form.get("aliases") or "")),
        "exposed": bool(form.get("exposed")),
        "addresses": _lines(form.get("addresses")),
        "hostnames": _lines(form.get("hostnames")),
        # typed one per line, and ticked among the dictionary's suggestions (ADR 0051)
        "cpes": sorted(
            {
                *(c for c in re.split(r"[\s;]+", str(form.get("cpes") or "")) if c),
                *(str(c) for c in form.getlist("cpe_pick") if c),
            }
        ),
        "purls": [c for c in re.split(r"[\s;]+", str(form.get("purls") or "")) if c],
    }


def _typed(form: Any) -> dict[str, Any]:
    """What was typed, to show it again with an error."""
    return {
        k: str(form.get(k) or "")
        for k in (
            "site",
            "vendor",
            "product",
            "version",
            "aliases",
            "addresses",
            "hostnames",
            "cpes",
            "purls",
        )
    } | {"exposed": bool(form.get("exposed"))}


def _form_of(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "site": item.get("site") or "",
        "vendor": item["vendor"],
        "product": item["product"],
        "version": item.get("version") or "",
        "aliases": "\n".join(f"{a['vendor']}: {a['product']}" for a in item.get("aliases") or []),
        "addresses": "\n".join(item.get("addresses") or []),
        "hostnames": "\n".join(item.get("hostnames") or []),
        "cpes": "\n".join(c.replace(":*", "") for c in item.get("cpes") or []),
        "purls": "\n".join(item.get("purls") or []),
        "exposed": bool(item.get("exposed")),
    }


def _why(item: dict[str, Any], running: set[str]) -> dict[str, str | None]:
    """Per catalogue, why there is no match (None when there are matches)."""
    out: dict[str, str | None] = {}
    for cat, label in CATALOGUE_LABELS.items():
        if item["matches"][cat]:
            out[cat] = None
        elif cat not in running:
            out[cat] = _("No {catalogue} feed runs on this site.").format(catalogue=label)
        elif not item["evaluated"][cat]:
            out[cat] = _("Not evaluated yet: the {catalogue} feed does it within a minute.").format(
                catalogue=label
            )
        elif not item["names_known"].get(cat):
            out[cat] = _(
                "No {catalogue} entry uses this name or its aliases: try a name the catalogue "
                "suggests, or add one as an alias."
            ).format(catalogue=label)
        else:
            out[cat] = _(
                "{catalogue} uses this name, but none of its entries affects this version."
            ).format(catalogue=label)
    return out


async def _product_page(
    request: Request,
    principal: Principal,
    item: dict[str, Any] | None,
    *,
    form: dict[str, Any] | None = None,
    error: str | None = None,
    status_code: int = 200,
) -> Response:
    runtime = get_runtime(request)
    item_site = runtime.site_ids.get(item["site"] or "", "") if item else ""
    # a new product goes on a site the person administers (ADR 0062)
    sites = list(visible_sites(runtime, principal, "admin" if item is None else "read"))
    running = (
        inventory_api.running_catalogues(runtime, runtime.site_ids[item["site"]])
        if item and item.get("site") in runtime.site_ids
        else set()
    )
    return render(
        request,
        "product.html",
        await page_ctx(
            request,
            principal,
            is_admin=principal.can("admin", item_site) if item else bool(sites),
            item=item,
            form=form or (_form_of(item) if item else {"site": sites[0] if sites else ""}),
            sites=sites,
            error=error,
            why=_why(item, running) if item else {},
            labels=CATALOGUE_LABELS,
            editable=item is None or item["origin"] in EDITABLE_ORIGINS,
            source_names=_source_names(runtime, visible_site_ids(runtime, principal)),
            saved=request.query_params.get("saved") == "1",
            rebaselined=request.query_params.get("rebaselined") == "1",
        ),
        status_code=status_code,
    )


# what a link may fill in the new product form (the device page's "Add this product")
PREFILL = ("site", "vendor", "product", "addresses", "hostnames")


@router.get("/settings/inventory/products/new")
async def product_new(request: Request, principal: AdminP) -> Response:
    given = {k: request.query_params.get(k, "")[:200] for k in PREFILL}
    if not any(given[k] for k in PREFILL if k != "site"):
        return await _product_page(request, principal, None)
    runtime = get_runtime(request)
    sites = list(visible_sites(runtime, principal, "admin"))
    site = given["site"] if given["site"] in sites else (sites[0] if sites else "")
    return await _product_page(
        request, principal, None, form={**given, "site": site, "version": "", "exposed": False}
    )


@router.post("/settings/inventory/products/new")
async def product_create(request: Request, principal: AdminP) -> Response:
    runtime = get_runtime(request)
    form = await request.form()
    site = str(form.get("site") or "")
    site_id_for(runtime, principal, site, "admin")
    try:
        cfg = InventoryItemSettings.model_validate(_fields(form))
        row = await create_item(
            runtime.sessionmaker, runtime.writer, runtime.site_ids[site], cfg, principal.user_id
        )
    except ValidationError as exc:
        return await _product_page(
            request, principal, None, form=_typed(form), error=first_error(exc), status_code=422
        )
    except (ValueError, InventoryError) as exc:
        return await _product_page(
            request, principal, None, form=_typed(form), error=str(exc), status_code=422
        )
    runtime.plugin_host.inventory_changed(row.site_id)
    return RedirectResponse(f"/settings/inventory/products/{row.id}?saved=1", status_code=303)


@router.get("/settings/inventory/products/{item_id}")
async def product_page(request: Request, principal: ReadP, item_id: str) -> Response:
    item = await inventory_api.item_view(get_runtime(request), item_id, principal)
    return await _product_page(request, principal, item)


@router.post("/settings/inventory/products/{item_id}")
async def product_change(request: Request, principal: AdminP, item_id: str) -> Response:
    runtime = get_runtime(request)
    before = await inventory_api.item_view(runtime, item_id, principal)
    ensure_site(principal, runtime.site_ids.get(before["site"] or "", ""), "admin")
    if before["origin"] not in EDITABLE_ORIGINS:
        raise HTTPException(409, "this product is declared in the configuration file")
    form = await request.form()
    typed = {**_typed(form), "site": before["site"]}
    try:
        patch = _fields(form)
        await update_item(
            runtime.sessionmaker,
            runtime.writer,
            item_id,
            patch,
            principal.user_id,
            str(form.get("revision") or "") or None,
        )
    except ValueError as exc:
        return await _product_page(
            request, principal, before, form=typed, error=str(exc), status_code=422
        )
    except InventoryError as exc:
        if exc.status == 412:
            message = _(
                "The product changed since you opened this page. "
                "Reload it and make the change again."
            )
        elif exc.status in (409, 422):
            message = str(exc)
        else:
            raise HTTPException(exc.status, str(exc)) from None
        return await _product_page(
            request, principal, before, form=typed, error=message, status_code=422
        )
    runtime.plugin_host.inventory_changed(runtime.site_ids[before["site"]])
    after = await inventory_api.item_view(runtime, item_id, principal)
    identity = ("vendor", "product", "version", "aliases")
    changed = any(before[k] != after[k] for k in identity)
    query = urlencode({"saved": "1", **({"rebaselined": "1"} if changed else {})})
    return RedirectResponse(f"/settings/inventory/products/{item_id}?{query}", status_code=303)


def _form_site(request: Request, principal: Principal, site: str, scope: str = "read") -> str:
    """The site a product form names; else the person's first (ADR 0062)."""
    mine = visible_sites(get_runtime(request), principal, scope)
    if site in mine:
        return site
    if not mine:
        raise HTTPException(404, "site not found")
    return next(iter(mine))


@router.get("/settings/inventory/names")
async def names_fragment(
    request: Request,
    principal: ReadP,
    field: str = "vendor",
    vendor: str = "",
    product: str = "",
    site: str = "default",
) -> Response:
    """Suggestions for the vendor or product field: a datalist the form swaps in."""
    site = _form_site(request, principal, site)
    if field == "product":
        found = await inventory_api.inventory_names(
            request, principal, product[:100] or None, site, 50, vendor[:200] or None
        )
        values = [n["product"] for n in found]
    else:
        found = await inventory_api.inventory_names(
            request, principal, vendor[:100] or None, site, 50
        )
        values = list(dict.fromkeys(n["vendor"] for n in found))
    return render(
        request,
        "_product_names.html",
        {"list_id": "product-names" if field == "product" else "vendor-names", "values": values},
    )


@router.get("/settings/inventory/names/preview")
async def names_preview(
    request: Request, principal: ReadP, vendor: str = "", product: str = "", site: str = "default"
) -> Response:
    """How many entries of each catalogue use the typed name."""
    runtime = get_runtime(request)
    site_id = site_id_for(runtime, principal, _form_site(request, principal, site))
    counts: dict[str, int] | None = None
    similar: list[dict[str, Any]] = []
    if vendor.strip() and product.strip():
        feeds = inventory_api.feed_ids(runtime, site_id)
        async with runtime.sessionmaker() as s:
            counts = await catalogue_names.known(
                s,
                site_id,
                feeds,
                [(normalise_name(vendor[:200]), normalise_name(product[:200]))],
            )
            if not counts:  # the typed name is unknown: what the catalogues call it
                q = f"{vendor[:100]} {product[:100]}"
                similar = await catalogue_names.search(
                    s, site_id, feeds, q, 5, local=runtime.local_model
                )
    return render(
        request,
        "_product_preview.html",
        {
            "counts": counts,
            "similar": similar,
            "labels": CATALOGUE_LABELS,
            "running": inventory_api.running_catalogues(runtime, site_id),
        },
    )


@router.get("/settings/inventory/cpes")
async def cpes_fragment(
    request: Request, principal: AdminP, vendor: str = "", product: str = "", site: str = "default"
) -> Response:
    """CPE suggestions for the typed name, as checkboxes inside the product form."""
    runtime = get_runtime(request)
    site = _form_site(request, principal, site, "admin")
    q = " ".join(f"{vendor} {product}".split())[:100]
    found: list[dict[str, Any]] = []
    error = None
    if len(q) >= 2:
        try:
            found = await inventory_api.search_cpes(runtime, runtime.site_ids[site], q)
        except HTTPException:
            error = _(
                "NVD could not be reached: try again later, or type the CPE from the NVD "
                "dictionary yourself."
            )
    return render(
        request,
        "_product_cpes.html",
        {"found": found[:12], "error": error, "asked": len(q) >= 2},
    )
