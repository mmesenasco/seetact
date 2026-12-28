# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Settings → Rules: the correlation rules and whether the site's sources feed them.

Viewing needs ``read``, like the API. A waiting rule says what kind of source it
waits for; rules are tested from the command line (``seetact rules test``).
"""

from __future__ import annotations

from typing import Annotated, Any
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response

from teufelsberg.auth.scopes import Principal, require_scope
from teufelsberg.auth.sites import visible_sites
from teufelsberg.i18n import _
from teufelsberg.rules_api import site_rules
from teufelsberg.runtime import get_runtime
from teufelsberg.web import views
from teufelsberg.web.sources import class_label, page_ctx
from teufelsberg.web.templating import render

router = APIRouter()
ReadP = Annotated[Principal, Depends(require_scope("read"))]


def way_text(way: dict[str, Any]) -> str:
    classes = ", ".join(class_label(c) for c in way["source_classes"])
    attributes = ", ".join(way["attributes"])
    if classes and attributes:
        return _("a source of this kind: {classes}, reporting {attributes}").format(
            classes=classes, attributes=attributes
        )
    if classes:
        return _("a source of this kind: {classes}").format(classes=classes)
    if attributes:
        return _("a source reporting {attributes}").format(attributes=attributes)
    return _("any source")


def waiting_text(need: dict[str, Any]) -> list[str]:
    """One sentence per way the step could be met."""
    if not need["ways"]:  # a step that names another rule
        return [
            _("Step {step} waits for that rule, which no connected source feeds yet.").format(
                step=need["detection"]
            )
        ]
    return [
        _("Step {step} waits for {way}.").format(step=need["detection"], way=way_text(w))
        for w in need["ways"]
    ]


def kind_label(kind: str) -> str:
    return {
        "event_count": _("counts events"),
        "value_count": _("counts distinct values"),
        "temporal": _("steps in any order"),
        "temporal_ordered": _("steps in order"),
    }.get(kind, kind)


def needed_classes(rule: dict[str, Any]) -> list[dict[str, str]]:
    """The kinds of source a waiting rule could use, once each, for the Connect a tool link."""
    seen: dict[str, str] = {}
    for need in rule["waiting_for"]:
        for way in need["ways"]:
            for klass in way["source_classes"]:
                seen.setdefault(klass, class_label(klass))
    return [{"klass": k, "label": v} for k, v in seen.items()]


RULE_FILTERS = ("waiting", "active")


@router.get("/settings/rules")
async def rules(
    request: Request, principal: ReadP, site: str | None = None, show: str | None = None
) -> Response:
    runtime = get_runtime(request)
    names = list(visible_sites(runtime, principal))
    chosen = site if site in names else (names[0] if names else None)
    items = site_rules(runtime, chosen) if chosen else []
    for r in items:
        r["waiting_text"] = [t for n in r["waiting_for"] for t in waiting_text(n)]
        r["classes"] = needed_classes(r)
        r["kind_text"] = kind_label(r["type"])
        r["band"] = views.severity_band(int(r["severity"]))
        guide = runtime.guides.for_rule(r["id"])
        r["guide"] = guide.id if guide else None
    counts = {state: sum(1 for r in items if r["status"] == state) for state in RULE_FILTERS}
    if show not in RULE_FILTERS:
        show = None
    shown = [r for r in items if show is None or r["status"] == show]
    shown.sort(key=lambda r: (r["status"] != "waiting", str(r["title"]).lower()))
    active = [r for r in shown if r["status"] == "active"]
    groups: dict[tuple[str, ...], dict[str, Any]] = {}
    for r in shown:
        if r["status"] != "waiting":
            continue
        attrs = sorted({a for n in r["waiting_for"] for w in n["ways"] for a in w["attributes"]})
        key = tuple(c["klass"] for c in r["classes"]) or tuple("@" + a for a in attrs)
        if r["classes"]:
            label = _(" or ").join(c["label"] for c in r["classes"])
        elif attrs:
            label = _("A tool that reports {what}").format(what=", ".join(attrs))
        else:
            label = _("Another rule that no connected tool feeds yet")
        group = groups.setdefault(key, {"classes": r["classes"], "label": label, "rules": []})
        group["rules"].append(r)
    # the kinds of tool that would unblock the most rules first
    waiting_groups = sorted(groups.values(), key=lambda g: (-len(g["rules"]), str(g["classes"])))
    base = {"site": chosen} if chosen and len(names) > 1 else {}

    def href(**kw: str) -> str:
        query = urlencode({**base, **kw})
        return "/settings/rules" + (f"?{query}" if query else "")

    chips = [
        {"text": _("All {n}").format(n=len(items)), "href": href(), "current": show is None},
        {
            "text": _("Waiting for a tool {n}").format(n=counts["waiting"]),
            "href": href(show="waiting"),
            "current": show == "waiting",
            "warn": counts["waiting"] > 0,
        },
        {
            "text": _("Active {n}").format(n=counts["active"]),
            "href": href(show="active"),
            "current": show == "active",
        },
    ]
    ctx = await page_ctx(
        request,
        principal,
        rules=shown,
        active=active,
        waiting_groups=waiting_groups,
        total=len(items),
        counts=counts,
        chips=chips,
        show=show,
        sites=names,
        site=chosen,
        engine_on=runtime.engine_service is not None,
    )
    return render(request, "settings_rules.html", ctx)
