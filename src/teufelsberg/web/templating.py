# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Jinja2 templates with autoescaping (attacker-controlled strings are always escaped)."""

from __future__ import annotations

import hashlib
from functools import lru_cache
from pathlib import Path
from typing import Any

from fastapi import Request
from fastapi.templating import Jinja2Templates
from markupsafe import Markup, escape
from starlette.responses import Response

from teufelsberg import __version__, build
from teufelsberg.engine.reasons import trigger_reason
from teufelsberg.plain import plain_type
from teufelsberg.web import glossary, localtime

TEMPLATES = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))
# Translation-ready (docs/design/ui-ia.md): English-only null translations for now.
TEMPLATES.env.add_extension("jinja2.ext.i18n")
TEMPLATES.env.install_null_translations(newstyle=True)  # type: ignore[attr-defined]
STATIC_DIR = Path(__file__).parent / "static"


def add_template_dir(path: Path) -> None:
    """A module's templates (ADR 0073), after the core's: a module cannot replace a core
    template, since the core's folder is searched first."""
    searchpath = TEMPLATES.env.loader.searchpath  # type: ignore[union-attr]
    if str(path) not in searchpath:
        searchpath.append(str(path))


@lru_cache(maxsize=64)
def asset_hash(name: str) -> str:
    """The first 12 hex digits of a static file's SHA-256 ("" when it is missing)."""
    try:
        data = (STATIC_DIR / name).read_bytes()
    except OSError:
        return ""
    return hashlib.sha256(data).hexdigest()[:12]


def static_url(name: str) -> str:
    """``/static/<name>?v=<hash>``: a new release changes the URL, so no browser keeps an
    old stylesheet or script next to a new page (``StaticAssets`` caches these a year)."""
    digest = asset_hash(name)
    return f"/static/{name}?v={digest}" if digest else f"/static/{name}"


TEMPLATES.env.globals["static"] = static_url
# times as a person reads them, in the site's time zone (web.localtime)


def _breakable(value: object) -> Markup:
    """A dotted or underscored name that may wrap only after its dots and underscores."""
    dot, underscore = Markup(".<wbr>"), Markup("_<wbr>")
    return dot.join(
        underscore.join(escape(p) for p in part.split("_")) for part in str(value).split(".")
    )


TEMPLATES.env.filters["breakable"] = _breakable
TEMPLATES.env.filters["plain_type"] = plain_type
TEMPLATES.env.filters["stamp"] = localtime.stamp_iso
TEMPLATES.env.filters["utc"] = localtime.utc_iso
TEMPLATES.env.globals["zone_abbr"] = localtime.abbreviation
TEMPLATES.env.globals["zone_name"] = lambda: str(localtime.zone())
TEMPLATES.env.globals["trigger_reason"] = trigger_reason
TEMPLATES.env.globals["glossary_entry"] = glossary.entry
TEMPLATES.env.globals["tip_id"] = glossary.tip_id


def _legacy_env(request: Request) -> list[tuple[str, str]]:
    """Old variable names this instance runs with, and their new names (ADR 0042)."""
    from teufelsberg.config import new_name

    runtime = getattr(request.app.state, "runtime", None)
    names = runtime.settings.legacy_env if runtime is not None else ()
    return [(name, new_name(name)) for name in names]


def _acting(request: Request) -> bool:
    """Whether a responder can change another system now: enabled, not in dry run, its
    credential set (ADR 0072). Then seetact is no longer observe-only, and says so."""
    runtime = getattr(request.app.state, "runtime", None)
    store = getattr(runtime, "actuators", None)
    return bool(store is not None and store.acting())


def render(
    request: Request, name: str, context: dict[str, Any] | None = None, status_code: int = 200
) -> Response:
    ctx = {
        "version": __version__,
        "commit": build.short_commit(),
        "acting": _acting(request),
        **(context or {}),
    }
    if ctx.get("section") == "settings" and ctx.get("instance_admin"):
        ctx["legacy_env"] = _legacy_env(request)
    return TEMPLATES.TemplateResponse(request, name, ctx, status_code=status_code)
