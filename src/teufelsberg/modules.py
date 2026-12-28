# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""First-party modules (ADR 0016 point 1, ADR 0073): packages such as ``compliance`` that
add pages, API routes, a panel on the case page or Settings → Site, and a periodic task,
on top of the core.

The core never imports a module: it finds them through the entry-point group
``teufelsberg.modules`` and talks to them only through the ``Module`` protocol below.
Removing a module's package removes its features and nothing else. Modules are trusted
first-party code: unlike plugins (ADR 0014) they use the core's services (the evidence
writer, the session, the notifier) directly.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from importlib.metadata import entry_points
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

import structlog

if TYPE_CHECKING:
    from fastapi import APIRouter, Request

    from teufelsberg.auth.scopes import Principal
    from teufelsberg.runtime import Runtime

log = structlog.get_logger(__name__)

GROUP = "teufelsberg.modules"

Pause = Callable[[float], Awaitable[bool]]


@dataclass
class Panel:
    """A block a module adds to a core page: its template and that template's context
    (the template reads it as ``panel``)."""

    template: str
    context: dict[str, Any] = field(default_factory=dict)


@runtime_checkable
class Module(Protocol):
    name: str
    # the folder of the module's templates, named "<module>/…" inside it
    template_dir: Path | None
    # the module's tables, imported so that migrations and the test schema see them
    models: str | None

    def routers(self) -> list[APIRouter]: ...

    async def case_panel(
        self, request: Request, principal: Principal, case: dict[str, Any]
    ) -> Panel | None: ...

    async def site_panel(
        self, request: Request, principal: Principal, site: str
    ) -> Panel | None: ...

    async def run(self, runtime: Runtime, pause: Pause) -> None:
        """The module's periodic work; return when ``pause`` returns True."""
        ...


_extra: list[Module] = []


def register(module: Module) -> None:
    """Add a module in-process (tests)."""
    _extra.append(module)


def load_modules() -> list[Module]:
    """The installed modules, by name; one that fails to load is logged and skipped,
    since the core works without it."""
    found: dict[str, Module] = {}
    for ep in entry_points(group=GROUP):
        try:
            obj = ep.load()
            module = obj() if isinstance(obj, type) else obj
        except Exception:
            log.exception("module_load_failed", module=ep.name)
            continue
        if not isinstance(module, Module):
            log.error("module_invalid", module=ep.name)
            continue
        found[module.name] = module
    for module in _extra:
        found[module.name] = module
    return [found[k] for k in sorted(found)]


def import_models(modules: list[Module]) -> None:
    import importlib

    for m in modules:
        if m.models:
            importlib.import_module(m.models)


async def case_panels(
    modules: list[Module], request: Request, principal: Principal, case: dict[str, Any]
) -> list[Panel]:
    out = []
    for m in modules:
        try:
            panel = await m.case_panel(request, principal, case)
        except Exception:
            log.exception("module_panel_failed", module=m.name)
            continue
        if panel is not None:
            out.append(panel)
    return out


async def site_panels(
    modules: list[Module], request: Request, principal: Principal, site: str
) -> list[Panel]:
    out = []
    for m in modules:
        try:
            panel = await m.site_panel(request, principal, site)
        except Exception:
            log.exception("module_panel_failed", module=m.name)
            continue
        if panel is not None:
            out.append(panel)
    return out
