# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The regulatory workflow: NIS2 Art. 23 staged reporting on top of the core's cases
(ADR 0008, 0016, 0073).

A separable first-party module: the core never imports it and finds it through the
entry point ``teufelsberg.modules``. Off by default, per site. A person marks a case
potentially significant, which starts the 24 hour, 72 hour and one month clocks;
seetact reminds before each deadline and when it passes, and prefills three drafts from
the case report. seetact never submits them and never judges significance: it supports
compliance; it does not guarantee it.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

import structlog

if TYPE_CHECKING:
    from fastapi import APIRouter, Request

    from teufelsberg.auth.scopes import Principal
    from teufelsberg.modules import Panel, Pause
    from teufelsberg.runtime import Runtime

log = structlog.get_logger(__name__)

CHECK_S = 300.0  # reminders are hours apart: every five minutes is enough


class ComplianceModule:
    name = "compliance"
    template_dir: Path | None = Path(__file__).parent / "templates"
    models: str | None = "teufelsberg.compliance.models"

    def routers(self) -> list[APIRouter]:
        from teufelsberg.compliance import api, web

        return [api.router, web.router]

    async def case_panel(
        self, request: Request, principal: Principal, case: dict[str, Any]
    ) -> Panel | None:
        from teufelsberg.compliance import web
        from teufelsberg.modules import Panel

        ctx = await web.case_panel(request, principal, case)
        return Panel("compliance/case_panel.html", ctx) if ctx is not None else None

    async def site_panel(self, request: Request, principal: Principal, site: str) -> Panel | None:
        from teufelsberg.compliance import web
        from teufelsberg.modules import Panel

        ctx = await web.site_panel(request, principal, site)
        return Panel("compliance/site_panel.html", ctx) if ctx is not None else None

    async def run(self, runtime: Runtime, pause: Pause) -> None:
        from teufelsberg.compliance import service

        while not await pause(CHECK_S):
            try:
                await service.run_once(runtime, datetime.now(UTC))
            except Exception:
                log.exception("compliance_reminders_failed")
