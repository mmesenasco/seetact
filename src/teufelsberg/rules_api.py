# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The correlation rules of a site and whether its sources can feed them (ADR 0019).

A rule no active source can feed never fires; it is listed as waiting, with what it
waits for, so an empty correlation history is never mistaken for a quiet network.
"""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request

from teufelsberg.auth.scopes import Principal, require_scope
from teufelsberg.auth.sites import site_id_for
from teufelsberg.engine.correlation.coverage import Feeder, rule_status
from teufelsberg.runtime import Runtime, get_runtime

router = APIRouter(prefix="/api/v1")
ReadP = Annotated[Principal, Depends(require_scope("read"))]


def site_feeders(runtime: Runtime, site_id: str) -> list[Feeder]:
    """What the site's active sources can deliver, by source class and attribute."""
    out: list[Feeder] = []
    for src in runtime.registry.sources.values():
        if src.site_id != site_id:
            continue
        klass = src.cfg.scoring.source_class or src.plugin.source_class
        out.append(Feeder(klass, type(src.plugin).normalized_attributes))
    return out


def site_rules(runtime: Runtime, site: str) -> list[dict[str, Any]]:
    site_id = runtime.site_ids.get(site)
    if site_id is None:
        raise HTTPException(404, "site not found")
    service = runtime.engine_service
    rules = service.rules if service is not None else []
    feeders = site_feeders(runtime, site_id)
    out: list[dict[str, Any]] = []
    for rule in rules:
        needs = rule_status(rule, feeders, rules)
        out.append(
            {
                "id": rule.id,
                "title": rule.title,
                "description": str(rule.source.get("description") or "").strip(),
                "type": rule.type,
                "severity": rule.severity,
                "attack_tactic": rule.attack_tactic,
                "status": "waiting" if needs else "active",
                "waiting_for": [
                    {
                        "detection": n.detection,
                        "ways": [
                            {
                                "source_classes": list(w.source_classes),
                                "attributes": list(w.attributes),
                            }
                            for w in n.ways
                        ],
                    }
                    for n in needs
                ],
            }
        )
    return out


@router.get("/sites/{site}/rules")
async def get_rules(request: Request, principal: ReadP, site: str) -> dict[str, Any]:
    """Each correlation rule, ``active`` or ``waiting`` for a kind of source (read)."""
    runtime = get_runtime(request)
    site_id_for(runtime, principal, site)
    return {"site": site, "rules": site_rules(runtime, site)}
