# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Where AI inference may run for a site (ADR 0047, amended 2026-12-13).

A site may allow only some inference locations (``sites[].ai_allowed_locations``, or
*Settings → Site*). Every role then takes the first of its models whose connection runs
in an allowed location; with none, nothing is sent. A custom connection's location is
the one declared for it. Nothing here touches the level or the confidence.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING

from teufelsberg.ai.presets import LOCATION_LABELS
from teufelsberg.i18n import _

if TYPE_CHECKING:
    from teufelsberg.ai.connections import Entry
    from teufelsberg.runtime import Runtime

REASON = "location_not_allowed"


def site_name(runtime: Runtime, site_id: str) -> str | None:
    return next((n for n, i in runtime.site_ids.items() if i == site_id), None)


def allowed_for(runtime: Runtime, site_id: str) -> frozenset[str] | None:
    """The site's allowed locations; None when it sets no limit."""
    name = site_name(runtime, site_id)
    store = getattr(runtime, "settings_store", None)
    if name is None or store is None:
        return None
    try:
        values = store.ai_allowed_locations(name)
    except Exception:  # an unknown site: no limit to apply here, the caller checks it
        return None
    return frozenset(values) or None


def permitted(
    models: Sequence[tuple[Entry, str]], allowed: frozenset[str] | None
) -> list[tuple[Entry, str]]:
    """The models a site may use, in their order."""
    if allowed is None:
        return list(models)
    return [m for m in models if m[0].resolved.location in allowed]


def places_text(allowed: frozenset[str] | Sequence[str]) -> str:
    """The allowed locations in words, in a fixed order."""
    order = [loc for loc in LOCATION_LABELS if loc in allowed]
    return ", ".join(_(LOCATION_LABELS[loc]) for loc in order)
