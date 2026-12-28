# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Whether the source stopped what an event reports, from what the source said.

Firewall and IPS plugins set ``blocked: true`` when the source dropped or
blocked, and ``blocked: false`` only when the source says it let the request
through (Cloudflare); Suricata EVE keeps ``action``; CrowdSec keeps ``remediation``,
``simulated`` and its ``decisions``. Silence is not safety: an event whose
source says nothing either way is *unknown*, never "blocked".
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Literal

Outcome = Literal["blocked", "not_blocked"]
BLOCKING_DECISIONS = frozenset({"ban"})


def outcome(attributes: Mapping[str, Any]) -> Outcome | None:
    if attributes.get("blocked") is True:
        return "blocked"
    if attributes.get("blocked") is False:  # the source says it let it through (Cloudflare)
        return "not_blocked"
    if str(attributes.get("action") or "").lower() == "allowed":  # Suricata EVE
        return "not_blocked"
    if "remediation" in attributes or "decisions" in attributes:  # CrowdSec
        if attributes.get("simulated") is True:
            return "not_blocked"  # simulated decisions are never enforced
        decisions = attributes.get("decisions")
        kinds = {
            str(d.get("type") or "").lower()
            for d in (decisions if isinstance(decisions, list) else [])
            if isinstance(d, Mapping)
        }
        if kinds & BLOCKING_DECISIONS:
            return "blocked"
        if not kinds and attributes.get("remediation") is False:
            return "not_blocked"
    return None
