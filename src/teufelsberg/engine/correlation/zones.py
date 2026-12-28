# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The ``asset``, ``zone`` and ``site`` fields (ADR 0019, "asset, zone, chains and a
memory budget")."""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence
from typing import Any

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

# The value of the ``site`` field. An engine holds one site, so one value groups the
# whole site; a constant keeps replays and rule examples the same on every site.
SITE = "site"


def asset_of(actor: Any, actor_internal: bool, target: Any) -> Any:
    """The site's own side of an event: the actor when it is internal, else the target."""
    return actor if actor_internal and actor else target


def zone_of(
    asset: str | None, ot: Sequence[IPNetwork], internal: Sequence[IPNetwork]
) -> str | None:
    """``ot`` or ``internal`` by the site's networks; ``unknown`` for any other asset,
    a name without an address included. None without an asset."""
    if not asset:
        return None
    try:
        address = ipaddress.ip_address(asset)
    except ValueError:
        return "unknown"
    if any(address in n for n in ot):
        return "ot"
    if any(address in n for n in internal):
        return "internal"
    return "unknown"
