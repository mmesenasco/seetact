# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Response actions (ADR 0072): the catalogue, and the checks on a proposal's target.

A model names an action from this catalogue and a target by its alias. Code resolves the
alias to a value, and checks the value here, before anyone can approve the proposal. A
refused proposal is kept, with the reason, so the evaluation counts it.

Until an actuator exists (v0.5), an approved proposal is recorded and nothing runs:
every external action is a step for a person.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal

from sqlalchemy import select

from teufelsberg.db.models import Asset
from teufelsberg.i18n import N_
from teufelsberg.network_context import proxy_of

if TYPE_CHECKING:
    from teufelsberg.runtime import Runtime

Target = Literal["address", "network", "account", "host", "none"]
Family = Literal["internal", "external"]
Risk = Literal["low", "medium", "high"]


@dataclass(frozen=True)
class ActionSpec:
    id: str
    family: Family
    target: Target
    risk: Risk
    does: str  # for the model, in English
    label: str  # for people, translated


CATALOGUE: dict[str, ActionSpec] = {
    a.id: a
    for a in (
        ActionSpec(
            "block_address",
            "external",
            "address",
            "low",
            "block one outside address for a few hours (CrowdSec, firewall)",
            N_("Block the address"),
        ),
        ActionSpec(
            "block_network",
            "external",
            "network",
            "medium",
            "block the /24 (IPv6 /48) of an outside address for an hour; only when other "
            "addresses of the same network did the same (see neighbours)",
            N_("Block the address's network"),
        ),
        ActionSpec(
            "challenge_address",
            "external",
            "address",
            "low",
            "make one outside address solve a challenge at the CDN (Cloudflare)",
            N_("Challenge the address at the CDN"),
        ),
        ActionSpec(
            "block_address_edge",
            "external",
            "address",
            "low",
            "block one outside address at the CDN (Cloudflare)",
            N_("Block the address at the CDN"),
        ),
        ActionSpec(
            "revoke_sessions",
            "external",
            "account",
            "medium",
            "sign an account out everywhere; it signs in again (Microsoft 365)",
            N_("Sign the account out everywhere"),
        ),
        ActionSpec(
            "disable_account",
            "external",
            "account",
            "high",
            "disable an account until a person enables it (Microsoft 365)",
            N_("Disable the account"),
        ),
        ActionSpec(
            "quarantine_host",
            "external",
            "host",
            "high",
            "cut one internal device off the network for a while (firewall quarantine); "
            "only a device in the inventory, not critical, not industrial",
            N_("Quarantine the device"),
        ),
        ActionSpec(
            "egress_stop",
            "external",
            "none",
            "high",
            "stop all outbound traffic of the site for a short time (an emergency rule the "
            "person prepared); it also cuts seetact's own links",
            N_("Stop outbound traffic for a while"),
        ),
        ActionSpec(
            "ask_person",
            "internal",
            "none",
            "low",
            "ask a person something only they can know, by notification",
            N_("Ask a person"),
        ),
        ActionSpec(
            "schedule_verification",
            "internal",
            "none",
            "low",
            "look again later whether the activity stopped",
            N_("Look again later"),
        ),
        ActionSpec(
            "recheck_exposure",
            "internal",
            "none",
            "low",
            "run the exposure check of the site's public addresses again",
            N_("Check the site's exposure again"),
        ),
        ActionSpec(
            "watch_address",
            "internal",
            "address",
            "low",
            "follow an outside address in this case for 7 days",
            N_("Watch the address"),
        ),
        ActionSpec(
            "propose_exception",
            "internal",
            "none",
            "low",
            "draft an exception for expected activity, which a person saves",
            N_("Draft an exception"),
        ),
    )
}

REASONS = {
    "unknown_action": N_("seetact has no such action."),
    "no_target": N_("The action needs a target and none was named."),
    "unknown_alias": N_("The target is not in the episode."),
    "wrong_kind": N_("The target is not the kind of thing this action acts on."),
    "internal": N_("The target is inside the site's networks."),
    "own_address": N_("The target is one of the site's own public addresses."),
    "protected": N_("The target is in a protected range."),
    "cdn": N_("The target is a CDN's or proxy's address: blocking it would take the site down."),
    "no_neighbours": N_(
        "No other address of the same network did the same: a single address is blocked on its own."
    ),
    "not_in_inventory": N_("The device is not in the site's inventory."),
    "critical": N_("The device is critical or industrial."),
    "approver": N_("The target is the address you are connected from."),
}


def _ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def network_of(value: str) -> str:
    """The /24 or /48 a network action would cover."""
    ip = ipaddress.ip_address(value)
    return str(ipaddress.ip_network(f"{ip}/{24 if ip.version == 4 else 48}", strict=False))


async def check_target(
    runtime: Runtime,
    site_id: str,
    spec: ActionSpec,
    alias: str | None,
    value: str | None,
    *,
    neighbours: int = 0,
    facts: Mapping[str, Any] | None = None,
) -> str | None:
    """Why this target is refused, as a code from ``REASONS``; None when it may be
    proposed. ``value`` is the clear value behind ``alias``; ``facts`` what seetact
    worked out for it (zone and criticality from the inventory, ADR 0027)."""
    if spec.target == "none":
        return None
    if not alias:
        return "no_target"
    if value is None:
        return "unknown_alias"
    if spec.target == "account":
        return None if alias.startswith("account-") else "wrong_kind"
    ip = _ip(value)
    if ip is None or not alias.startswith("ip-"):
        return "wrong_kind"
    site = next(
        (s for s in runtime.settings.sites if runtime.site_ids.get(s.name) == site_id), None
    )
    internal = site is not None and any(ip in n for n in site.internal_networks)
    if site is not None and any(ip in n for n in site.protected_ranges):
        return "protected"
    if spec.target == "host":
        if not internal:
            return "wrong_kind"
        if site is not None and any(ip in n for n in site.ot_networks):
            return "critical"
        async with runtime.sessionmaker() as s:
            asset = await s.scalar(
                select(Asset).where(Asset.site_id == site_id, Asset.ip == value).limit(1)
            )
        if asset is None:
            return "not_in_inventory"
        found = facts or {}
        if found.get("zone") == "ot" or found.get("criticality") in ("high", "critical"):
            return "critical"
        return None
    # an outside address, or its network
    if internal:
        return "internal"
    if runtime.ingest.indicators.is_own(site_id, value):
        return "own_address"
    if proxy_of(runtime, value) is not None:
        return "cdn"
    if spec.target == "network":
        if neighbours < 1:
            return "no_neighbours"
        net = ipaddress.ip_network(network_of(value))
        if site is not None and any(net.overlaps(n) for n in site.protected_ranges):
            return "protected"
        for own in site.public_addresses if site is not None else []:
            own_ip = _ip(own)
            if own_ip is not None and own_ip in net:
                return "own_address"
    return None
