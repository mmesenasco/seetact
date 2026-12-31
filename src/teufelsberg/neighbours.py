# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Addresses of the same network, seen together (ADR 0070, point 4).

Scans often come from several consecutive addresses of one provider in the same minutes.
Two outside actors are **neighbours** when they share an organisation (its autonomous
system, ADR 0070 point 1) or, without one, the same /24 (IPv6 /48). A **group** is
neighbours whose episodes overlap in time (within 10 minutes) and share a target or an
event type.

Worked out when read, like episodes (ADR 0037): it changes how a list reads, never how
episodes are built, nor the level, the confidence or a correlation.
"""

from __future__ import annotations

import hashlib
import ipaddress
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timedelta
from typing import Any

from teufelsberg.episodes import combined_outcome
from teufelsberg.geoip import Organisation
from teufelsberg.reach import furthest, requests_across

OVERLAP = timedelta(minutes=10)
PREFIX = {4: 24, 6: 48}
MAX_GROUPED = 500  # episodes considered at once: a list is at most a few hundred


def network_key(
    address: str | None, organisation: Callable[[str], Organisation | None]
) -> tuple[str, str] | None:
    """(key, label) of the network an address belongs to: its AS when known, else its
    /24 or /48. None for no address or a non-public one."""
    if not address:
        return None
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return None
    org = organisation(address)
    if org is not None:
        return f"as{org.asn}", org.label
    net = ipaddress.ip_network(f"{ip}/{PREFIX[ip.version]}", strict=False)
    return f"net{net}", str(net)


def _at(value: str) -> datetime:
    return datetime.fromisoformat(value)


def _outside(ep: Mapping[str, Any]) -> bool:
    items = ep.get("items") or []
    return bool(ep.get("actor")) and not any(e.get("actor_internal") for e in items)


def groups(
    episodes: Sequence[Mapping[str, Any]],
    organisation: Callable[[str], Organisation | None],
) -> list[dict[str, Any]]:
    """Groups of two or more neighbours' episodes, newest first. Each lists its episode
    ids; an episode is in one group at most."""
    candidates = [ep for ep in list(episodes)[:MAX_GROUPED] if _outside(ep)]
    keyed: dict[str, list[Mapping[str, Any]]] = {}
    labels: dict[str, str] = {}
    for ep in candidates:
        found = network_key(ep.get("actor"), organisation)
        if found is not None:
            keyed.setdefault(found[0], []).append(ep)
            labels[found[0]] = found[1]
    out: list[dict[str, Any]] = []
    for key, members in keyed.items():
        if len({m["actor"] for m in members}) < 2:
            continue
        parent = list(range(len(members)))
        for i, a in enumerate(members):
            for j in range(i + 1, len(members)):
                b = members[j]
                if a["actor"] == b["actor"]:
                    continue
                apart = max(_at(a["first_seen_at"]), _at(b["first_seen_at"])) - min(
                    _at(a["last_seen_at"]), _at(b["last_seen_at"])
                )
                if apart > OVERLAP:
                    continue
                shared = _targets(a) & _targets(b) or set(a.get("types") or []) & set(
                    b.get("types") or []
                )
                if shared:
                    parent[_root(parent, i)] = _root(parent, j)
        clusters: dict[int, list[Mapping[str, Any]]] = {}
        for i, m in enumerate(members):
            clusters.setdefault(_root(parent, i), []).append(m)
        for cluster in clusters.values():
            actors = sorted({m["actor"] for m in cluster})
            if len(actors) < 2:
                continue
            out.append(_group(key, labels[key], cluster, actors))
    return sorted(out, key=lambda g: (g["last_seen_at"], g["id"]), reverse=True)


def _targets(ep: Mapping[str, Any]) -> set[str]:
    """What an episode reached; two names of one machine are the same (ADR 0053)."""
    return {*(ep.get("targets") or []), *(str(m["id"]) for m in ep.get("machines") or [])}


def _root(parent: list[int], i: int) -> int:
    while parent[i] != i:
        parent[i] = parent[parent[i]]
        i = parent[i]
    return i


def _distinct(values: Sequence[Any]) -> list[Any]:
    seen: list[Any] = []
    for v in values:
        if v is not None and v not in seen:
            seen.append(v)
    return seen


def outcome_across(outcomes: Sequence[str | None]) -> str | None:
    """Of several addresses: what stopped one says nothing of another that was only seen."""
    if "seen" in outcomes and "blocked" in outcomes and "not_blocked" not in outcomes:
        return None
    return combined_outcome(outcomes)


def _group(
    key: str, label: str, cluster: list[Mapping[str, Any]], actors: list[str]
) -> dict[str, Any]:
    cluster = sorted(cluster, key=lambda m: (m["last_seen_at"], m["id"]), reverse=True)
    outcomes = [m.get("outcome") for m in cluster]
    ids = sorted(m["id"] for m in cluster)
    return {
        "id": "grp-" + hashlib.sha256("|".join(ids).encode()).hexdigest()[:16],
        "network": key,
        "label": label,
        "by_organisation": key.startswith("as"),
        "actors": actors,
        "episodes": [m["id"] for m in cluster],
        "first_seen_at": min(m["first_seen_at"] for m in cluster),
        "last_seen_at": max(m["last_seen_at"] for m in cluster),
        "targets": _distinct([t for m in cluster for t in m.get("targets") or []])[:10],
        "types": _distinct([t for m in cluster for t in m.get("types") or []])[:10],
        "request_types": requests_across(cluster)[:10],
        "events": sum(int(m.get("events") or 0) for m in cluster),
        "max_severity": max(int(m.get("max_severity") or 0) for m in cluster),
        # an episode with another outcome stays visible inside the group, and is said
        "outcome": outcome_across(outcomes),
        "reach": furthest(m.get("reach") for m in cluster),
        "not_blocked": sum(1 for o in outcomes if o == "not_blocked"),
    }
