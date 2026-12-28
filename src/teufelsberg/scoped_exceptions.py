# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Scoped exceptions for known actors (ADR 0038): rules shared by the API and the engine service.

An exception expects one actor's events of given types on one source, and
optionally on one target, until it expires (at most 180 days ahead). The row is
configuration: the address is in clear while the exception lives and deleted
with it. The audit chain holds vault tokens only.
"""

from __future__ import annotations

import ipaddress
from datetime import datetime, timedelta
from typing import Any

from teufelsberg.db.models import ScopedException
from teufelsberg.i18n import _
from teufelsberg.vault import PII

MAX_DURATION = timedelta(days=180)
WARN_BEFORE = timedelta(days=7)
MAX_TYPES = 20
DECOY_CLASSES = frozenset({"deception"})  # the actor must be one address


class InvalidException(ValueError):
    """The terms of an exception break ADR 0038; the message is safe to show."""


def normalize_actor(actor: str, source_class: str) -> str:
    """One address, or a network off decoys; returned in canonical form."""
    text = actor.strip()
    try:
        return ipaddress.ip_address(text).compressed
    except ValueError:
        pass
    try:
        network = ipaddress.ip_network(text, strict=False)
    except ValueError:
        raise InvalidException(_("The actor must be an IP address or a network.")) from None
    if network.num_addresses == 1:
        return network.network_address.compressed
    if source_class in DECOY_CLASSES:
        raise InvalidException(
            _("On a decoy the actor must be one address, never a network (ADR 0038).")
        )
    return network.compressed


def normalize_types(types: list[str]) -> list[str]:
    clean = sorted({t.strip() for t in types if t.strip()})
    if not clean:
        raise InvalidException(_("Name at least one event type."))
    if len(clean) > MAX_TYPES:
        raise InvalidException(
            _("An exception covers at most {count} event types.").format(count=MAX_TYPES)
        )
    if any(t.endswith(("*", ".")) for t in clean):
        raise InvalidException(_("Event types are matched exactly: no prefixes or wildcards."))
    return clean


def check_expiry(expires_at: datetime, now: datetime) -> datetime:
    if expires_at <= now:
        raise InvalidException(_("The expiry must be in the future."))
    if expires_at > now + MAX_DURATION:
        raise InvalidException(
            _("An exception lasts at most {days} days; renew it when it ends.").format(
                days=MAX_DURATION.days
            )
        )
    return expires_at


def audit_details(row: ScopedException, source_name: str) -> dict[str, Any]:
    """What the audit chain records: the actor and the reason only as vault tokens."""
    return {
        "source": source_name,
        "actor": PII("ip", row.actor),
        "types": list(row.types),
        "target": row.target,
        "expires_at": row.expires_at.isoformat(),
        "reason": PII("note", row.reason),
    }


def view(row: ScopedException, source_name: str, now: datetime) -> dict[str, Any]:
    return {
        "id": row.id,
        "source": source_name,
        "actor": row.actor,
        "types": list(row.types),
        "target": row.target,
        "reason": row.reason,
        "created_at": row.created_at.isoformat(),
        "renewed_at": row.renewed_at.isoformat() if row.renewed_at else None,
        "expires_at": row.expires_at.isoformat(),
        "expiring_soon": row.expires_at - now <= WARN_BEFORE,
        "matches": row.match_count,
        "last_matched_at": row.last_matched_at.isoformat() if row.last_matched_at else None,
    }
