# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The short form of an alert (ADR 0065), for narrow channels: SMS, radio, a pager.

At most 180 bytes of printable ASCII, for example
``SEETACT CRIT signal seetact.decoy.used north 18:42Z id=7f3a``. It carries seetact's
own words only: the kind, a signal type, site names, a time and an id. Never an
address or a person's name: a radio channel can be heard by others.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any

MAX_BYTES = 180
SEVERITY = {"critical": "CRIT", "alarm": "ALARM", "warning": "WARN", "info": "INFO"}
_UNSAFE = re.compile(r"[^A-Za-z0-9._:+-]+")


def _word(value: Any, limit: int = 40) -> str:
    return _UNSAFE.sub("", str(value))[:limit]


def short(payload: dict[str, Any], delivery_id: str) -> str:
    details = payload.get("details") or {}
    if payload.get("kind") == "beacon" and isinstance(details.get("beacon"), str):
        return str(details["beacon"])[:MAX_BYTES]  # already short and signed: the same everywhere
    parts = [
        "SEETACT",
        SEVERITY.get(str(payload.get("severity")), "INFO"),
        _word(payload.get("kind")),
    ]
    if details.get("signal"):
        parts.append(_word(details["signal"], 60))
    sites = [_word(s, 20) for s in details.get("sites") or [] if _word(s, 20)]
    if sites:
        parts.append(",".join(sites[:3]) + (f"+{len(sites) - 3}" if len(sites) > 3 else ""))
    if details.get("chain"):
        parts.append(_word(details["chain"], 20))
    if details.get("decoy"):
        parts.append(_word(details["decoy"], 20))
    if details.get("channel"):
        parts.append(_word(details["channel"], 20))
    if details.get("held"):
        parts.append(f"+{int(details['held'])}more")
    try:
        at = datetime.fromisoformat(str(payload.get("at")))
        parts.append(f"{at:%H:%M}Z")
    except ValueError:
        pass
    parts.append(f"id={_word(delivery_id, 8)[:4]}")
    text = " ".join(p for p in parts if p)
    return text.encode("ascii", "ignore")[:MAX_BYTES].decode("ascii")
