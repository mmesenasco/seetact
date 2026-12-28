# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Whether CrowdSec has an active ban on an address, asked to the Local API with the
bouncer key of the liveness probe: it can only read decisions (ADR 0006).

One address at a time, never the stream. What comes back is reduced to the end of the
ban, its scenario and where it came from; a decision of another type (a captcha) is not a
ban, and a simulated one bans nobody.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

import httpx2

TIMEOUT_S = 5.0
MAX_ANSWER = 256 * 1024
DURATION = re.compile(r"^(?:(\d{1,7})h)?(?:(\d{1,7})m)?(?:(\d{1,7})(?:\.\d+)?s)?$")
SCENARIO = re.compile(r"^[A-Za-z0-9_.:/ -]{1,100}$")
ORIGINS = {
    "capi": "community",
    "lists": "list",
    "crowdsec": "own",  # a scenario of this CrowdSec
    "cscli": "person",
    "cscli-import": "person",
    "console": "console",
}


class LookupFailed(Exception):
    """The Local API did not say: never read as "no ban"."""


@dataclass(frozen=True)
class Ban:
    until: datetime
    scenario: str | None
    origin: str | None  # a value of ORIGINS, or None


def duration(text: Any) -> timedelta | None:
    """CrowdSec's ``165h59m12.3s``; None when it is not one, or is over."""
    found = DURATION.match(text) if isinstance(text, str) and text else None
    if found is None:
        return None
    h, m, s = (int(x or 0) for x in found.groups())
    left = timedelta(hours=h, minutes=m, seconds=s)
    return left if left > timedelta(0) else None


def longest(decisions: Any, now: datetime) -> Ban | None:
    """The active ban that ends last, among what the Local API answered."""
    if decisions is None:  # its answer when there is none
        return None
    if not isinstance(decisions, list):
        raise LookupFailed("not a list of decisions")
    best: Ban | None = None
    for d in decisions[:1000]:
        if not isinstance(d, Mapping) or str(d.get("type") or "").lower() != "ban":
            continue
        left = duration(d.get("duration"))
        if left is None or d.get("simulated") is True:
            continue
        if best is None or now + left > best.until:
            scenario = d.get("scenario")
            best = Ban(
                until=now + left,
                scenario=scenario
                if isinstance(scenario, str) and SCENARIO.match(scenario)
                else None,
                origin=ORIGINS.get(str(d.get("origin") or "").lower()),
            )
    return best


async def active_ban(
    lapi_url: str,
    bouncer_key: str,
    address: str,
    now: datetime,
    *,
    transport: httpx2.AsyncBaseTransport | None = None,
) -> Ban | None:
    """The ban in force on ``address`` or on a range that holds it."""
    try:
        async with (
            httpx2.AsyncClient(
                transport=transport, timeout=TIMEOUT_S, follow_redirects=False
            ) as client,
            client.stream(
                "GET",
                lapi_url.rstrip("/") + "/v1/decisions",
                params={"ip": address},
                headers={"X-Api-Key": bouncer_key},
            ) as resp,
        ):
            if resp.status_code != 200:
                raise LookupFailed(f"HTTP {resp.status_code}")
            body = b""
            async for chunk in resp.aiter_bytes():
                body += chunk
                if len(body) > MAX_ANSWER:
                    raise LookupFailed("the answer is too large")
        return longest(json.loads(body), now)
    except (httpx2.HTTPError, ValueError) as exc:
        raise LookupFailed(type(exc).__name__) from exc
