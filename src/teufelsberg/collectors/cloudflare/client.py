# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Cloudflare GraphQL Analytics API client, read-only.

Calls, and nothing else (a test pins them): ``POST
https://api.cloudflare.com/client/v4/graphql`` with an API token that holds *Zone →
Analytics → Read* on one zone, for two queries:

- the zone's limits for the ``firewallEventsAdaptive`` dataset (``settings``: the
  longest window one query may cover, the largest page, how old data may be);
- the security events of a time window, oldest first, one page at a time.

Errors become :class:`CloudflareError` with a snake_case code, a message that says what
to fix and the HTTP status when there was one. Cloudflare's own error text is
third-party input and never part of either; the token never is. Redirects are not
followed, so the token is never sent elsewhere.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import httpx2 as httpx

ENDPOINT = "https://api.cloudflare.com/client/v4/graphql"
TIMEOUT_S = 30.0
MAX_BODY_BYTES = 20 * 1024 * 1024
FIELDS = (
    "action",
    "source",
    "ruleId",
    "description",
    "clientIP",
    "clientRequestHTTPHost",
    "clientRequestPath",
    "datetime",
    "rayName",
)

SETTINGS_QUERY = """
query Limits($zoneTag: string) {
  viewer {
    zones(filter: {zoneTag: $zoneTag}) {
      settings { firewallEventsAdaptive { enabled maxDuration maxPageSize notOlderThan } }
    }
  }
}
"""

EVENTS_QUERY = """
query Events($zoneTag: string, $start: Time, $end: Time, $limit: uint64) {
  viewer {
    zones(filter: {zoneTag: $zoneTag}) {
      firewallEventsAdaptive(
        filter: {datetime_geq: $start, datetime_lt: $end}
        limit: $limit
        orderBy: [datetime_ASC]
      ) { %s }
    }
  }
}
"""


class CloudflareError(Exception):
    def __init__(self, code: str, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.status = status
        self.retry_after_s: float | None = None


@dataclass(frozen=True)
class Limits:
    """What one query may ask for on this zone (defaults: Cloudflare's Free plan)."""

    enabled: bool = True
    max_duration_s: int = 24 * 3600
    max_page: int = 10_000
    not_older_than_s: int = 31 * 24 * 3600


FORBIDDEN = (
    "the token cannot read this zone's security events: give it the permission Zone, "
    "Analytics, Read on this zone"
)


def _iso(when: datetime) -> str:
    return when.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _int(value: Any, default: int) -> int:
    return (
        value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else default
    )


class CloudflareClient:
    def __init__(
        self, token: str, zone_id: str, transport: httpx.AsyncBaseTransport | None = None
    ) -> None:
        self._token = token
        self.zone_id = zone_id
        self._transport = transport
        self.fields: tuple[str, ...] = FIELDS

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            transport=self._transport, timeout=TIMEOUT_S, follow_redirects=False
        )

    async def _query(self, query: str, variables: dict[str, Any]) -> dict[str, Any]:
        async with self._client() as client:
            resp = await client.post(
                ENDPOINT,
                json={"query": query, "variables": variables},
                headers={"Authorization": f"Bearer {self._token}"},
            )
        status = resp.status_code
        if status in (401, 403):
            raise CloudflareError("cloudflare_forbidden", FORBIDDEN, status)
        if status == 429:
            err = CloudflareError(
                "rate_limited", "Cloudflare asks to slow down; reading again later", status
            )
            try:
                err.retry_after_s = float(resp.headers.get("Retry-After", ""))
            except ValueError:
                err.retry_after_s = None
            raise err
        if status != 200:
            raise CloudflareError(
                "cloudflare_api_error", f"Cloudflare answered HTTP {status}", status
            )
        if len(resp.content) > MAX_BODY_BYTES:
            raise CloudflareError("cloudflare_too_large", "an answer larger than 20 MB", status)
        try:
            body = resp.json()
        except ValueError as exc:
            raise CloudflareError(
                "cloudflare_bad_response", "Cloudflare's answer is not JSON", status
            ) from exc
        if not isinstance(body, dict):
            raise CloudflareError("cloudflare_bad_response", "an unexpected answer", status)
        errors = body.get("errors")
        if isinstance(errors, list) and errors:
            raise self._graphql_error(errors)
        zones = (((body.get("data") or {}).get("viewer") or {}).get("zones")) or []
        if not isinstance(zones, list) or not zones or not isinstance(zones[0], dict):
            raise CloudflareError(
                "cloudflare_zone_not_found",
                "no zone with this zone ID, or the token is not allowed to see it",
            )
        zone: dict[str, Any] = zones[0]
        return zone

    def _graphql_error(self, errors: list[Any]) -> CloudflareError:
        """Cloudflare's words decide the code; they never reach the message."""
        text = " ".join(
            str(e.get("message") or "") + " " + str((e.get("extensions") or {}).get("code") or "")
            for e in errors
            if isinstance(e, dict)
        ).lower()
        if "authz" in text or "not authorized" in text or "permission" in text:
            return CloudflareError("cloudflare_forbidden", FORBIDDEN)
        if "older than" in text:
            return CloudflareError(
                "cloudflare_too_old", "the window starts before the data Cloudflare keeps"
            )
        if "unknown field" in text or "cannot query field" in text:
            return CloudflareError(
                "cloudflare_unknown_field", "Cloudflare no longer offers a field this reads"
            )
        if "limit" in text and ("rate" in text or "quota" in text):
            return CloudflareError("rate_limited", "Cloudflare asks to slow down")
        return CloudflareError("cloudflare_query_error", "Cloudflare refused the query")

    async def limits(self) -> Limits:
        zone = await self._query(SETTINGS_QUERY, {"zoneTag": self.zone_id})
        node = (zone.get("settings") or {}).get("firewallEventsAdaptive")
        if not isinstance(node, dict):
            return Limits()
        base = Limits()
        return Limits(
            enabled=node.get("enabled") is not False,
            max_duration_s=_int(node.get("maxDuration"), base.max_duration_s),
            max_page=_int(node.get("maxPageSize"), base.max_page),
            not_older_than_s=_int(node.get("notOlderThan"), base.not_older_than_s),
        )

    async def events(self, start: datetime, end: datetime, limit: int) -> list[dict[str, Any]]:
        """Security events in [start, end), oldest first, at most ``limit``."""
        variables = {
            "zoneTag": self.zone_id,
            "start": _iso(start),
            "end": _iso(end),
            "limit": limit,
        }
        try:
            zone = await self._query(EVENTS_QUERY % " ".join(self.fields), variables)
        except CloudflareError as exc:
            # the rule's description is optional: read on without it rather than stop
            if exc.code != "cloudflare_unknown_field" or "description" not in self.fields:
                raise
            self.fields = tuple(f for f in self.fields if f != "description")
            zone = await self._query(EVENTS_QUERY % " ".join(self.fields), variables)
        rows = zone.get("firewallEventsAdaptive")
        return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []
