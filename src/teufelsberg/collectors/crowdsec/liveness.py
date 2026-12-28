# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Read-only LAPI liveness probe with a bouncer API key.

Bouncer keys can only read decisions. The probe looks up one documentation IP
(RFC 5737), which is cheap; it never calls ``/v1/decisions/stream``, whose
first response can carry hundreds of thousands of community decisions. This
class exposes exactly one call; a test pins its method, path and parameters.
"""

from __future__ import annotations

import httpx2

LIVENESS_PROBE_IP = "192.0.2.1"
TIMEOUT_S = 10.0


class LapiLivenessClient:
    def __init__(
        self,
        lapi_url: str,
        bouncer_key: str,
        *,
        transport: httpx2.AsyncBaseTransport | None = None,
    ) -> None:
        self._url = lapi_url.rstrip("/") + "/v1/decisions"
        self._key = bouncer_key
        self._transport = transport

    async def check(self) -> bool:
        """True if the LAPI answered the lookup with HTTP 200."""
        try:
            async with httpx2.AsyncClient(transport=self._transport, timeout=TIMEOUT_S) as client:
                resp = await client.get(
                    self._url, params={"ip": LIVENESS_PROBE_IP}, headers={"X-Api-Key": self._key}
                )
        except httpx2.HTTPError:
            return False
        return resp.status_code == 200
