# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Office 365 Management Activity API client, read-only (ADR 0039).

Calls, and nothing else (a test pins them):
- ``POST login.microsoftonline.com/{tenant}/oauth2/v2.0/token``: client credentials,
  scope ``https://manage.office.com/.default``, with a client secret or a certificate
  (a signed client assertion, RS256);
- ``GET  .../subscriptions/list`` and ``POST .../subscriptions/start``: the feed's own
  subscription, which changes nothing in the tenant (ADR 0039 point 5);
- ``GET  .../subscriptions/content`` with ``NextPageUri`` paging, and ``GET`` of each
  content URI.

Errors become :class:`M365Error` with a snake_case code and a message that says what to
fix; the secret and the token are never part of either.
"""

from __future__ import annotations

import base64
import json
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import httpx2 as httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

LOGIN = "https://login.microsoftonline.com"
MANAGE = "https://manage.office.com"
SCOPE = "https://manage.office.com/.default"
TIMEOUT_S = 30.0
MAX_PAGES = 100
MAX_BLOB_BYTES = 50 * 1024 * 1024
TOKEN_MARGIN_S = 300

# AADSTS codes from the token endpoint → (code, what to fix). Messages name no secret.
TOKEN_ERRORS: dict[str, tuple[str, str]] = {
    "AADSTS90002": ("m365_tenant_not_found", "the tenant id is wrong"),
    "AADSTS700016": (
        "m365_app_not_found",
        "the application id is not registered in this tenant",
    ),
    "AADSTS7000215": ("m365_bad_secret", "the client secret is wrong"),
    "AADSTS7000222": ("m365_secret_expired", "the client secret has expired: create a new one"),
    "AADSTS700027": (
        "m365_bad_certificate",
        "the certificate is not the one uploaded to the application, or has expired",
    ),
    "AADSTS700024": ("m365_clock_skew", "this machine's clock is wrong: check NTP"),
}
# Management API codes → (code, what to fix).
API_ERRORS: dict[str, tuple[str, str]] = {
    "AF10001": (
        "m365_missing_permission",
        "the application lacks ActivityFeed.Read, or admin consent was not granted",
    ),
    "AF20010": ("m365_tenant_mismatch", "the tenant id does not match the application's"),
    "AF20022": ("m365_no_subscription", "no subscription for this content type"),
    "AF20023": (
        "m365_subscription_disabled",
        "an administrator disabled the subscription; it is started again",
    ),
    "AF20051": ("m365_content_expired", "content older than 7 days cannot be read"),
    "AF429": ("m365_throttled", "Microsoft is throttling requests; retrying later"),
}


class M365Error(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class Content:
    content_type: str
    content_id: str
    uri: str
    created: datetime


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def client_assertion(pem: bytes, client_id: str, token_url: str, now: float) -> str:
    """A signed JWT for the client-credentials flow, from a PEM with key and certificate."""
    try:
        key = serialization.load_pem_private_key(pem, password=None)
        cert = x509.load_pem_x509_certificate(pem)
    except ValueError as exc:
        raise M365Error(
            "m365_bad_certificate_file",
            "the certificate file must hold the private key and the certificate (PEM, "
            "no passphrase)",
        ) from exc
    if not isinstance(key, rsa.RSAPrivateKey):
        raise M365Error("m365_bad_certificate_file", "the private key must be RSA")
    thumb = cert.fingerprint(hashes.SHA256())
    header = {"alg": "RS256", "typ": "JWT", "x5t#S256": _b64url(thumb)}
    claims = {
        "aud": token_url,
        "iss": client_id,
        "sub": client_id,
        "jti": str(uuid.uuid4()),
        "nbf": int(now) - 60,
        "iat": int(now),
        "exp": int(now) + 600,
    }
    signing_input = (
        _b64url(json.dumps(header, separators=(",", ":")).encode())
        + "."
        + _b64url(json.dumps(claims, separators=(",", ":")).encode())
    )
    signature = key.sign(signing_input.encode(), padding.PKCS1v15(), hashes.SHA256())
    return signing_input + "." + _b64url(signature)


def _parse_time(value: str) -> datetime:
    text = value.rstrip("Z")
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(text[:26], fmt).replace(tzinfo=UTC)
        except ValueError:
            continue
    raise M365Error("m365_bad_response", "Microsoft returned a time this collector cannot read")


def _fmt(when: datetime) -> str:
    return when.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S")


class ManagementClient:
    def __init__(
        self,
        tenant_id: str,
        client_id: str,
        *,
        secret: str | None = None,
        certificate_pem: bytes | None = None,
        publisher_id: str | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.tenant_id = tenant_id
        self.client_id = client_id
        self._secret = secret
        self._pem = certificate_pem
        self._publisher = publisher_id or tenant_id
        self._transport = transport
        self._clock = clock
        self._token: str | None = None
        self._token_until = 0.0
        self.root = f"{MANAGE}/api/v1.0/{tenant_id}/activity/feed"

    # --- token -------------------------------------------------------------------------

    async def _token_value(self, client: httpx.AsyncClient) -> str:
        now = self._clock()
        if self._token and now < self._token_until:
            return self._token
        url = f"{LOGIN}/{self.tenant_id}/oauth2/v2.0/token"
        form = {"client_id": self.client_id, "scope": SCOPE, "grant_type": "client_credentials"}
        if self._pem is not None:
            form["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
            form["client_assertion"] = client_assertion(self._pem, self.client_id, url, now)
        elif self._secret is not None:
            form["client_secret"] = self._secret
        else:
            raise M365Error("m365_no_credential", "set certificate_file or client_secret_file")
        resp = await client.post(url, data=form)
        body = _json(resp)
        if resp.status_code != 200 or "access_token" not in body:
            text = str(body.get("error_description") or body.get("error") or "")
            for prefix, (code, hint) in TOKEN_ERRORS.items():
                if text.startswith(prefix):
                    raise M365Error(code, f"sign-in to Microsoft refused: {hint} ({prefix})")
            raise M365Error(
                "m365_token_refused",
                f"sign-in to Microsoft refused (HTTP {resp.status_code})",
            )
        self._token = str(body["access_token"])
        self._token_until = now + float(body.get("expires_in", 3600)) - TOKEN_MARGIN_S
        return self._token

    # --- API ---------------------------------------------------------------------------

    async def _call(
        self, client: httpx.AsyncClient, method: str, url: str, **params: str
    ) -> httpx.Response:
        token = await self._token_value(client)
        # Merge, never replace: a next-page address already carries its own query.
        target = httpx.URL(url).copy_merge_params(
            {**params, "PublisherIdentifier": self._publisher}
        )
        resp = await client.request(method, target, headers={"Authorization": f"Bearer {token}"})
        if resp.status_code >= 400:
            code = str(_json(resp).get("error", {}).get("code", ""))
            known = API_ERRORS.get(code)
            if known:
                raise M365Error(known[0], f"Microsoft 365: {known[1]} ({code})")
            if resp.status_code == 401:
                raise M365Error("m365_unauthorized", "Microsoft 365 refused the token (HTTP 401)")
            raise M365Error("m365_api_error", f"Microsoft 365 answered HTTP {resp.status_code}")
        return resp

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=self._transport, timeout=TIMEOUT_S)

    async def ensure_subscriptions(self, content_types: tuple[str, ...]) -> list[str]:
        """Start the subscriptions that are missing or disabled; the ones started."""
        async with self._client() as client:
            resp = await self._call(client, "GET", f"{self.root}/subscriptions/list")
            data = resp.json()
            enabled = {
                s.get("contentType")
                for s in data
                if isinstance(s, dict) and str(s.get("status", "")).lower() == "enabled"
            }
            started = []
            for ct in content_types:
                if ct not in enabled:
                    await self._call(
                        client, "POST", f"{self.root}/subscriptions/start", contentType=ct
                    )
                    started.append(ct)
            return started

    async def list_content(
        self, content_type: str, start: datetime, end: datetime
    ) -> list[Content]:
        """Content blobs created in [start, end), at most 24 hours (API limit)."""
        out: list[Content] = []
        async with self._client() as client:
            resp = await self._call(
                client,
                "GET",
                f"{self.root}/subscriptions/content",
                contentType=content_type,
                startTime=_fmt(start),
                endTime=_fmt(end),
            )
            for _ in range(MAX_PAGES):
                for item in resp.json():
                    if isinstance(item, dict) and item.get("contentUri"):
                        out.append(
                            Content(
                                content_type,
                                str(item.get("contentId", ""))[:200],
                                str(item["contentUri"]),
                                _parse_time(str(item.get("contentCreated", ""))),
                            )
                        )
                next_page = resp.headers.get("NextPageUri")
                if not next_page:
                    break
                if not next_page.startswith(f"{MANAGE}/"):
                    raise M365Error("m365_bad_response", "Microsoft sent a next page elsewhere")
                resp = await self._call(client, "GET", next_page)
        return out

    async def fetch(self, content: Content) -> list[dict[str, Any]]:
        if not content.uri.startswith(f"{MANAGE}/"):
            raise M365Error("m365_bad_response", "a content address outside manage.office.com")
        async with self._client() as client:
            resp = await self._call(client, "GET", content.uri)
        if len(resp.content) > MAX_BLOB_BYTES:
            raise M365Error("m365_blob_too_large", "an audit content blob larger than 50 MB")
        data = resp.json()
        return [r for r in data if isinstance(r, dict)] if isinstance(data, list) else []


def _json(resp: httpx.Response) -> dict[str, Any]:
    try:
        data = resp.json()
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}
