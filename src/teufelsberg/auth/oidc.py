# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""A small OpenID Connect client (ADR 0063): authorization code flow with PKCE, from the
provider's discovery document, and the ID token verified here with ``cryptography``.

- Only the asymmetric algorithms providers use are accepted (RS256, PS256, ES256); never
  ``none`` or a shared-secret HS* signature.
- Issuer, audience (and ``azp`` with several audiences), expiry, issue time and nonce
  are checked; a minute of clock skew is allowed.
- Every answer from the provider is attacker-influenced input: size-capped, parsed as
  JSON, checked field by field. Redirects are never followed, the secret never leaves
  for another host than the token endpoint the provider's own issuer published.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote, urlencode, urlsplit

import httpx2 as httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

ALGORITHMS = ("RS256", "PS256", "ES256")
SKEW_SECONDS = 60
MAX_BODY = 512 * 1024
CACHE_SECONDS = 3600
TIMEOUT = 10.0


class OidcError(ValueError):
    """Sign-in with the provider failed; ``code`` is a snake_case reason for the audit."""

    def __init__(self, code: str, message: str = "") -> None:
        super().__init__(message or code)
        self.code = code


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def unb64url(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def pkce_pair() -> tuple[str, str]:
    """The code verifier, kept by us, and its S256 challenge, sent to the provider."""
    verifier = secrets.token_urlsafe(48)
    return verifier, b64url(hashlib.sha256(verifier.encode("ascii")).digest())


@dataclass
class Provider:
    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    jwks_uri: str
    auth_methods: list[str] = field(default_factory=list)


def _https(url: object, what: str) -> str:
    if not isinstance(url, str) or urlsplit(url).scheme != "https" or len(url) > 2000:
        raise OidcError("bad_discovery", f"the provider's {what} is not an https URL")
    return url


async def _get_json(client: httpx.AsyncClient, url: str, what: str) -> dict[str, Any]:
    try:
        resp = await client.get(url)
    except httpx.HTTPError:
        raise OidcError("provider_unreachable", f"could not reach the provider's {what}") from None
    if resp.status_code != 200 or len(resp.content) > MAX_BODY:
        raise OidcError("provider_error", f"the provider's {what} answered {resp.status_code}")
    try:
        data = json.loads(resp.content)
    except ValueError:
        raise OidcError("provider_error", f"the provider's {what} is not JSON") from None
    if not isinstance(data, dict):
        raise OidcError("provider_error", f"the provider's {what} is not a JSON object")
    return data


class Client:
    """One provider's client: discovery and keys cached for an hour."""

    def __init__(
        self,
        issuer: str,
        client_id: str,
        client_secret: str | None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.issuer = issuer.rstrip("/")
        self.client_id = client_id
        self._secret = client_secret
        self._transport = transport
        self._provider: tuple[float, Provider] | None = None
        self._keys: tuple[float, dict[str, dict[str, Any]]] | None = None

    def _http(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            timeout=TIMEOUT,
            follow_redirects=False,
            transport=self._transport,
            headers={"Accept": "application/json", "User-Agent": "seetact"},
        )

    async def provider(self) -> Provider:
        if self._provider and time.monotonic() - self._provider[0] < CACHE_SECONDS:
            return self._provider[1]
        async with self._http() as client:
            doc = await _get_json(
                client, f"{self.issuer}/.well-known/openid-configuration", "discovery document"
            )
        if str(doc.get("issuer", "")).rstrip("/") != self.issuer:
            raise OidcError("bad_discovery", "the discovery document names another issuer")
        methods = doc.get("token_endpoint_auth_methods_supported")
        found = Provider(
            issuer=str(doc["issuer"]),
            authorization_endpoint=_https(doc.get("authorization_endpoint"), "sign-in page"),
            token_endpoint=_https(doc.get("token_endpoint"), "token endpoint"),
            jwks_uri=_https(doc.get("jwks_uri"), "key set"),
            auth_methods=[str(m) for m in methods] if isinstance(methods, list) else [],
        )
        self._provider = (time.monotonic(), found)
        return found

    async def authorization_url(
        self, redirect_uri: str, scopes: str, state: str, nonce: str, challenge: str
    ) -> str:
        p = await self.provider()
        query = urlencode(
            {
                "response_type": "code",
                "client_id": self.client_id,
                "redirect_uri": redirect_uri,
                "scope": scopes,
                "state": state,
                "nonce": nonce,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            }
        )
        sep = "&" if "?" in p.authorization_endpoint else "?"
        return f"{p.authorization_endpoint}{sep}{query}"

    async def exchange(self, code: str, redirect_uri: str, verifier: str) -> str:
        """The authorization code for an ID token (the raw JWT)."""
        p = await self.provider()
        form = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "code_verifier": verifier,
            "client_id": self.client_id,
        }
        headers: dict[str, str] = {}
        if self._secret:
            if "client_secret_basic" in p.auth_methods or not p.auth_methods:
                pair = f"{quote(self.client_id, safe='')}:{quote(self._secret, safe='')}"
                headers["Authorization"] = "Basic " + base64.b64encode(pair.encode()).decode()
            else:
                form["client_secret"] = self._secret
        async with self._http() as client:
            try:
                resp = await client.post(p.token_endpoint, data=form, headers=headers)
            except httpx.HTTPError:
                raise OidcError("provider_unreachable", "could not reach the provider") from None
        if resp.status_code != 200 or len(resp.content) > MAX_BODY:
            raise OidcError("token_refused", f"the provider refused the code ({resp.status_code})")
        try:
            data = json.loads(resp.content)
        except ValueError:
            raise OidcError("provider_error", "the token answer is not JSON") from None
        token = data.get("id_token") if isinstance(data, dict) else None
        if not isinstance(token, str) or len(token) > 64 * 1024:
            raise OidcError("no_id_token", "the provider sent no ID token")
        return token

    async def _key(self, kid: str | None, alg: str) -> dict[str, Any]:
        for attempt in range(2):
            if attempt or not self._keys or time.monotonic() - self._keys[0] > CACHE_SECONDS:
                p = await self.provider()
                async with self._http() as client:
                    doc = await _get_json(client, p.jwks_uri, "key set")
                keys = doc.get("keys")
                if not isinstance(keys, list):
                    raise OidcError("provider_error", "the provider's key set has no keys")
                by_kid = {str(k.get("kid", "")): k for k in keys if isinstance(k, dict)}
                self._keys = (time.monotonic(), by_kid)
            known = self._keys[1]
            if kid is not None and kid in known:
                return known[kid]
            if kid is None:
                usable = [k for k in known.values() if k.get("alg") in (None, alg)]
                if len(usable) == 1:
                    return usable[0]
        raise OidcError(
            "unknown_key", "the ID token was signed with a key the provider does not list"
        )

    async def verify(self, token: str, nonce: str, now: float | None = None) -> dict[str, Any]:
        """The ID token's claims, once its signature and claims are right."""
        parts = token.split(".")
        if len(parts) != 3:
            raise OidcError("bad_token", "the ID token is not a signed JWT")
        try:
            header = json.loads(unb64url(parts[0]))
            claims = json.loads(unb64url(parts[1]))
            signature = unb64url(parts[2])
        except ValueError:
            raise OidcError("bad_token", "the ID token cannot be read") from None
        if not isinstance(header, dict) or not isinstance(claims, dict):
            raise OidcError("bad_token", "the ID token cannot be read")
        alg = header.get("alg")
        if alg not in ALGORITHMS:
            raise OidcError("bad_algorithm", f"the ID token uses {alg!r}, which is not accepted")
        kid = header.get("kid")
        jwk = await self._key(str(kid) if kid is not None else None, str(alg))
        _check_signature(jwk, str(alg), f"{parts[0]}.{parts[1]}".encode("ascii"), signature)
        _check_claims(claims, self.issuer, self.client_id, nonce, now)
        return claims


def _int(jwk: dict[str, Any], name: str) -> int:
    value = jwk.get(name)
    if not isinstance(value, str):
        raise OidcError("bad_key", f"the provider's key has no {name}")
    return int.from_bytes(unb64url(value), "big")


def _check_signature(jwk: dict[str, Any], alg: str, signed: bytes, signature: bytes) -> None:
    try:
        if alg in ("RS256", "PS256"):
            if jwk.get("kty") != "RSA":
                raise OidcError("bad_key", "the key does not fit the algorithm")
            public = rsa.RSAPublicNumbers(_int(jwk, "e"), _int(jwk, "n")).public_key()
            if public.key_size < 2048:
                raise OidcError("bad_key", "the provider's RSA key is too short")
            pad: padding.AsymmetricPadding = (
                padding.PKCS1v15()
                if alg == "RS256"
                else padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
            )
            public.verify(signature, signed, pad, hashes.SHA256())
        else:  # ES256
            if jwk.get("kty") != "EC" or jwk.get("crv") != "P-256" or len(signature) != 64:
                raise OidcError("bad_key", "the key does not fit the algorithm")
            point = ec.EllipticCurvePublicNumbers(_int(jwk, "x"), _int(jwk, "y"), ec.SECP256R1())
            der = encode_dss_signature(
                int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
            )
            point.public_key().verify(der, signed, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        raise OidcError("bad_signature", "the ID token's signature is not right") from None
    except ValueError:
        raise OidcError("bad_key", "the provider's key cannot be used") from None


def _check_claims(
    claims: dict[str, Any], issuer: str, client_id: str, nonce: str, now: float | None
) -> None:
    at = time.time() if now is None else now
    if str(claims.get("iss", "")).rstrip("/") != issuer:
        raise OidcError("wrong_issuer", "the ID token comes from another issuer")
    aud = claims.get("aud")
    audiences = aud if isinstance(aud, list) else [aud]
    if client_id not in audiences:
        raise OidcError("wrong_audience", "the ID token is for another client")
    if len(audiences) > 1 and claims.get("azp") != client_id:
        raise OidcError("wrong_audience", "the ID token is for another client")
    exp, iat = claims.get("exp"), claims.get("iat")
    if not isinstance(exp, int | float) or exp < at - SKEW_SECONDS:
        raise OidcError("expired", "the ID token has expired")
    if isinstance(iat, int | float) and iat > at + SKEW_SECONDS:
        raise OidcError("not_yet_valid", "the ID token is issued in the future")
    if not isinstance(claims.get("nonce"), str) or not secrets.compare_digest(
        str(claims["nonce"]), nonce
    ):
        raise OidcError("wrong_nonce", "the ID token does not answer this sign-in")
    sub = claims.get("sub")
    if not isinstance(sub, str) or not sub or len(sub) > 255:
        raise OidcError("no_subject", "the ID token names no person")
