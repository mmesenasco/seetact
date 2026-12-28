# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Fetching for core feeds: https only, size-capped, failures as snake_case codes."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import os
import secrets
import ssl
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import urlparse

import httpx2 as httpx
from cryptography import x509
from cryptography.hazmat.primitives.serialization import (
    BestAvailableEncryption,
    Encoding,
    PrivateFormat,
    PublicFormat,
    load_pem_private_key,
)

# The longest wait a provider's Retry-After can ask for; beyond it seetact tries anyway.
MAX_RETRY_AFTER_S = 24 * 3600
MAX_CA_BYTES = 64 * 1024  # a few certificates in PEM
MAX_CA_CERTS = 8


class FeedError(Exception):
    """``code`` (snake_case) is what enters the evidence; the message is for operators."""

    def __init__(
        self,
        message: str,
        *,
        code: str,
        status: int | None = None,
        retry_after_s: float | None = None,
        moved_to: str | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.status = status  # the HTTP status, when the provider answered with an error
        # how long the provider asked to wait (Retry-After on 429 or 503), capped
        self.retry_after_s = retry_after_s
        # the host a redirect led to, when it is another one: a host name, never a path
        self.moved_to = moved_to


def ca_certificates(pem: str) -> list[x509.Certificate]:
    """The certificates of a PEM text a person gave for a server with its own authority,
    checked: at least one, at most ``MAX_CA_CERTS``."""
    data = pem.strip().encode()
    if not data or len(data) > MAX_CA_BYTES:
        raise FeedError("the certificate authority is empty or too large", code="ca_unreadable")
    try:
        found = x509.load_pem_x509_certificates(data)
    except ValueError as exc:
        raise FeedError("the certificate authority is not PEM", code="ca_unreadable") from exc
    if not 1 <= len(found) <= MAX_CA_CERTS:
        raise FeedError("too many certificates", code="ca_unreadable")
    return found


def ca_facts(pem: str) -> list[dict[str, str]]:
    """What the source page may show of each certificate: its SHA-256 fingerprint and
    when it expires. Never its names: they may hold an address."""
    return [
        {
            "sha256": hashlib.sha256(c.public_bytes(Encoding.DER)).hexdigest(),
            "expires": c.not_valid_after_utc.date().isoformat(),
        }
        for c in ca_certificates(pem)
    ]


@dataclass(frozen=True)
class ClientIdentity:
    """A client certificate (with its chain) and its private key, checked: the key is the
    certificate's, and the certificate has not expired."""

    chain: list[x509.Certificate]
    key: Any  # a cryptography private key

    @property
    def leaf(self) -> x509.Certificate:
        return self.chain[0]

    def facts(self) -> dict[str, str]:
        """What the source page shows: subject, issuer, fingerprint and expiry. Names are
        the certificate's own (an organisation, a service), cut short, with any address
        taken out: the state never holds one."""
        return certificate_facts(self.leaf)


def certificate_facts(cert: x509.Certificate) -> dict[str, str]:
    return {
        "subject": _name(cert.subject),
        "issuer": _name(cert.issuer),
        "sha256": hashlib.sha256(cert.public_bytes(Encoding.DER)).hexdigest(),
        "expires": cert.not_valid_after_utc.date().isoformat(),
    }


def _name(name: x509.Name) -> str:
    """A certificate name for display: its common name, or the whole name, short."""
    from teufelsberg.plugins.api import redact_ips

    common = name.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    text = str(common[0].value) if common else name.rfc4514_string()
    return redact_ips("".join(c for c in text if c.isprintable()))[:120]


def client_identity(
    certificate_pem: str, key_pem: str, password: str | None, now: datetime | None = None
) -> ClientIdentity:
    """The client certificate a person gave, checked; FeedError with a snake_case code."""
    data = certificate_pem.strip().encode()
    try:
        chain = x509.load_pem_x509_certificates(data) if 0 < len(data) <= MAX_CA_BYTES else []
    except ValueError:
        chain = []
    if not 1 <= len(chain) <= MAX_CA_CERTS:
        raise FeedError("the client certificate is not PEM", code="client_certificate_unreadable")
    try:
        key = load_pem_private_key(
            key_pem.strip().encode()[:MAX_CA_BYTES], password.encode() if password else None
        )
    except (ValueError, TypeError) as exc:
        raise FeedError(
            "the client key cannot be read (or its password is wrong)",
            code="client_key_unreadable",
        ) from exc
    public = getattr(key, "public_key", None)
    if public is None or public().public_bytes(
        Encoding.DER, PublicFormat.SubjectPublicKeyInfo
    ) != chain[0].public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo):
        raise FeedError("the key is not the certificate's", code="client_key_mismatch")
    if chain[0].not_valid_after_utc <= (now or datetime.now(UTC)):
        raise FeedError("the client certificate has expired", code="client_certificate_expired")
    return ClientIdentity(chain, key)


def _load_client(context: ssl.SSLContext, client: ClientIdentity) -> None:
    """``load_cert_chain`` reads files only: the key goes to a private temporary file,
    encrypted with a password made for the occasion, and the files are removed at once."""
    password = secrets.token_urlsafe(32)
    with tempfile.TemporaryDirectory(prefix="seetact-tls-") as folder:
        os.chmod(folder, 0o700)
        cert_file, key_file = os.path.join(folder, "c.pem"), os.path.join(folder, "k.pem")
        with open(cert_file, "wb") as out:
            out.write(b"".join(c.public_bytes(Encoding.PEM) for c in client.chain))
        fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as out:
            out.write(
                client.key.private_bytes(
                    Encoding.PEM, PrivateFormat.PKCS8, BestAvailableEncryption(password.encode())
                )
            )
        try:
            context.load_cert_chain(cert_file, key_file, password=password)
        finally:
            for path in (cert_file, key_file):
                with contextlib.suppress(OSError):
                    os.remove(path)


def tls_context(pem: str | None, client: ClientIdentity | None = None) -> ssl.SSLContext | bool:
    """How a feed checks the server: the public authorities, and with ``pem`` also the
    authority a person gave; with ``client``, the certificate it shows the server. Never
    without a check: there is no option to turn it off."""
    has_ca = bool(pem and pem.strip())
    if not has_ca and client is None:
        return True
    context = httpx.create_ssl_context()  # the authorities every other request trusts
    if has_ca:
        certificates = ca_certificates(str(pem))
        # Python's strict X.509 checks (3.13) refuse certificates many private authorities
        # issue, without a key identifier: the chain, the name and the dates are still
        # checked.
        context.verify_flags &= ~ssl.VERIFY_X509_STRICT
        context.load_verify_locations(
            cadata="".join(c.public_bytes(Encoding.PEM).decode() for c in certificates)
        )
    if client is not None:
        _load_client(context, client)
    return context


CA_TITLE = "Certificate authority"
CA_HELP = (
    "For a server with its own certificate authority: the authority's certificate, in "
    "PEM. It is trusted besides the public ones, never instead of them."
)


def feed_tls(
    secret: Callable[[str], str],
    given: bool,
    client: bool = False,
    client_password: bool = False,
) -> tuple[ssl.SSLContext | bool, ClientIdentity | None]:
    """The check for a feed whose options may name a certificate authority
    (``ca_certificate``) and a client certificate (``client_certificate``,
    ``client_key_pem``, ``client_key_password``); ``secret`` reads them
    (``PluginContext.secret``)."""
    pem = None
    if given:
        try:
            pem = secret("ca_certificate")
        except (OSError, KeyError) as exc:
            raise FeedError(
                "the certificate authority cannot be read", code="ca_unreadable"
            ) from exc
    identity = None
    if client:
        try:
            certificate, key = secret("client_certificate"), secret("client_key_pem")
            password = secret("client_key_password").strip() if client_password else None
        except (OSError, KeyError) as exc:
            raise FeedError(
                "the client certificate cannot be read", code="client_certificate_unreadable"
            ) from exc
        identity = client_identity(certificate, key, password)
    return tls_context(pem, identity), identity


# TLS alerts a server sends when it wants a client certificate, or refuses the one given
CLIENT_REFUSED = (
    "CERTIFICATE_REQUIRED",
    "ALERT_BAD_CERTIFICATE",
    "ALERT_UNKNOWN_CA",
    "ALERT_CERTIFICATE_UNKNOWN",
    "ALERT_CERTIFICATE_EXPIRED",
    "ALERT_CERTIFICATE_REVOKED",
    "ALERT_HANDSHAKE_FAILURE",
    "ALERT_DECRYPT_ERROR",  # a certificate from another authority of the same name
)


# connection failures after which a server's TLS verdict on the client is worth asking
_CLOSED = (
    httpx.RemoteProtocolError,
    httpx.ReadError,
    httpx.WriteError,
    ConnectionError,
)
WHY_TIMEOUT_S = 5.0


async def why_closed(http: httpx.AsyncClient, url: str, exc: BaseException) -> FeedError | None:
    """When an HTTPS server closed the connection without a word, ask it once why: a TLS
    connection that sends nothing, and reads. A server that wants a client certificate,
    or refuses the one given, sends its alert then, which a request can lose in a race
    (TLS 1.3 sends it after the handshake). None when the answer says nothing more."""
    if not isinstance(exc, _CLOSED) or untrusted(exc) is not None:
        return None
    context = getattr(
        getattr(getattr(http, "_transport", None), "_pool", None), "_ssl_context", None
    )
    parts = urlparse(url)
    if not isinstance(context, ssl.SSLContext) or parts.scheme != "https" or not parts.hostname:
        return None
    writer = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                parts.hostname, parts.port or 443, ssl=context, server_hostname=parts.hostname
            ),
            WHY_TIMEOUT_S,
        )
        await asyncio.wait_for(reader.read(1), WHY_TIMEOUT_S)
    except (OSError, TimeoutError) as answer:  # ssl.SSLError is an OSError
        return untrusted(answer)
    finally:
        if writer is not None:
            writer.close()
    return None


class ServerWatch:
    """The certificates of the servers a feed's client talks to: those it accepted, and,
    after a refusal, the one that was refused. Watched, never trusted: what a client
    accepts is decided by its own check alone."""

    def __init__(self) -> None:
        self.accepted: dict[str, dict[str, str]] = {}  # server -> facts
        self.last: tuple[str, int] | None = None  # the last server asked, redirects included

    def attach(self, http: httpx.AsyncClient) -> None:
        http.event_hooks = {
            "request": [*http.event_hooks.get("request", []), self._asked],
            "response": [*http.event_hooks.get("response", []), self._answered],
        }

    @staticmethod
    def key(server: tuple[str, int]) -> str:
        """A server's name in the source's state: a digest, since a host may be an address."""
        return hashlib.sha256(f"{server[0]}:{server[1]}".encode()).hexdigest()[:16]

    async def _asked(self, request: httpx.Request) -> None:
        self.last = (request.url.host.lower(), request.url.port or 443)

    async def _answered(self, response: httpx.Response) -> None:
        stream = response.extensions.get("network_stream")
        tls = stream.get_extra_info("ssl_object") if stream is not None else None
        der = tls.getpeercert(binary_form=True) if tls is not None else None
        if self.last is not None and der:
            with contextlib.suppress(ValueError):
                facts = certificate_facts(x509.load_der_x509_certificate(der))
                self.accepted[self.key(self.last)] = facts

    async def refused(self) -> tuple[str, dict[str, str]] | None:
        """The certificate the last server presents, read on a connection that sends
        nothing: no request, no key. Without a check, because it is about a certificate
        that just failed one, and nothing the server says is used but its certificate."""
        if self.last is None:
            return None
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        host, port = self.last
        writer = None
        try:
            _reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port, ssl=context, server_hostname=host),
                WHY_TIMEOUT_S,
            )
            der = writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
            facts = certificate_facts(x509.load_der_x509_certificate(der)) if der else None
        except (OSError, TimeoutError, ValueError):
            return None
        finally:
            if writer is not None:
                writer.close()
        return (self.key(self.last), facts) if facts is not None else None


def untrusted(exc: BaseException) -> FeedError | None:
    """The error to raise when ``exc`` is a TLS failure on a certificate: the server's
    (``tls_untrusted``) or the one the server asked of seetact (``tls_client_refused``)."""
    if _untrusted(exc):
        return FeedError(
            "the server's certificate is not signed by a trusted authority", code="tls_untrusted"
        )
    seen: BaseException | None = exc
    while seen is not None:
        if any(alert in str(seen) for alert in CLIENT_REFUSED):
            return FeedError(
                "the server asked for a client certificate, or refused the one given",
                code="tls_client_refused",
            )
        seen = seen.__cause__ or seen.__context__
    return None


def _untrusted(exc: BaseException) -> bool:
    """A TLS failure because the server's certificate is not signed by a trusted
    authority (or does not name the server)."""
    seen: BaseException | None = exc
    while seen is not None:
        if isinstance(seen, ssl.SSLCertVerificationError):
            return True
        if "CERTIFICATE_VERIFY_FAILED" in str(seen):
            return True
        seen = seen.__cause__ or seen.__context__
    return False


def retry_after(value: str | None, now: datetime | None = None) -> float | None:
    """Seconds a ``Retry-After`` header asks to wait: a number of seconds or an HTTP date;
    None when absent or unreadable; never more than ``MAX_RETRY_AFTER_S``."""
    if not value:
        return None
    text = value.strip()[:64]
    seconds: float
    if text.isdigit():
        seconds = float(text)
    else:
        try:
            when = parsedate_to_datetime(text)
        except (TypeError, ValueError, IndexError):
            return None
        if when.tzinfo is None:
            when = when.replace(tzinfo=UTC)
        seconds = (when - (now or datetime.now(UTC))).total_seconds()
    return max(0.0, min(seconds, float(MAX_RETRY_AFTER_S)))


def answered(status: int, headers: httpx.Headers, message: str, code: str) -> FeedError:
    """The error for a provider's non-200 answer: ``rate_limited`` for 429, with how long
    it asked to wait (also on 503); ``code`` otherwise. The status is always kept."""
    return FeedError(
        message,
        code="rate_limited" if status == 429 else code,
        status=status,
        retry_after_s=retry_after(headers.get("retry-after")) if status in (429, 503) else None,
    )


@dataclass(frozen=True)
class Fetched:
    """A body and what came with it: the content type the server declared and, after a
    redirect to another host, that host (never its path, which may carry a key)."""

    body: bytes
    content_type: str
    moved_to: str | None


async def get(
    http: httpx.AsyncClient,
    url: str,
    cap: int,
    headers: dict[str, str] | None = None,
    *,
    follow_redirects: bool | None = None,
) -> bytes:
    """The body of ``url``, refused beyond ``cap`` bytes; https URLs only. Messages never
    repeat the URL, which may carry the user's key. ``follow_redirects=False`` for a
    request that carries a key in a header: a redirect is refused, never followed."""
    done = await fetch(http, url, cap, headers, follow_redirects=follow_redirects)
    return done.body


async def fetch(
    http: httpx.AsyncClient,
    url: str,
    cap: int,
    headers: dict[str, str] | None = None,
    *,
    follow_redirects: bool | None = None,
) -> Fetched:
    """As ``get``, with the content type and the host a redirect led to."""
    if urlparse(url).scheme != "https":
        raise FeedError("only https URLs are followed", code="insecure_url")
    follow = http.follow_redirects if follow_redirects is None else follow_redirects
    first = (urlparse(url).hostname or "").lower()
    try:
        async with http.stream("GET", url, headers=headers, follow_redirects=follow) as response:
            if 300 <= response.status_code < 400 and not follow:
                raise FeedError(
                    "the provider redirected a request that carries the key",
                    code="redirect_with_key",
                    status=response.status_code,
                )
            if response.status_code != 200:
                raise answered(
                    response.status_code,
                    response.headers,
                    f"HTTP {response.status_code} from the feed",
                    "http_error",
                )
            chunks: list[bytes] = []
            size = 0
            async for chunk in response.aiter_bytes():
                size += len(chunk)
                if size > cap:
                    raise FeedError("a document is larger than the limit", code="too_large")
                chunks.append(chunk)
            last = (response.url.host or "").lower()
            return Fetched(
                b"".join(chunks),
                response.headers.get("content-type", "")[:100].lower(),
                last if last and last != first else None,
            )
    except (httpx.HTTPError, ssl.SSLError) as exc:  # TLS alerts after the handshake
        if (refused := untrusted(exc) or await why_closed(http, url, exc)) is not None:
            raise refused from exc
        raise FeedError(
            f"the feed could not be reached: {type(exc).__name__}", code="fetch_failed"
        ) from exc
