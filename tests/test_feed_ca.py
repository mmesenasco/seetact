"""A certificate authority of one's own for the feeds seetact reads:
a MISP, TAXII or list server signed by an internal authority is trusted besides the
public authorities, never instead of them, and never without a check."""

from __future__ import annotations

import asyncio
import ipaddress
import ssl
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx2 as httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from teufelsberg.feeds.http import (
    FeedError,
    ca_certificates,
    ca_facts,
    feed_tls,
    get,
    tls_context,
)
from teufelsberg.feeds.ioc import IocOptions
from teufelsberg.feeds.misp import MispOptions
from teufelsberg.feeds.taxii import TaxiiOptions
from teufelsberg.source_errors import error_text
from teufelsberg.web.sources import option_fields

NOW = datetime(2026, 12, 11, tzinfo=UTC)


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def authority() -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name("Example CA"))
        .issuer_name(_name("Example CA"))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - timedelta(days=1))
        .not_valid_after(NOW + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def server_cert(
    ca_key: ec.EllipticCurvePrivateKey, ca: x509.Certificate
) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name("misp.example"))
        .issuer_name(ca.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - timedelta(days=1))
        .not_valid_after(datetime.now(UTC) + timedelta(days=30))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    return key, cert


def pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode()


@pytest.fixture
async def server(tmp_path: Path) -> AsyncIterator[tuple[str, str]]:
    """An HTTPS server on 127.0.0.1 with a certificate from a private authority; yields
    its URL and the authority's certificate."""
    ca_key, ca = authority()
    key, cert = server_cert(ca_key, ca)
    cert_file, key_file = tmp_path / "server.pem", tmp_path / "server.key"
    cert_file.write_text(pem(cert))
    key_file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.load_cert_chain(cert_file, key_file)

    async def answer(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await reader.readuntil(b"\r\n\r\n")
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError, ssl.SSLError):
            pass
        finally:
            writer.close()

    srv = await asyncio.start_server(answer, "127.0.0.1", 0, ssl=context)
    port = srv.sockets[0].getsockname()[1]
    try:
        yield f"https://127.0.0.1:{port}/list.txt", pem(ca)
    finally:
        srv.close()
        await srv.wait_closed()


async def test_the_authority_given_is_trusted(server: tuple[str, str]) -> None:
    url, ca = server
    async with httpx.AsyncClient(verify=tls_context(ca), trust_env=False) as http:
        assert await get(http, url, 1000) == b"ok"


async def test_without_it_the_server_is_refused_in_words(server: tuple[str, str]) -> None:
    url, _ca = server
    async with httpx.AsyncClient(verify=tls_context(None), trust_env=False) as http:
        with pytest.raises(FeedError) as exc:
            await get(http, url, 1000)
    assert exc.value.code == "tls_untrusted"
    words = error_text("tls_untrusted", None, now=NOW) or ""
    assert "Certificate authority" in words


async def test_another_authority_does_not_open_the_door(server: tuple[str, str]) -> None:
    url, _ca = server
    _key, other = authority()
    async with httpx.AsyncClient(verify=tls_context(pem(other)), trust_env=False) as http:
        with pytest.raises(FeedError) as exc:
            await get(http, url, 1000)
    assert exc.value.code == "tls_untrusted"


def test_the_public_authorities_stay() -> None:
    _key, ca = authority()
    context = tls_context(pem(ca))
    assert isinstance(context, ssl.SSLContext)
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname
    assert not context.verify_flags & ssl.VERIFY_X509_STRICT  # private authorities' certificates
    assert len(context.get_ca_certs()) > 1  # the public ones and ours
    assert tls_context(None) is True
    assert tls_context("  ") is True


@pytest.mark.parametrize(
    "text",
    [
        "not a certificate",
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        "x" * (64 * 1024 + 1),
    ],
)
def test_an_unreadable_authority_is_said(text: str) -> None:
    with pytest.raises(FeedError) as exc:
        tls_context(text)
    assert exc.value.code == "ca_unreadable"
    assert "PEM" in (error_text("ca_unreadable", None, now=NOW) or "")


def test_at_most_eight_certificates() -> None:
    many = "".join(pem(authority()[1]) for _ in range(9))
    with pytest.raises(FeedError):
        ca_certificates(many)
    assert len(ca_certificates("".join(pem(authority()[1]) for _ in range(2)))) == 2


def test_the_page_may_show_a_fingerprint_and_an_expiry_never_a_name() -> None:
    _key, ca = authority()
    (facts,) = ca_facts(pem(ca))
    assert set(facts) == {"sha256", "expires"}
    assert len(facts["sha256"]) == 64
    assert facts["expires"] == (NOW + timedelta(days=3650)).date().isoformat()


def test_a_missing_stored_authority_is_said() -> None:
    def secret(_option: str) -> str:
        raise KeyError("ca_certificate")

    with pytest.raises(FeedError) as exc:
        feed_tls(secret, True)
    assert exc.value.code == "ca_unreadable"
    assert feed_tls(secret, False) == (True, None)


@pytest.mark.parametrize("model", [IocOptions, MispOptions, TaxiiOptions])
def test_the_three_feeds_take_it_as_a_pasted_certificate(model: Any) -> None:
    fields, _json = option_fields(model.model_json_schema())
    (field,) = [f for f in fields if f["key"] == "ca_certificate"]
    assert field["file"]  # stored encrypted like a key, pasted in a text box
    assert not field["required"]


async def test_misp_and_taxii_say_it_too(server: tuple[str, str]) -> None:
    from teufelsberg.feeds import misp, taxii

    url, ca = server
    async with httpx.AsyncClient(verify=tls_context(None), trust_env=False) as http:
        with pytest.raises(FeedError) as m:
            await misp._page(http, url, {}, "key")
        with pytest.raises(FeedError) as t:
            await taxii._page(http, url, {}, {})
    assert m.value.code == t.value.code == "tls_untrusted"
    async with httpx.AsyncClient(verify=tls_context(ca), trust_env=False) as http:
        with pytest.raises(FeedError) as m:
            await misp._page(http, url, {}, "key")
    assert m.value.code == "misp_invalid"  # through TLS: "ok" is not a MISP answer
