# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""A server that shows another certificate than at the last good read: said in words, with
both names, and without inviting anyone to trust the new one. The check itself never
changes: a refused certificate stays refused."""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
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

from teufelsberg.feeds import MAX_SERVERS, REFUSED_KEY, SERVER_KEY, FeedCore
from teufelsberg.feeds.http import FeedError, ServerWatch, get, tls_context
from teufelsberg.source_errors import error_text

from .test_feed_ca import _name, authority, pem, server_cert

NOW = datetime.now(UTC)


class Ctx:
    """The parts of a plugin's context a failed or a good read uses."""

    def __init__(self) -> None:
        self.state: dict[str, Any] = {"cursor": 7}
        self.saves = 0
        self.codes: list[str] = []

    async def load_state(self) -> dict[str, Any]:
        return dict(self.state)

    async def save_state(self, state: dict[str, Any]) -> None:
        self.state = json.loads(json.dumps(state))
        self.saves += 1

    async def report_error(self, _message: str, *, code: str, **_kw: Any) -> None:
        self.codes.append(code)


class Server:
    """An HTTPS server on 127.0.0.1 whose certificate can be replaced while it runs."""

    def __init__(self, folder: Path) -> None:
        self.folder, self.requests, self.port = folder, 0, 0
        self.srv: asyncio.Server | None = None

    async def show(self, key: ec.EllipticCurvePrivateKey, cert: x509.Certificate) -> None:
        await self.stop()
        (self.folder / "c.pem").write_text(pem(cert))
        (self.folder / "k.pem").write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        context.load_cert_chain(self.folder / "c.pem", self.folder / "k.pem")
        self.srv = await asyncio.start_server(self._answer, "127.0.0.1", self.port, ssl=context)
        self.port = self.srv.sockets[0].getsockname()[1]

    async def _answer(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        with contextlib.suppress(asyncio.IncompleteReadError, ConnectionError, ssl.SSLError):
            await reader.readuntil(b"\r\n\r\n")
            self.requests += 1
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            await writer.drain()
        writer.close()

    async def stop(self) -> None:
        if self.srv is not None:
            self.srv.close()
            await self.srv.wait_closed()

    @property
    def url(self) -> str:
        return f"https://127.0.0.1:{self.port}/list.txt"


@pytest.fixture
async def server(tmp_path: Path) -> AsyncIterator[Server]:
    srv = Server(tmp_path)
    yield srv
    await srv.stop()


def self_signed(
    cn: str, expires: datetime | None = None
) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(cn))
        .issuer_name(_name(cn))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - timedelta(days=90))
        .not_valid_after(expires or NOW + timedelta(days=30))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    return key, cert


def _core() -> FeedCore:
    return FeedCore(None, "site", "source")  # type: ignore[arg-type]


async def _read(core: FeedCore, ctx: Ctx, url: str, ca: str | None) -> None:
    """One read as a feed makes it."""
    async with httpx.AsyncClient(verify=tls_context(ca), trust_env=False) as http:
        core.servers.attach(http)
        try:
            await get(http, url, 1000)
        except FeedError as exc:
            await core.report(ctx, exc)  # type: ignore[arg-type]
        else:
            await core.good_read(ctx)  # type: ignore[arg-type]


def _words(ctx: Ctx, code: str) -> str:
    return error_text(code, None, now=NOW, last_good=NOW - timedelta(hours=6), state=ctx.state) or (
        ""
    )


async def test_another_certificate_is_said_with_both_names(server: Server) -> None:
    core, ctx = _core(), Ctx()
    ca_key, ca = authority()
    await server.show(*server_cert(ca_key, ca))
    await _read(core, ctx, server.url, pem(ca))
    assert ctx.codes == []
    asked = server.requests

    await server.show(*self_signed("router.example"))
    await _read(core, ctx, server.url, pem(ca))
    assert ctx.codes == ["tls_changed"]
    assert server.requests == asked  # the refused server never got a request
    words = _words(ctx, "tls_changed")
    assert "6 h ago" in words
    assert "“misp.example”, issued by “Example CA”" in words
    assert "Now it is “router.example”, issued by “router.example”" in words
    assert "do not trust the new certificate" in words

    # the good certificate is remembered through the failures, and cleared by a good read
    await _read(core, ctx, server.url, pem(ca))
    assert ctx.codes == ["tls_changed", "tls_changed"]
    await server.show(*server_cert(ca_key, ca))
    await _read(core, ctx, server.url, pem(ca))
    assert REFUSED_KEY not in ctx.state
    assert ctx.state["cursor"] == 7  # what the feed keeps is untouched


async def test_the_first_read_of_a_self_signed_server_invites_to_give_its_authority(
    server: Server,
) -> None:
    core, ctx = _core(), Ctx()
    await server.show(*self_signed("nas.example"))
    await _read(core, ctx, server.url, None)
    assert ctx.codes == ["tls_untrusted"]
    assert "Certificate authority" in _words(ctx, "tls_untrusted")


async def test_a_renewed_certificate_is_no_error(server: Server) -> None:
    core, ctx = _core(), Ctx()
    ca_key, ca = authority()
    await server.show(*server_cert(ca_key, ca))
    await _read(core, ctx, server.url, pem(ca))
    await _read(core, ctx, server.url, pem(ca))
    assert ctx.saves == 1  # nothing new, nothing written
    await server.show(*server_cert(ca_key, ca))
    await _read(core, ctx, server.url, pem(ca))
    assert (ctx.codes, ctx.saves) == ([], 2)


async def test_an_expired_certificate_is_said(server: Server) -> None:
    core, ctx = _core(), Ctx()
    when = NOW - timedelta(days=3)
    key, cert = self_signed("misp.example", when)
    await server.show(key, cert)
    await _read(core, ctx, server.url, pem(cert))
    assert ctx.codes == ["tls_expired"]
    words = _words(ctx, "tls_expired")
    assert when.date().isoformat() in words
    assert "Certificate authority" not in words


async def test_no_answer_to_the_second_question_leaves_the_plain_error(server: Server) -> None:
    core, ctx = _core(), Ctx()
    core.servers.last = ("127.0.0.1", 9)  # nothing listens there
    await core.report(ctx, FeedError("x", code="tls_untrusted"))  # type: ignore[arg-type]
    await _core().report(ctx, FeedError("x", code="tls_untrusted"))  # type: ignore[arg-type]
    assert ctx.codes == ["tls_untrusted", "tls_untrusted"]


async def test_the_state_holds_no_address_and_stays_small() -> None:
    core, ctx = _core(), Ctx()
    _key, cert = self_signed("host at 192.0.2.7\x1b[31m")
    for n in range(MAX_SERVERS + 3):
        from teufelsberg.feeds.http import certificate_facts

        core.servers.accepted[ServerWatch.key((f"192.0.2.{n}", 443))] = certificate_facts(cert)
    await core.good_read(ctx)  # type: ignore[arg-type]
    assert len(ctx.state[SERVER_KEY]) == MAX_SERVERS
    text = json.dumps(ctx.state)
    assert "192.0.2" not in text
    assert "\\u001b" not in text


def test_the_words_hold_without_the_details() -> None:
    for state in (None, {}, {REFUSED_KEY: {"server": "x"}}):
        words = error_text("tls_changed", None, now=NOW, state=state)
        assert words is not None
        assert "something else may be answering" in words
