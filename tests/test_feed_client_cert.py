"""A client certificate for the feeds seetact reads: a TAXII, MISP or
list server that asks for one (mutual TLS, as CISA AIS does) gets the certificate a
person pasted; the key is checked against it, its expiry is shown and warned about, and
a refusal is said in words that tell it apart from an untrusted server."""

from __future__ import annotations

import socket
import ssl
import threading
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx2 as httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from pydantic import ValidationError

from tests.test_feed_ca import _name, authority, pem, server_cert
from teufelsberg.feeds import CLIENT_CERTIFICATE_KEY, FeedCore, Pace
from teufelsberg.feeds.http import (
    ClientIdentity,
    FeedError,
    client_identity,
    feed_tls,
    get,
    tls_context,
    why_closed,
)
from teufelsberg.feeds.ioc import IocOptions
from teufelsberg.feeds.misp import MispOptions
from teufelsberg.feeds.taxii import TaxiiOptions
from teufelsberg.plugins.api import check_state
from teufelsberg.source_errors import error_text
from teufelsberg.web.sources import option_fields
from teufelsberg.web.views import client_certificate_expiry

NOW = datetime.now(UTC)


def client_cert(
    ca_key: ec.EllipticCurvePrivateKey,
    ca: x509.Certificate,
    days: int = 365,
    name: str = "seetact.example.org",
) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(name))
        .issuer_name(ca.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - timedelta(days=400))
        .not_valid_after(NOW + timedelta(days=days))
        .sign(ca_key, hashes.SHA256())
    )
    return key, cert


def key_pem(key: ec.EllipticCurvePrivateKey, password: str | None = None) -> str:
    encryption: serialization.KeySerializationEncryption = (
        serialization.BestAvailableEncryption(password.encode())
        if password
        else serialization.NoEncryption()
    )
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, encryption
    ).decode()


@pytest.fixture
async def mtls(tmp_path: Path) -> AsyncIterator[dict[str, Any]]:
    """An HTTPS server on 127.0.0.1 that asks for a client certificate signed by its
    authority (the same private authority signs its own certificate)."""
    ca_key, ca = authority()
    key, cert = server_cert(ca_key, ca)
    cert_file, key_file = tmp_path / "server.pem", tmp_path / "server.key"
    cert_file.write_text(pem(cert))
    key_file.write_text(key_pem(key))
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.load_cert_chain(cert_file, key_file)
    context.verify_mode = ssl.CERT_REQUIRED
    context.verify_flags &= ~ssl.VERIFY_X509_STRICT
    context.load_verify_locations(cadata=pem(ca))

    # a blocking server in a thread, like nginx: it sends the TLS alert when it refuses
    # (asyncio's own server only drops the connection)
    listener = socket.create_server(("127.0.0.1", 0))
    listener.settimeout(0.2)
    port = listener.getsockname()[1]
    stop = threading.Event()

    def serve() -> None:
        while not stop.is_set():
            try:
                conn, _addr = listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            with conn:
                try:
                    conn.settimeout(5)
                    with context.wrap_socket(conn, server_side=True) as tls:
                        buffer = b""
                        while b"\r\n\r\n" not in buffer:
                            chunk = tls.recv(4096)
                            if not chunk:
                                break
                            buffer += chunk
                        tls.sendall(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                        )
                except (OSError, ssl.SSLError):
                    pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield {"url": f"https://127.0.0.1:{port}/", "ca": pem(ca), "ca_key": ca_key, "ca_cert": ca}
    finally:
        stop.set()
        thread.join(2)
        listener.close()


def identity_for(mtls: dict[str, Any], **kw: Any) -> ClientIdentity:
    key, cert = client_cert(mtls["ca_key"], mtls["ca_cert"], **kw)
    return client_identity(pem(cert), key_pem(key), None)


async def test_the_server_lets_the_certificate_in(mtls: dict[str, Any]) -> None:
    context = tls_context(mtls["ca"], identity_for(mtls))
    async with httpx.AsyncClient(verify=context, trust_env=False) as http:
        assert await get(http, mtls["url"], 1000) == b"ok"


async def test_without_it_the_refusal_is_said_apart_from_an_untrusted_server(
    mtls: dict[str, Any],
) -> None:
    async with httpx.AsyncClient(verify=tls_context(mtls["ca"]), trust_env=False) as http:
        with pytest.raises(FeedError) as exc:
            await get(http, mtls["url"], 1000)
    assert exc.value.code == "tls_client_refused"
    assert "Client certificate" in (error_text("tls_client_refused", None, now=NOW) or "")


async def test_a_certificate_from_another_authority_is_refused(mtls: dict[str, Any]) -> None:
    other_key, other = authority()
    key, cert = client_cert(other_key, other)
    context = tls_context(mtls["ca"], client_identity(pem(cert), key_pem(key), None))
    async with httpx.AsyncClient(verify=context, trust_env=False) as http:
        with pytest.raises(FeedError) as exc:
            await get(http, mtls["url"], 1000)
    assert exc.value.code == "tls_client_refused"


async def test_a_silent_close_is_asked_about_once(mtls: dict[str, Any]) -> None:
    """The request lost the race with the alert (the server closed first): seetact asks
    the server why, with a connection that sends nothing, and says it in words."""

    def closed(_request: httpx.Request) -> httpx.Response:
        raise httpx.RemoteProtocolError("Server disconnected without sending a response.")

    async with httpx.AsyncClient(verify=tls_context(mtls["ca"]), trust_env=False) as http:
        answer = await why_closed(http, mtls["url"], httpx.RemoteProtocolError("closed"))
    assert answer is not None
    assert answer.code == "tls_client_refused"
    async with httpx.AsyncClient(
        verify=tls_context(mtls["ca"], identity_for(mtls)), trust_env=False
    ) as http:  # a server that lets it in has nothing more to say
        assert await why_closed(http, mtls["url"], httpx.RemoteProtocolError("closed")) is None
    async with httpx.AsyncClient(transport=httpx.MockTransport(closed)) as http:
        with pytest.raises(FeedError) as exc:  # no TLS context to ask with: as before
            await get(http, "https://feed.example.org/list.txt", 1000)
    assert exc.value.code == "fetch_failed"


def test_a_key_with_a_password() -> None:
    ca_key, ca = authority()
    key, cert = client_cert(ca_key, ca)
    identity = client_identity(pem(cert) + pem(ca), key_pem(key, "s3cret"), "s3cret")
    assert len(identity.chain) == 2  # the chain is kept and shown to the server
    with pytest.raises(FeedError) as exc:
        client_identity(pem(cert), key_pem(key, "s3cret"), "wrong")
    assert exc.value.code == "client_key_unreadable"
    with pytest.raises(FeedError) as exc:
        client_identity(pem(cert), key_pem(key, "s3cret"), None)
    assert exc.value.code == "client_key_unreadable"


@pytest.mark.parametrize(
    ("make", "code"),
    [
        (lambda c, k, o: ("not a certificate", k), "client_certificate_unreadable"),
        (lambda c, k, o: (c, "not a key"), "client_key_unreadable"),
        (lambda c, k, o: (c, o), "client_key_mismatch"),
    ],
)
def test_what_does_not_fit_is_said(make: Any, code: str) -> None:
    ca_key, ca = authority()
    key, cert = client_cert(ca_key, ca)
    certificate, private = make(
        pem(cert), key_pem(key), key_pem(ec.generate_private_key(ec.SECP256R1()))
    )
    with pytest.raises(FeedError) as exc:
        client_identity(certificate, private, None)
    assert exc.value.code == code
    assert error_text(code, None, now=NOW)


def test_an_expired_certificate_is_said() -> None:
    ca_key, ca = authority()
    key, cert = client_cert(ca_key, ca, days=-1)
    with pytest.raises(FeedError) as exc:
        client_identity(pem(cert), key_pem(key), None)
    assert exc.value.code == "client_certificate_expired"


def test_the_key_never_stays_on_disk(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TMPDIR", str(tmp_path))
    import tempfile

    monkeypatch.setattr(tempfile, "tempdir", None)
    ca_key, ca = authority()
    key, cert = client_cert(ca_key, ca)
    tls_context(None, client_identity(pem(cert), key_pem(key), None))
    assert list(tmp_path.iterdir()) == []


def test_the_facts_fit_the_state_and_hold_no_address() -> None:
    ca_key, ca = authority()
    key, cert = client_cert(ca_key, ca, days=20, name="feed client 192.0.2.7")
    facts = client_identity(pem(cert), key_pem(key), None).facts()
    assert set(facts) == {"subject", "issuer", "sha256", "expires"}
    assert "192.0.2.7" not in facts["subject"]
    assert facts["issuer"] == "Example CA"
    check_state({CLIENT_CERTIFICATE_KEY: facts})  # no address, small


def test_needs_attention_thirty_days_before() -> None:
    def state(days: int) -> dict[str, Any]:
        day = (NOW + timedelta(days=days)).date().isoformat()
        return {CLIENT_CERTIFICATE_KEY: {"expires": day}}

    assert client_certificate_expiry(state(31), NOW) is None
    assert client_certificate_expiry(state(30), NOW) is not None
    expired = client_certificate_expiry(state(-2), NOW)
    assert expired is not None
    assert expired[1] < 0
    assert client_certificate_expiry({}, NOW) is None
    assert client_certificate_expiry({CLIENT_CERTIFICATE_KEY: {"expires": "x"}}, NOW) is None


def test_feed_tls_reads_the_three_credentials() -> None:
    ca_key, ca = authority()
    key, cert = client_cert(ca_key, ca)
    stored = {
        "client_certificate": pem(cert),
        "client_key_pem": key_pem(key, "pw"),
        "client_key_password": "pw\n",
    }
    context, identity = feed_tls(stored.__getitem__, False, True, True)
    assert isinstance(context, ssl.SSLContext)
    assert identity is not None

    def missing(_option: str) -> str:
        raise KeyError(_option)

    with pytest.raises(FeedError) as exc:
        feed_tls(missing, False, True)
    assert exc.value.code == "client_certificate_unreadable"


class _Ctx:
    def __init__(self, secrets: dict[str, str], state: dict[str, Any]) -> None:
        self.secrets, self.state, self.errors = secrets, state, []

    def secret(self, name: str) -> str:
        return self.secrets[name]

    async def load_state(self) -> dict[str, Any]:
        return dict(self.state)

    async def save_state(self, state: dict[str, Any]) -> None:
        self.state = check_state(state)

    async def report_error(self, message: str, **kw: Any) -> None:
        self.errors.append(kw["code"])


async def test_the_feed_keeps_the_facts_and_forgets_them_when_removed() -> None:
    ca_key, ca = authority()
    key, cert = client_cert(ca_key, ca)
    ctx = _Ctx({"client_certificate": pem(cert), "client_key_pem": key_pem(key)}, {"cursor": "abc"})
    core: Any = SimpleNamespace(pace=Pace())
    context = await FeedCore.tls(core, ctx, False, True)  # type: ignore[arg-type]
    assert isinstance(context, ssl.SSLContext)
    assert ctx.state["cursor"] == "abc"
    assert ctx.state[CLIENT_CERTIFICATE_KEY]["subject"] == "seetact.example.org"
    core.report = lambda c, e: FeedCore.report(core, c, e)
    ctx.secrets["client_key_pem"] = "broken"
    assert await FeedCore.tls(core, ctx, False, True) is True  # type: ignore[arg-type]
    assert ctx.errors == ["client_key_unreadable"]
    assert ctx.state == {"cursor": "abc"}


@pytest.mark.parametrize("model", [IocOptions, MispOptions, TaxiiOptions])
def test_the_three_feeds_take_it_pasted(model: Any) -> None:
    fields, _json = option_fields(model.model_json_schema())
    by_key = {f["key"]: f for f in fields}
    for key in ("client_certificate", "client_key_pem", "client_key_password"):
        assert by_key[key]["file"]  # stored encrypted
        assert not by_key[key]["required"]


@pytest.mark.parametrize(
    "options",
    [
        {"client_certificate": "c.pem"},
        {"client_key_pem": "k.pem"},
        {"client_key_password": "p"},
    ],
)
def test_certificate_and_key_go_together(options: dict[str, str]) -> None:
    with pytest.raises(ValidationError):
        TaxiiOptions.model_validate({"url": "https://taxii.example.org/taxii2/", **options})


async def test_misp_and_taxii_say_it_too(mtls: dict[str, Any]) -> None:
    from teufelsberg.feeds import misp, taxii

    async with httpx.AsyncClient(verify=tls_context(mtls["ca"]), trust_env=False) as http:
        with pytest.raises(FeedError) as t:
            await taxii._page(http, mtls["url"], {}, {})
        with pytest.raises(FeedError) as live:
            await misp._page(http, mtls["url"], {}, "key")
    assert t.value.code == live.value.code == "tls_client_refused"

    # the alert itself, when it reaches the request, is said the same way
    def alert(_request: httpx.Request) -> httpx.Response:
        raise ssl.SSLError(1, "[SSL: TLSV13_ALERT_CERTIFICATE_REQUIRED] tlsv13 alert")

    async with httpx.AsyncClient(transport=httpx.MockTransport(alert)) as http:
        with pytest.raises(FeedError) as m:
            await misp._page(http, "https://misp.example.org/", {}, "key")
    assert m.value.code == "tls_client_refused"
