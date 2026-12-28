"""Syslog ingestion (ADR 0032): headers, framing, sender binding, filtering, pipeline."""

from __future__ import annotations

import asyncio
import contextlib
import shutil
import socket
import ssl
import subprocess
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError
from sqlalchemy import func, select
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.collectors.syslog_generic.plugin import SyslogGenericCollector
from teufelsberg.config import ConfigError, Settings, SyslogListenerSettings, SyslogSenders
from teufelsberg.db.models import Event, IngestWindow
from teufelsberg.ingest.sources import check_sources
from teufelsberg.ingest.syslog import framing, header
from teufelsberg.ingest.syslog.listener import cert_fingerprint
from teufelsberg.plugins.api import SyslogMessage
from teufelsberg.plugins.formats import parse_cef, parse_kv, parse_leef

from .conftest import login
from .ingest_support import call, runtime_of

LOOPBACK = "127.0.0.1"  # local test senders only
MAPPING: dict[str, Any] = {
    "format": "cef",
    "category": "network",
    "type": {"path": "signature_id", "prefix": "fw."},
    "actor": {"path": "src"},
    "target": {"path": "dhost"},
    "severity": {"path": "severity", "map": {"10": 90, "5": 50}, "default": 30},
    "match": {"name": ["intrusion blocked", "login failed"]},
}
CEF = (
    "<34>1 2026-11-25T10:00:00Z fw1 fwapp - ID47 - CEF:0|Acme|FW|1.0|ips-42|intrusion blocked|10|"
    "src=203.0.113.9 dhost=web01 msg=probe a\\=b"
)
TRAFFIC = (
    "<134>1 2026-11-25T10:00:01Z fw1 fwapp - - - "
    "CEF:0|Acme|FW|1.0|t-1|traffic allowed|1|src=198.51.100.4"
)


# --- headers ------------------------------------------------------------------------------------


def test_rfc5424_with_structured_data_and_bom() -> None:
    m = header.parse(
        b'<165>1 2026-11-25T10:00:00.123Z host app 42 ID7 [ex@1 a="x\\]y"][b@2 c="d"] '
        b"\xef\xbb\xbfhello"
    )
    assert (m.format, m.facility, m.severity) == ("rfc5424", 20, 5)
    assert (m.hostname, m.app_name, m.procid, m.msgid) == ("host", "app", "42", "ID7")
    assert m.structured_data == '[ex@1 a="x\\]y"][b@2 c="d"]'
    assert m.message == "hello"


def test_rfc3164_with_tag_and_pid() -> None:
    m = header.parse(b"<38>Nov 25 10:00:00 fw1 sshd[812]: Failed password for root")
    assert (m.format, m.hostname, m.app_name, m.procid) == ("rfc3164", "fw1", "sshd", "812")
    assert m.message == "Failed password for root"


def test_cef_after_an_rfc3164_header_has_no_tag() -> None:
    """FortiGate's CEF output: an RFC 3164 header, then the CEF body (seen on FortiOS 8.0)."""
    m = header.parse(
        b"<189>Nov 25 15:47:51 FGT-TEST CEF:0|Fortinet|Fortigate|v8.0.2|32002|"
        b"event:system login failed|5|cat=event:system src=192.0.2.10 duser=admin"
    )
    assert (m.format, m.hostname, m.app_name) == ("rfc3164", "FGT-TEST", None)
    assert parse_cef(m.message)["duser"] == "admin"


def test_no_header_keeps_the_body_and_strips_line_breaks() -> None:
    m = header.parse(b'<189>date=2026-11-25 time=10:00:00 type="utm"\rforged=1\x00')
    assert m.format == "none"
    assert m.severity == 5
    assert "\r" not in m.message
    assert "\x00" not in m.message
    bad = header.parse(b"<999>text")  # an impossible PRI stays part of the text
    assert bad.facility is None
    assert bad.message == "<999>text"
    unbalanced = header.parse(b"<13>1 - h a - - [unclosed message")
    assert unbalanced.structured_data is None
    assert unbalanced.message == "[unclosed message"


# --- framing ------------------------------------------------------------------------------------


def _frames(data: list[bytes], cap: int = 64) -> list[tuple[bytes, bool]]:
    async def go() -> list[tuple[bytes, bool]]:
        reader = asyncio.StreamReader()
        for chunk in data:
            reader.feed_data(chunk)
        reader.feed_eof()
        return [f async for f in framing.frames(reader, cap, 5)]

    return asyncio.run(go())


def test_octet_counting_newlines_and_split_chunks() -> None:
    assert _frames([b"5 hello3 abc", b"line one\r\nline two\n", b"4 ", b"wxyz"]) == [
        (b"hello", False),
        (b"abc", False),
        (b"line one", False),
        (b"line two", False),
        (b"wxyz", False),
    ]


def test_oversize_messages_are_cut_not_split() -> None:
    long = b"x" * 100
    assert _frames([b"100 " + long + b"3 end"], cap=64) == [(long[:64], True), (b"end", False)]
    assert _frames([long + b"\nnext\n"], cap=64) == [(long[:64], True), (b"next", False)]


def test_a_bad_octet_count_ends_the_connection() -> None:
    with pytest.raises(framing.FramingError):
        _frames([b"1234567890123 x"])


# --- configuration ------------------------------------------------------------------------------


def test_senders_are_required_and_bounded(make_settings: Callable[..., Settings]) -> None:
    with pytest.raises(ValidationError, match="name the devices allowed to send"):
        SyslogSenders.model_validate({})
    with pytest.raises(ValidationError, match=r"192\.168\.0\.0/16.*documentation ranges.*TLS"):
        SyslogSenders.model_validate({"addresses": ["203.0.113.0/24"]})
    SyslogSenders.model_validate({"addresses": ["203.0.113.0/24"], "cert_sha256": ["ab" * 32]})
    with pytest.raises(ValidationError, match="SHA-256"):
        SyslogSenders.model_validate({"cert_sha256": ["nope"]})
    base = {"plugin": "syslog-generic", "options": MAPPING}
    with pytest.raises(ConfigError, match="needs the devices allowed to send"):
        check_sources(make_settings(sources=[{"name": "fw", **base}]))
    with pytest.raises(ValidationError, match="already a sender of source fw"):
        make_settings(
            sources=[
                {"name": "fw", **base, "senders": {"addresses": ["10.0.0.0/8"]}},
                {"name": "fw2", **base, "senders": {"addresses": ["10.1.0.0/16"]}},
            ]
        )
    with pytest.raises(ValidationError, match="tls_port is not set"):
        make_settings(sources=[{"name": "fw", **base, "senders": {"cert_sha256": ["ab" * 32]}}])
    with pytest.raises(ConfigError, match="only syslog sources"):
        check_sources(
            make_settings(
                sources=[
                    {"name": "x", "plugin": "webhook", "senders": {"addresses": ["10.0.0.0/8"]}}
                ]
            )
        )
    with pytest.raises(ValidationError, match="tls_client_ca_file"):
        SyslogListenerSettings(tls_port=6514)


# --- the generic preset -------------------------------------------------------------------------


def test_cef_leef_and_kv_parsing() -> None:
    cef = parse_cef(r"CEF:0|Ven\|dor|Prod|1|sig|a name|7|src=192.0.2.1 msg=x\=y z cs1=end")
    assert cef["vendor"] == "Ven|dor"
    assert cef["msg"] == "x=y z"
    assert cef["cs1"] == "end"
    leef1 = parse_leef("LEEF:1.0|V|P|1|E1|src=192.0.2.2\tusrName=bob")
    assert (leef1["event_id"], leef1["usrName"]) == ("E1", "bob")
    leef2 = parse_leef("LEEF:2.0|V|P|1|E2|^|src=192.0.2.3^cat=x")
    assert leef2["cat"] == "x"
    kv = parse_kv('date=2026-11-25 action="deny" msg="a \\"quoted\\" text" x=')
    assert kv["action"] == "deny"
    assert kv["msg"] == 'a "quoted" text'


def test_mapping_and_filter() -> None:
    plugin = SyslogGenericCollector()
    options = plugin.options_model.model_validate(MAPPING).model_dump(mode="json")
    (event,) = plugin.parse_syslog(header.parse(CEF.encode()), options)
    assert (event.category, event.type, event.severity) == ("network", "fw.ips-42", 90)
    assert event.actor == "203.0.113.9"
    assert event.target == "web01"
    assert plugin.parse_syslog(header.parse(TRAFFIC.encode()), options) == []
    truncated = SyslogMessage(message=CEF.split(" - ", 1)[1], truncated=True)
    assert plugin.parse_syslog(truncated, options)[0].attributes["truncated"] is True


# --- the listener, end to end -------------------------------------------------------------------


def _syslog_settings(
    make_settings: Callable[..., Settings], senders: dict[str, Any], **listener: Any
) -> Settings:
    return make_settings(
        sites=[{"name": "default", "internal_networks": ["192.0.2.0/24"]}],
        sources=[
            {"name": "fw", "plugin": "syslog-generic", "senders": senders, "options": MAPPING}
        ],
        syslog={"host": LOOPBACK, "tcp_port": 0, **listener},
    )


@pytest.fixture
def syslog_client(make_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    settings = _syslog_settings(make_settings, {"addresses": [f"{LOOPBACK}/32"]}, udp_port=0)
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        yield c


def _send_tcp(port: int, *messages: str) -> None:
    with socket.create_connection((LOOPBACK, port), timeout=5) as s:
        for m in messages:
            data = m.encode()
            s.sendall(str(len(data)).encode() + b" " + data)


def _settle(client: TestClient, predicate: Callable[[], bool]) -> None:
    listener = runtime_of(client).syslog
    for _ in range(100):
        call(client, listener.flush)
        if predicate():
            return
        time.sleep(0.05)
    raise AssertionError("condition not reached")


def _count(client: TestClient, model: Any, *where: Any) -> int:
    async def go() -> int:
        async with runtime_of(client).sessionmaker() as s:
            return int(await s.scalar(select(func.count()).select_from(model).where(*where)) or 0)

    return int(call(client, go))


def _filtered(client: TestClient) -> int:
    async def go() -> int:
        async with runtime_of(client).sessionmaker() as s:
            return int(
                await s.scalar(select(func.coalesce(func.sum(IngestWindow.filtered), 0))) or 0
            )

    return int(call(client, go))


def test_tcp_messages_become_events_and_traffic_is_counted(syslog_client: TestClient) -> None:
    listener = runtime_of(syslog_client).syslog
    assert listener.running
    _send_tcp(listener.ports["tcp"], CEF, TRAFFIC, TRAFFIC)
    _settle(
        syslog_client, lambda: _count(syslog_client, Event) == 1 and _filtered(syslog_client) == 2
    )
    login(syslog_client)
    (item,) = syslog_client.get("/api/v1/events", params={"source": "fw"}).json()["items"]
    assert item["type"] == "fw.ips-42"
    source = syslog_client.get("/api/v1/sources/fw").json()
    assert source["status"] == "ok"
    metrics = syslog_client.get("/metrics").text
    assert 'teufelsberg_syslog_messages_total{source="fw"} 3' in metrics


def test_udp_datagrams_are_read_when_enabled(syslog_client: TestClient) -> None:
    listener = runtime_of(syslog_client).syslog
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.sendto(CEF.encode(), (LOOPBACK, listener.ports["udp"]))
    _settle(syslog_client, lambda: _count(syslog_client, Event) == 1)


def test_unknown_senders_are_dropped_before_parsing(make_settings: Callable[..., Settings]) -> None:
    settings = _syslog_settings(make_settings, {"addresses": ["10.0.0.0/8"]})
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        listener = runtime_of(c).syslog
        _send_tcp(listener.ports["tcp"], CEF)
        for _ in range(100):
            if listener.stats.unknown_sender:
                break
            time.sleep(0.05)
        assert listener.stats.unknown_sender == 1
        call(c, listener.flush)
        assert _count(c, Event) == 0
        assert not listener.stats.messages


def test_a_flooding_sender_is_limited_and_counted(make_settings: Callable[..., Settings]) -> None:
    settings = _syslog_settings(
        make_settings, {"addresses": [f"{LOOPBACK}/32"]}, max_messages_per_min=2
    )
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        listener = runtime_of(c).syslog
        _send_tcp(listener.ports["tcp"], *([TRAFFIC] * 5))
        _settle(c, lambda: listener.stats.rate_limited == 3)

        async def rejected() -> int:
            async with runtime_of(c).sessionmaker() as s:
                return int(await s.scalar(select(func.sum(IngestWindow.rejected))) or 0)

        _settle(c, lambda: call(c, rejected) == 3)


def test_no_syslog_source_no_listening_port(ingest_settings: Callable[..., Settings]) -> None:
    with TestClient(create_app(ingest_settings()), client=("198.51.100.5", 1)) as c:
        assert not runtime_of(c).syslog.running


# --- mutual TLS ---------------------------------------------------------------------------------


@pytest.fixture
def pki(tmp_path: Path) -> dict[str, Path]:
    openssl = shutil.which("openssl")
    if openssl is None:
        pytest.skip("openssl not available")

    def run(*args: str) -> None:
        subprocess.run([openssl, *args], check=True, capture_output=True)  # noqa: S603

    p = {
        n: tmp_path / f"{n}.pem"
        for n in ("ca", "ca_key", "srv", "srv_key", "cli", "cli_key", "other", "other_key")
    }
    run(
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-days",
        "1",
        "-subj",
        "/CN=test-ca",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
        "-keyout",
        str(p["ca_key"]),
        "-out",
        str(p["ca"]),
    )
    for name, cn, ext in (
        ("srv", "localhost", f"subjectAltName=IP:{LOOPBACK}"),
        ("cli", "fw1", "extendedKeyUsage=clientAuth"),
        ("other", "fw2", "extendedKeyUsage=clientAuth"),
    ):
        csr = tmp_path / f"{name}.csr"
        extfile = tmp_path / f"{name}.ext"
        extfile.write_text(ext + "\n")
        run(
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            f"/CN={cn}",
            "-keyout",
            str(p[f"{name}_key"]),
            "-out",
            str(csr),
        )
        run(
            "x509",
            "-req",
            "-in",
            str(csr),
            "-CA",
            str(p["ca"]),
            "-CAkey",
            str(p["ca_key"]),
            "-CAcreateserial",
            "-days",
            "1",
            "-extfile",
            str(extfile),
            "-out",
            str(p[name]),
        )
    return p


def _der(path: Path) -> bytes:
    return ssl.PEM_cert_to_DER_cert(path.read_text())


def _send_tls(port: int, ca: Path, cert: Path | None, key: Path | None, message: str) -> None:
    ctx = ssl.create_default_context(cafile=str(ca))
    if cert is not None and key is not None:
        ctx.load_cert_chain(cert, key)
    with (
        socket.create_connection((LOOPBACK, port), timeout=5) as raw,
        ctx.wrap_socket(raw, server_hostname=LOOPBACK) as s,
    ):
        data = message.encode()
        s.sendall(str(len(data)).encode() + b" " + data)
        with contextlib.suppress(ssl.SSLError, OSError):
            s.recv(1)  # wait for the server to close


def test_mutual_tls_binds_the_certificate(
    make_settings: Callable[..., Settings], pki: dict[str, Path]
) -> None:
    fingerprint = cert_fingerprint(_der(pki["cli"]))
    settings = _syslog_settings(
        make_settings,
        {"cert_sha256": [fingerprint]},
        tcp_port=None,
        tls_port=0,
        tls_cert_file=str(pki["srv"]),
        tls_key_file=str(pki["srv_key"]),
        tls_client_ca_file=str(pki["ca"]),
    )
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        listener = runtime_of(c).syslog
        port = listener.ports["tls"]
        _send_tls(port, pki["ca"], pki["cli"], pki["cli_key"], CEF)
        _settle(c, lambda: _count(c, Event) == 1)
        # a certificate from the same CA but not bound to a source
        _send_tls(port, pki["ca"], pki["other"], pki["other_key"], CEF)
        for _ in range(100):
            if listener.stats.unknown_sender:
                break
            time.sleep(0.05)
        assert listener.stats.unknown_sender == 1
        # no certificate at all: the handshake fails (TLS 1.3 may report it late)
        with contextlib.suppress(ssl.SSLError, ConnectionError, OSError):
            _send_tls(port, pki["ca"], None, None, CEF)
        time.sleep(0.2)
        call(c, listener.flush)
        assert listener.stats.unknown_sender == 1
        assert _count(c, Event) == 1
