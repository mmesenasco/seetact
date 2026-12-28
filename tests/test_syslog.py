"""Syslog / CEF output for SIEMs (ADR 0013)."""

from __future__ import annotations

import asyncio
import json
import re
import shutil
import ssl
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from teufelsberg.config import NotificationSettings, SyslogSettings
from teufelsberg.engine.model import ConfidenceChanged, LevelChanged
from teufelsberg.notify import syslog
from teufelsberg.notify.channels import Channel, send
from teufelsberg.notify.event import confidence_event, level_event, sample_event

AT = datetime(2026, 11, 25, 9, 30, 15, 250000, tzinfo=UTC)
HOSTILE = "a|b=c\\d\r\nCEF:0|forged|x"
LOOPBACK = "127.0.0.1"  # local test receivers only


def _level(**over: Any) -> dict[str, Any]:
    change = LevelChanged(
        at=AT,
        from_level=2,
        to_level=4,
        reason_template="level.rise.trigger",
        reason_params={"trigger": "decoy_touched"},
        explanation={"triggers": [{"id": "decoy_touched"}], "contributions": []},
    )
    event = level_event(change, "default", "ok", personal=False, public_url="https://tb.example")
    return {**event, **over}


def _settings(**kw: Any) -> SyslogSettings:
    return SyslogSettings.model_validate({"host": LOOPBACK, "hostname": "tb-test", **kw})


# --- settings ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("kw", "message"),
    [
        ({"kind": "syslog"}, "needs syslog"),
        (
            {"kind": "syslog", "syslog": {"host": "siem.example"}, "url": "https://x.example"},
            "takes no",
        ),
        (
            {
                "kind": "webhook",
                "url": "https://x.example",
                "secret_file": "/s",
                "syslog": {"host": "h"},
            },
            "takes no syslog",
        ),
        (
            {"kind": "syslog", "syslog": {"host": "siem.example", "ca_file": "/ca.pem"}},
            "tls transport only",
        ),
        ({"kind": "syslog", "syslog": {"host": "bad host"}}, "pattern"),
    ],
)
def test_syslog_settings_are_checked(kw: dict[str, Any], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        NotificationSettings.model_validate({"name": "siem", **kw})


def test_default_ports() -> None:
    assert SyslogSettings(host="siem.example").effective_port == 514
    assert SyslogSettings(host="siem.example", transport="tls").effective_port == 6514
    assert SyslogSettings(host="siem.example", port=1514).effective_port == 1514


# --- rendering ---------------------------------------------------------------------------------


def test_rfc5424_header_and_cef_fields() -> None:
    data = syslog.message(_level(), _settings(), "d-1").decode()
    # facility 13 (log audit) * 8 + severity 3 (level 4) = 107
    assert data.startswith("<107>1 2026-11-25T09:30:15.250Z tb-test teufelsberg - d-1 - CEF:0|")
    cef = data.split(" - ", 2)[2]
    header = cef.split("|")
    assert header[:7] == [
        "CEF:0",
        "Teufelsberg",
        "seetact",
        header[3],
        "level_changed",
        "Alert level 2 to 4",
        "8",
    ]
    assert "cn1=2" in cef
    assert "cn2=4" in cef
    assert "cs4=decoy_touched" in cef
    assert "rt=" + str(int(AT.timestamp() * 1000)) in cef
    assert "request=https://tb.example/history?site\\=default" in cef


def test_hostile_values_cannot_forge_fields_or_lines() -> None:
    event = _level(site=HOSTILE, reason={"template": HOSTILE, "text": HOSTILE})
    data = syslog.message(event, _settings(), "d-2").decode()
    assert "\r" not in data
    assert "\n" not in data
    cef = data.split(" - ", 2)[2]
    # the header is ours: a pipe in a value (legal in CEF extensions) cannot extend it
    header = cef.split("|", 7)[:7]
    assert header[0] == "CEF:0"
    assert header[4:] == ["level_changed", "Alert level 2 to 4", "8"]
    # every '=' inside a value is escaped: only the real keys remain
    keys = re.findall(r"(?:^|\s)([A-Za-z0-9]+)=", cef.split("|", 7)[7])
    assert set(keys) <= {
        "rt",
        "cs1Label",
        "cs1",
        "msg",
        "cs2Label",
        "cs2",
        "cn1Label",
        "cn1",
        "cn2Label",
        "cn2",
        "cs3Label",
        "cs3",
        "cs4Label",
        "cs4",
        "request",
    }


def test_confidence_and_test_messages() -> None:
    change = ConfidenceChanged(
        at=AT,
        from_state="ok",
        to_state="degraded",
        stale_source_ids=["s1"],
        reason_template="confidence.degraded",
        reason_params={"stale": ["crowdsec"]},
    )
    data = syslog.message(
        confidence_event(change, "default", 2, public_url=None), _settings(), "d"
    ).decode()
    assert data.startswith("<108>1 ")  # warning
    assert "|confidence_changed|Confidence ok to degraded|6|" in data
    assert "cs4=crowdsec" in data
    test = syslog.message(sample_event("default", AT, None), _settings(), "d").decode()
    assert test.startswith("<110>1 ")
    assert "|test|Test message|0|" in test


def test_json_format_and_udp_size_limit() -> None:
    data = syslog.message(_level(), _settings(format="json"), "d").decode()
    body = json.loads(data.split(" - ", 2)[2])
    assert body["type"] == "level_changed"
    huge = _level(reason={"template": "x", "text": "é" * 5000})
    udp = syslog.message(huge, _settings(transport="udp", format="json"), "d")
    assert len(udp) <= syslog.MAX_UDP
    udp.decode("utf-8")  # never cut inside a character


# --- delivery ----------------------------------------------------------------------------------


def _channel(**kw: Any) -> Channel:
    return Channel(
        NotificationSettings.model_validate(
            {
                "name": "siem",
                "kind": "syslog",
                "timeout_s": 2,
                "syslog": {"host": LOOPBACK, "hostname": "tb-test", **kw},
            }
        )
    )


async def _tcp_receiver(
    tls: ssl.SSLContext | None = None,
) -> tuple[asyncio.Server, int, asyncio.Queue[bytes]]:
    got: asyncio.Queue[bytes] = asyncio.Queue()

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        length = int((await reader.readuntil(b" "))[:-1])
        await got.put(await reader.readexactly(length))
        writer.close()

    server = await asyncio.start_server(handle, LOOPBACK, 0, ssl=tls)
    return server, server.sockets[0].getsockname()[1], got


def test_tcp_delivery_uses_octet_counting() -> None:
    async def go() -> bytes:
        server, port, got = await _tcp_receiver()
        async with server:
            assert await send(_channel(transport="tcp", port=port), _level(), "d-9") is None
            return await asyncio.wait_for(got.get(), 2)

    data = asyncio.run(go())
    assert data.startswith(b"<107>1 ")
    assert b" d-9 - CEF:0|" in data


def test_udp_delivery() -> None:
    async def go() -> bytes:
        loop = asyncio.get_running_loop()
        got: asyncio.Queue[bytes] = asyncio.Queue()

        class Receiver(asyncio.DatagramProtocol):
            def datagram_received(self, data: bytes, addr: Any) -> None:
                got.put_nowait(data)

        transport, _ = await loop.create_datagram_endpoint(Receiver, local_addr=(LOOPBACK, 0))
        port = transport.get_extra_info("sockname")[1]
        try:
            assert await send(_channel(transport="udp", port=port), _level(), "d") is None
            return await asyncio.wait_for(got.get(), 2)
        finally:
            transport.close()

    assert asyncio.run(go()).startswith(b"<107>1 ")


def test_unreachable_receiver_is_a_code() -> None:
    async def go() -> str | None:
        server, port, _ = await _tcp_receiver()
        server.close()
        await server.wait_closed()
        return await send(_channel(transport="tcp", port=port), _level(), "d")

    assert asyncio.run(go()) == "connect_error"


@pytest.fixture
def cert(tmp_path: Path) -> tuple[Path, Path]:
    openssl = shutil.which("openssl")
    if openssl is None:
        pytest.skip("openssl not available")
    key, crt = tmp_path / "key.pem", tmp_path / "cert.pem"
    subprocess.run(  # noqa: S603 - fixed arguments, test only
        [
            openssl,
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-keyout",
            str(key),
            "-out",
            str(crt),
            "-subj",
            "/CN=localhost",
            "-addext",
            f"subjectAltName=IP:{LOOPBACK}",
        ],
        check=True,
        capture_output=True,
    )
    return key, crt


def test_tls_delivery_with_a_private_ca(cert: tuple[Path, Path]) -> None:
    key, crt = cert
    server_ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    server_ctx.load_cert_chain(crt, key)

    async def go() -> tuple[str | None, str | None, bytes]:
        server, port, got = await _tcp_receiver(server_ctx)
        async with server:
            untrusted = await send(_channel(transport="tls", port=port), _level(), "d")
            trusted = await send(
                _channel(transport="tls", port=port, ca_file=str(crt)), _level(), "d"
            )
            return untrusted, trusted, await asyncio.wait_for(got.get(), 2)

    untrusted, trusted, data = asyncio.run(go())
    assert untrusted == "tls_error"  # the system store does not know this certificate
    assert trusted is None
    assert data.startswith(b"<107>1 ")
