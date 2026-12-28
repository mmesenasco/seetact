"""HTTPS served by seetact itself (ADR 0046): the certificate, the checks at start, what
pages and the API say about it, and a real start over HTTPS."""

from __future__ import annotations

import os
import socket
import ssl
import stat
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import uvicorn
from cryptography import x509
from pydantic import ValidationError
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import ConfigError, Settings, load_settings
from teufelsberg.healthcheck import healthy
from teufelsberg.tls import TlsInfo, make_self_signed, prepare, wanted_names

from .conftest import csrf_header, login
from .ingest_support import runtime_of
from .test_pages_sources import _create

NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)


def _tls(make_settings: Callable[..., Settings], **tls: Any) -> Settings:
    return make_settings(
        server={"public_url": "https://seetact.example.org:8443", "tls": tls},
    )


# --- self-signed -------------------------------------------------------------------------


def test_off_serves_no_certificate(make_settings: Callable[..., Settings]) -> None:
    assert prepare(make_settings()) is None


def test_a_self_signed_certificate_is_made_once(make_settings: Callable[..., Settings]) -> None:
    settings = _tls(make_settings, mode="self-signed", hostnames=["seetact.lan", "192.0.2.50"])
    info = prepare(settings, NOW)
    assert info is not None
    assert info.mode == "self-signed"
    assert set(info.names) == {
        "localhost",
        "127.0.0.1",
        "seetact.example.org",
        "seetact.lan",
        "192.0.2.50",
    }
    assert len(info.fingerprint) == 95  # 32 bytes as AB:CD:...
    assert info.not_after - NOW > timedelta(days=397)
    assert stat.S_IMODE(os.stat(info.key_file).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(info.key_file.parent).st_mode) == 0o700
    cert = x509.load_pem_x509_certificate(info.cert_file.read_bytes())
    # not a CA, so trusting it trusts nothing else; tools still accept it as an anchor
    assert cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is False
    again = prepare(settings, NOW + timedelta(days=100))
    assert again is not None
    assert again.fingerprint == info.fingerprint  # reused


def test_renewed_when_it_nears_its_end_or_the_names_change(
    make_settings: Callable[..., Settings],
) -> None:
    settings = _tls(make_settings, mode="self-signed")
    first = prepare(settings, NOW)
    assert first is not None
    late = prepare(settings, first.not_after - timedelta(days=29))
    assert late is not None
    assert late.fingerprint != first.fingerprint
    renamed = _tls(make_settings, mode="self-signed", hostnames=["seetact.lan"])
    third = prepare(renamed, NOW)
    assert third is not None
    assert third.fingerprint != late.fingerprint
    assert "seetact.lan" in third.names


def test_a_damaged_certificate_is_made_again(make_settings: Callable[..., Settings]) -> None:
    settings = _tls(make_settings, mode="self-signed")
    first = prepare(settings, NOW)
    assert first is not None
    first.cert_file.write_text("not a certificate", encoding="ascii")
    again = prepare(settings, NOW)
    assert again is not None
    assert again.fingerprint != first.fingerprint


def test_wanted_names_without_a_public_url(make_settings: Callable[..., Settings]) -> None:
    assert wanted_names(make_settings()) == ("localhost", "127.0.0.1")


# --- your own files ----------------------------------------------------------------------


def _own(tmp_path: Path, names: tuple[str, ...] = ("seetact.example.org",)) -> tuple[Path, Path]:
    key_pem, cert_pem = make_self_signed(names, NOW)
    cert_file, key_file = tmp_path / "own.crt", tmp_path / "own.key"
    cert_file.write_bytes(cert_pem)
    key_file.write_bytes(key_pem)
    return cert_file, key_file


def test_your_own_certificate(make_settings: Callable[..., Settings], tmp_path: Path) -> None:
    cert_file, key_file = _own(tmp_path)
    info = prepare(_tls(make_settings, mode="files", cert_file=cert_file, key_file=key_file), NOW)
    assert info is not None
    assert info.mode == "files"
    assert info.cert_file == cert_file
    assert info.names == ("seetact.example.org",)


def test_your_own_certificate_is_checked(
    make_settings: Callable[..., Settings], tmp_path: Path
) -> None:
    cert_file, key_file = _own(tmp_path)
    (tmp_path / "other").mkdir()
    other_cert, other_key = _own(tmp_path / "other")
    settings = _tls(make_settings, mode="files", cert_file=cert_file, key_file=other_key)
    with pytest.raises(ConfigError, match="does not belong"):
        prepare(settings, NOW)
    settings = _tls(make_settings, mode="files", cert_file=cert_file, key_file=key_file)
    with pytest.raises(ConfigError, match="expired"):
        prepare(settings, NOW + timedelta(days=400))
    with pytest.raises(ConfigError, match="valid only from"):
        prepare(settings, NOW - timedelta(days=1))
    missing = _tls(make_settings, mode="files", cert_file=tmp_path / "no.crt", key_file=key_file)
    with pytest.raises(ConfigError, match="cannot read"):
        prepare(missing, NOW)
    (tmp_path / "bad.key").write_text("-----BEGIN PRIVATE KEY-----\nxx\n", encoding="ascii")
    bad = _tls(make_settings, mode="files", cert_file=cert_file, key_file=tmp_path / "bad.key")
    with pytest.raises(ConfigError, match="not an unencrypted PEM private key"):
        prepare(bad, NOW)
    assert other_cert.exists()


@pytest.mark.parametrize(
    ("tls", "fragment"),
    [
        ({"mode": "files"}, "needs cert_file and key_file"),
        ({"mode": "self-signed", "cert_file": "/x.crt"}, "files only"),
        ({"mode": "self-signed", "hsts": True}, "hsts needs"),
        ({"mode": "self-signed", "hostnames": ["not a name"]}, "not a host name"),
        ({"mode": "on"}, "mode"),
    ],
)
def test_settings_are_checked(
    make_settings: Callable[..., Settings], tls: dict[str, Any], fragment: str
) -> None:
    with pytest.raises(ValidationError, match=fragment):
        _tls(make_settings, **tls)


# --- what seetact says about it ----------------------------------------------------------


@pytest.fixture
def https_client(make_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    # seetact serves HTTPS, so the session cookie is Secure (ADR 0049): talk HTTPS
    with TestClient(
        create_app(_tls(make_settings, mode="self-signed")),
        base_url="https://testserver",
        client=("198.51.100.5", 1),
    ) as c:
        yield c


def test_the_sign_in_page_shows_the_fingerprint(https_client: TestClient) -> None:
    info = runtime_of(https_client).tls
    assert info is not None
    page = https_client.get("/login").text
    assert info.fingerprint in page
    assert "Strict-Transport-Security" not in https_client.get("/login").headers


def test_no_fingerprint_without_tls(client: TestClient) -> None:
    assert "SHA-256 fingerprint" not in client.get("/login").text


def test_the_api_gives_the_certificate_and_its_state(https_client: TestClient) -> None:
    login(https_client)
    https_client.headers.update(csrf_header(https_client))
    info = runtime_of(https_client).tls
    assert info is not None
    r = https_client.get("/api/v1/tls/certificate")
    assert r.status_code == 200
    assert r.text.startswith("-----BEGIN CERTIFICATE-----")
    assert "PRIVATE KEY" not in r.text
    status = https_client.get("/api/v1/status").json()["tls"]
    assert status["mode"] == "self-signed"
    assert status["fingerprint_sha256"] == info.fingerprint
    https_client.cookies.clear()
    assert https_client.get("/api/v1/tls/certificate").status_code == 401


def test_no_certificate_without_tls(client: TestClient) -> None:
    login(client)
    client.headers.update(csrf_header(client))
    assert client.get("/api/v1/tls/certificate").status_code == 404
    assert client.get("/api/v1/status").json()["tls"] is None


def test_hsts_with_your_own_certificate_on_request(
    make_settings: Callable[..., Settings], tmp_path: Path
) -> None:
    cert_file, key_file = _own(tmp_path)
    settings = _tls(make_settings, mode="files", cert_file=cert_file, key_file=key_file, hsts=True)
    with TestClient(create_app(settings)) as c:
        assert c.get("/login").headers["Strict-Transport-Security"] == "max-age=31536000"


def test_the_overview_warns_before_the_certificate_expires(https_client: TestClient) -> None:
    login(https_client)
    runtime = runtime_of(https_client)
    assert runtime.tls is not None
    assert "certificate expires" not in https_client.get("/").text
    runtime.tls = TlsInfo(
        mode="self-signed",
        cert_file=runtime.tls.cert_file,
        key_file=runtime.tls.key_file,
        fingerprint=runtime.tls.fingerprint,
        not_after=datetime.now(UTC) + timedelta(days=10),
        names=runtime.tls.names,
    )
    page = https_client.get("/").text
    assert "The HTTPS certificate expires on" in page
    assert "Restart seetact" in page


def test_setup_steps_say_how_to_trust_it(
    ingest_settings: Callable[..., Settings],
) -> None:
    doc = ingest_settings().model_dump()
    doc["server"]["public_url"] = "https://seetact.example.com"
    doc["server"]["tls"] = {"mode": "self-signed"}
    with TestClient(
        create_app(Settings.model_validate(doc)),
        base_url="https://testserver",
        client=("198.51.100.5", 1),
    ) as c:
        login(c)
        c.headers.update(csrf_header(c))
        page = _create(c, allowed_ips="203.0.113.0/24").text
        info = runtime_of(c).tls
        assert info is not None
        assert info.fingerprint in page
        assert 'href="/api/v1/tls/certificate"' in page
        # Opened as "testserver", a name the certificate does not cover: the page says so.
        assert "does not cover testserver" in page
        # The OpenCanary steps say how to trust the certificate over HTTPS.
        assert "/etc/opencanaryd/seetact.crt" in page


@pytest.mark.parametrize(
    ("base_url", "hostnames", "warned"),
    [
        ("https://seetact.example.com", [], False),  # the host of public_url
        ("https://192.0.2.50:8099", [], True),  # the node's LAN address, not listed
        ("https://192.0.2.50:8099", ["192.0.2.50"], False),
        ("https://SEETACT.lan", ["seetact.lan"], False),  # names compare without case
        ("https://[2001:db8::5]:8099", ["2001:db8::5"], False),
    ],
)
def test_setup_warns_when_the_certificate_misses_the_address(
    ingest_settings: Callable[..., Settings],
    base_url: str,
    hostnames: list[str],
    warned: bool,
) -> None:
    doc = ingest_settings().model_dump()
    doc["server"]["public_url"] = "https://seetact.example.com"
    doc["server"]["tls"] = {"mode": "self-signed", "hostnames": hostnames}
    app = create_app(Settings.model_validate(doc))
    with TestClient(app, base_url=base_url, client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        page = _create(c, allowed_ips="203.0.113.0/24").text
        assert ("This certificate does not cover" in page) is warned


def test_covers_compares_names_plainly() -> None:
    info = TlsInfo(
        mode="self-signed",
        cert_file=Path("/x.crt"),
        key_file=Path("/x.key"),
        fingerprint="AA",
        not_after=NOW,
        names=("localhost", "127.0.0.1", "seetact.lan", "2001:db8::5"),
    )
    assert info.covers("SEETACT.LAN")
    assert info.covers("[2001:db8::5]")
    assert not info.covers("192.0.2.50")
    assert info.covers(None)  # nothing to compare: no warning


@pytest.mark.parametrize(
    ("value", "names"),
    [
        ("192.0.2.50", ["192.0.2.50"]),
        ("192.0.2.50, seetact.lan ,", ["192.0.2.50", "seetact.lan"]),
        ("", []),  # the Swarm stack's default: TB_TLS_HOSTNAMES unset
    ],
)
def test_hostnames_from_the_environment(value: str, names: list[str]) -> None:
    env = {
        "SEETACT_SERVER__TLS__MODE": "self-signed",
        "SEETACT_SERVER__TLS__HOSTNAMES": value,
    }
    settings = load_settings(None, environ=env)
    assert settings.server.tls.hostnames == names
    assert wanted_names(settings)[2:] == tuple(names)


def test_a_bad_name_from_the_environment_is_refused() -> None:
    env = {"SEETACT_SERVER__TLS__HOSTNAMES": "192.0.2.50,not a name"}
    with pytest.raises(ConfigError, match="not a host name"):
        load_settings(None, environ=env)


# --- the command line --------------------------------------------------------------------


def test_tls_show(
    make_settings: Callable[..., Settings],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import yaml

    from teufelsberg.__main__ import main

    for var in list(os.environ):
        if var.startswith(("TEUFELSBERG_", "SEETACT_")):
            monkeypatch.delenv(var)
    doc = _tls(make_settings, mode="self-signed").model_dump(mode="json")
    doc["bootstrap"] = {}
    doc["secrets"] = {}
    path = tmp_path / "settings.yaml"
    path.write_text(yaml.safe_dump(doc), encoding="utf-8")
    assert main(["--config", str(path), "tls", "show"]) == 0
    out = capsys.readouterr().out
    assert "self-signed" in out
    assert "sha-256" in out
    assert main(["--config", str(path), "tls", "show", "--pem"]) == 0
    assert capsys.readouterr().out.startswith("-----BEGIN CERTIFICATE-----")


# --- a real start over HTTPS ---------------------------------------------------------------


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_a_real_start_over_https(make_settings: Callable[..., Settings]) -> None:
    port = _free_port()
    settings = make_settings(
        server={"host": "127.0.0.1", "port": port, "tls": {"mode": "self-signed"}}
    )
    info = prepare(settings)
    assert info is not None
    server = uvicorn.Server(
        uvicorn.Config(
            create_app(settings),
            host="127.0.0.1",
            port=port,
            ssl_certfile=str(info.cert_file),
            ssl_keyfile=str(info.key_file),
            log_config=None,
        )
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 20
        while not server.started and time.monotonic() < deadline:
            time.sleep(0.05)
        assert server.started
        trusted = ssl.create_default_context(cafile=str(info.cert_file))
        with urllib.request.urlopen(
            f"https://localhost:{port}/healthz", context=trusted, timeout=5
        ) as r:
            assert r.status == 200
            assert r.headers["Content-Security-Policy"]
        with pytest.raises(urllib.error.URLError, match="CERTIFICATE_VERIFY_FAILED"):
            urllib.request.urlopen(
                f"https://localhost:{port}/healthz", context=ssl.create_default_context(), timeout=5
            )
        assert healthy(port)  # the container's health check
    finally:
        server.should_exit = True
        thread.join(timeout=20)
    assert not healthy(port, timeout=1)
