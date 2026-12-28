"""Syslog sources created from the wizard, the API and the CLI (ADR 0032): the devices
allowed to send are asked for, checked in plain sentences, and claimed by one source."""

from __future__ import annotations

import io
import os
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from teufelsberg.__main__ import main
from teufelsberg.app import create_app
from teufelsberg.config import Settings

from .conftest import VAULT_KEY, csrf_header, login
from .ingest_support import runtime_of

FP = "ab" * 32


def _client(settings: Settings, tls: bool) -> TestClient:
    doc = settings.model_dump()
    doc["syslog"]["tcp_port"] = 0  # any free port: tests run in parallel
    if tls:
        doc["syslog"].update(
            tls_port=0,
            tls_cert_file="/nonexistent/cert.pem",
            tls_key_file="/nonexistent/key.pem",
            tls_client_ca_file="/nonexistent/ca.pem",
        )
    return TestClient(create_app(Settings.model_validate(doc)), client=("198.51.100.5", 1))


@pytest.fixture
def client(ingest_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    with _client(ingest_settings(), tls=False) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def _wizard(c: TestClient, **fields: str):  # type: ignore[no-untyped-def]
    data = {"csrf_token": csrf_header(c)["X-CSRF-Token"], "plugin": "fortigate", "name": "fgt"}
    return c.post("/settings/sources/new", data={**data, **fields})


def test_the_form_asks_for_the_devices(client: TestClient) -> None:
    page = client.get("/settings/sources/new", params={"plugin": "fortigate"}).text
    assert 'name="sender_addresses"' in page
    assert 'name="allowed_ips"' not in page  # the token allow-list is for push sources
    assert 'name="sender_certs"' not in page  # TLS is not enabled on this server
    assert "not enabled on this server" in page
    push = client.get("/settings/sources/new", params={"plugin": "opencanary"}).text
    assert 'name="sender_addresses"' not in push


def test_a_fortigate_is_created_from_the_wizard(client: TestClient) -> None:
    r = _wizard(client, sender_addresses="10.0.0.1\n192.168.10.0/28")
    assert r.status_code == 200, r.text
    assert "fgt is created" in r.text
    assert "config log syslogd setting" in r.text  # the device's setup steps
    assert "accepts its logs only from the devices you listed" in r.text
    assert "fetches this source itself" not in r.text
    detail = client.get("/api/v1/sources/fgt").json()
    assert detail["definition"]["senders"]["addresses"] == ["10.0.0.1/32", "192.168.10.0/28"]


@pytest.mark.parametrize(
    ("fields", "sentence"),
    [
        ({}, "Enter the address of at least one device"),
        ({"sender_addresses": "fw.example"}, "fw.example is not an address or a network."),
        ({"sender_addresses": "192.0.2.1"}, "192.0.2.1/32 is not a private network."),
    ],
)
def test_wizard_sentences(client: TestClient, fields: dict[str, str], sentence: str) -> None:
    r = _wizard(client, **fields)
    assert r.status_code == 422
    assert sentence in r.text
    assert "ADR 0032" not in r.text
    assert "cert_sha256" not in r.text
    if fields:
        assert fields["sender_addresses"] in r.text  # the value is kept


def test_documentation_ranges_name_the_accepted_networks(client: TestClient) -> None:
    text = _wizard(client, sender_addresses="203.0.113.5").text
    assert "192.168.0.0/16" in text
    assert "198.51.100.0/24" in text
    assert "must send over TLS" in text


def test_a_sender_belongs_to_one_source(client: TestClient) -> None:
    assert _wizard(client, sender_addresses="10.0.0.0/24").status_code == 200
    r = _wizard(client, name="fgt2", sender_addresses="10.0.0.7")
    assert r.status_code == 409
    assert "already a sender of source fgt" in r.text
    r = client.post(
        "/api/v1/sources",
        json={"name": "ok", "plugin": "sophos", "senders": {"addresses": ["10.0.1.1"]}},
    )
    assert r.status_code == 201, r.text
    # moving a sender over through a change is refused the same way
    r = client.patch("/api/v1/sources/ok", json={"senders": {"addresses": ["10.0.0.9"]}})
    assert r.status_code == 409
    # a retired source frees its senders
    client.delete("/api/v1/sources/fgt").raise_for_status()
    r = client.patch("/api/v1/sources/ok", json={"senders": {"addresses": ["10.0.0.9"]}})
    assert r.status_code == 200, r.text
    assert client.post("/api/v1/sources/fgt/restore").status_code == 409


def test_senders_can_be_changed(client: TestClient) -> None:
    _wizard(client, sender_addresses="10.0.0.1").raise_for_status()
    r = client.patch("/api/v1/sources/fgt", json={"senders": {"addresses": ["10.0.0.2"]}})
    assert r.status_code == 200, r.text
    assert runtime_of(client).sources["fgt"].cfg.senders.addresses[0].compressed == "10.0.0.2/32"  # type: ignore[union-attr]


def test_certificates_need_the_tls_listener(client: TestClient) -> None:
    r = client.post(
        "/api/v1/sources",
        json={"name": "fgt", "plugin": "fortigate", "senders": {"cert_sha256": [FP]}},
    )
    assert r.status_code == 422
    assert "syslog.tls_port" in r.json()["detail"]


def test_with_tls_the_form_takes_fingerprints(
    ingest_settings: Callable[..., Settings], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "teufelsberg.ingest.syslog.listener.SyslogListener.sync", _no_sync, raising=True
    )
    with _client(ingest_settings(), tls=True) as c:
        login(c)
        c.headers.update(csrf_header(c))
        page = c.get("/settings/sources/new", params={"plugin": "fortigate"}).text
        assert 'name="sender_certs"' in page
        r = _wizard(c, sender_addresses="203.0.113.5", sender_certs="AB:" * 31 + "AB")
        assert r.status_code == 200, r.text
        assert c.get("/api/v1/sources/fgt").json()["definition"]["senders"]["cert_sha256"] == [FP]
        r = _wizard(c, name="fgt2", sender_certs="nope")
        assert "64 hexadecimal characters" in r.text


async def _no_sync(self: object) -> None:  # the TLS files do not exist in tests
    return None


def test_cli_create_and_connect_take_senders(
    client: TestClient,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    rt = runtime_of(client)
    for var in list(os.environ):
        if var.startswith("TEUFELSBERG_"):
            monkeypatch.delenv(var)
    cfg = tmp_path / "cli.yaml"
    cfg.write_text("sites:\n  - name: default\n", encoding="utf-8")
    monkeypatch.setenv("TEUFELSBERG_CONFIG", str(cfg))
    monkeypatch.setenv("TEUFELSBERG_DATA_DIR", str(rt.settings.data_dir))
    monkeypatch.setenv("TEUFELSBERG_DATABASE__URL", rt.settings.database_url)
    monkeypatch.setenv("TEUFELSBERG_SECRETS__VAULT_KEY", VAULT_KEY)
    monkeypatch.setattr("sys.stdin", io.StringIO(""))

    assert main(["source", "create", "fgt", "--plugin", "fortigate"]) == 1
    assert "devices allowed to send" in capsys.readouterr().err
    assert main(["source", "create", "fgt", "--plugin", "fortigate", "--sender", "10.0.0.1"]) == 0
    capsys.readouterr()
    args = ["source", "connect", "esx", "--plugin", "esxi", "--sender", "10.0.0.30/31"]
    assert main(args) == 0
    out = capsys.readouterr()
    assert "esxcli system syslog config set" in out.out
    assert "needs no token" in out.err
    args = ["source", "connect", "esx2", "--plugin", "esxi", "--sender", "10.0.0.31"]
    assert main(args) == 1
    assert "already a sender of source esx" in capsys.readouterr().err


def test_cli_changes_the_senders_of_a_source(
    client: TestClient,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    rt = runtime_of(client)
    for var in list(os.environ):
        if var.startswith(("TEUFELSBERG_", "SEETACT_")):
            monkeypatch.delenv(var)
    cfg = tmp_path / "cli.yaml"
    cfg.write_text("sites:\n  - name: default\n", encoding="utf-8")
    monkeypatch.setenv("SEETACT_CONFIG", str(cfg))
    monkeypatch.setenv("SEETACT_DATA_DIR", str(rt.settings.data_dir))
    monkeypatch.setenv("SEETACT_DATABASE__URL", rt.settings.database_url)
    monkeypatch.setenv("SEETACT_SECRETS__VAULT_KEY", VAULT_KEY)
    assert main(["source", "create", "fgt", "--plugin", "fortigate", "--sender", "10.0.0.1"]) == 0
    capsys.readouterr()
    # without options: the current senders
    assert main(["source", "senders", "fgt"]) == 0
    assert "10.0.0.1/32" in capsys.readouterr().out
    # with options: they replace the list
    assert (
        main(["source", "senders", "fgt", "--sender", "10.0.0.2", "--sender", "10.0.1.0/30"]) == 0
    )
    out = capsys.readouterr().out
    assert "10.0.0.2/32" in out
    assert "10.0.0.1/32" not in out
    assert main(["source", "show", "fgt"]) == 0
    assert "10.0.1.0/30" in capsys.readouterr().out
    # an unknown source
    assert main(["source", "senders", "nope", "--sender", "10.0.0.9"]) == 1
    assert "not found" in capsys.readouterr().err
