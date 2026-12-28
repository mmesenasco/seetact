"""Live check of a syslog source: waiting on the listener's ports, the devices that
send from an address no source knows, fixing the senders from the source page, and
the first message received (lab finding: nothing showed why messages were missing)."""

from __future__ import annotations

import socket
import time
from collections.abc import Callable, Iterator

import pytest
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings

from .conftest import csrf_header, login
from .ingest_support import call, runtime_of

LOOPBACK = "127.0.0.1"
LINE = (
    '<185>date=2026-11-25 time=15:43:28 devname="FGT-TEST" devid="FGVM01TM00000000" '
    'type="utm" subtype="ips" attack="Some.Signature" attackid=1 severity="high" '
    "srcip=198.51.100.7 dstip=192.0.2.10"
)


@pytest.fixture
def client(make_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    settings = make_settings(sites=[{"name": "default"}], syslog={"host": LOOPBACK, "tcp_port": 0})
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def _token(c: TestClient) -> str:
    return csrf_header(c)["X-CSRF-Token"]


def _send(port: int, message: str) -> None:
    with socket.create_connection((LOOPBACK, port), timeout=5) as s:
        data = message.encode()
        s.sendall(str(len(data)).encode() + b" " + data)


def _until(predicate: Callable[[], bool], c: TestClient) -> None:
    listener = runtime_of(c).syslog
    for _ in range(100):
        call(c, listener.flush)
        if predicate():
            return
        time.sleep(0.05)
    raise AssertionError("condition not reached")


def test_from_waiting_to_received_through_a_sender_fix(client: TestClient) -> None:
    r = client.post(
        "/settings/sources/new",
        data={
            "csrf_token": _token(client),
            "plugin": "fortigate",
            "name": "fgt",
            "sender_addresses": "10.0.0.1",
        },
    )
    assert r.status_code == 200, r.text
    listener = runtime_of(client).syslog
    call(client, listener.sync)
    port = listener.ports["tcp"]
    assert "Waiting for the first message from 10.0.0.1/32" in r.text
    assert "any device that sends from an address" in r.text

    # the device sends from another address: dropped, and the check says so
    _send(port, LINE)
    _until(lambda: bool(listener.unknown_senders()), client)
    check = client.get("/settings/sources/fgt/check").text
    assert "Waiting for the first message" in check
    assert "messages also arrived from 127.0.0.1" in check
    assert 'hx-trigger="every 5s"' in check  # still polling
    api = client.get("/api/v1/sources/fgt/onboarding").json()
    assert api["status"] == "waiting"
    assert api["unknown_senders"][0]["address"] == LOOPBACK
    assert api["listening"] == [f"tcp {port}"]

    # fix the senders from the source page
    page = client.get("/settings/sources/fgt").text
    assert 'id="senders"' in page
    assert "10.0.0.1/32" in page
    r = client.post(
        "/settings/sources/fgt/senders",
        data={"csrf_token": _token(client), "sender_addresses": "10.0.0.1\n127.0.0.1"},
        follow_redirects=False,
    )
    assert r.status_code == 303, r.text
    _send(port, LINE)
    _until(
        lambda: client.get("/api/v1/sources/fgt/onboarding").json()["status"] == "received", client
    )
    check = client.get("/settings/sources/fgt/check").text
    assert "Received: fgt is getting messages from its devices." in check
    assert "every 5s" not in check
    assert "messages also arrived" not in check


def test_the_senders_form_answers_in_sentences(client: TestClient) -> None:
    client.post(
        "/api/v1/sources",
        json={"name": "fgt", "plugin": "fortigate", "senders": {"addresses": ["10.0.0.1"]}},
    ).raise_for_status()
    client.post(
        "/api/v1/sources",
        json={"name": "esx", "plugin": "esxi", "senders": {"addresses": ["10.0.0.30"]}},
    ).raise_for_status()
    r = client.post(
        "/settings/sources/fgt/senders",
        data={"csrf_token": _token(client), "sender_addresses": "203.0.113.5"},
    )
    assert r.status_code == 422
    assert "203.0.113.5/32 is not a private network." in r.text
    assert "203.0.113.5" in r.text  # the value is kept
    r = client.post(
        "/settings/sources/fgt/senders",
        data={"csrf_token": _token(client), "sender_addresses": "10.0.0.30"},
    )
    assert r.status_code == 422
    assert "already a sender of source esx" in r.text


def test_yaml_sources_show_their_senders_read_only(make_settings: Callable[..., Settings]) -> None:
    settings = make_settings(
        sites=[{"name": "default"}],
        sources=[{"name": "fw", "plugin": "fortigate", "senders": {"addresses": ["10.0.0.1/32"]}}],
        syslog={"host": LOOPBACK, "tcp_port": 0},
    )
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        page = c.get("/settings/sources/fw").text
        assert "10.0.0.1/32" in page
        assert 'action="/settings/sources/fw/senders"' not in page
        r = c.post(
            "/settings/sources/fw/senders",
            data={"csrf_token": _token(c), "sender_addresses": "10.0.0.2"},
        )
        assert r.status_code == 409


def test_not_listening_is_said(make_settings: Callable[..., Settings]) -> None:
    settings = make_settings(
        sites=[{"name": "default"}], syslog={"host": LOOPBACK, "tcp_port": None}
    )
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        c.post(
            "/api/v1/sources",
            json={"name": "fgt", "plugin": "fortigate", "senders": {"addresses": ["10.0.0.1"]}},
        ).raise_for_status()
        check = c.get("/settings/sources/fgt/check").text
        assert "The syslog listener is not listening" in check
