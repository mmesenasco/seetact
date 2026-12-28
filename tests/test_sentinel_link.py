"""seetact's heartbeat to its sentinel (ADR 0065)."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx2 as httpx
import pytest
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import SentinelLinkSettings, Settings
from teufelsberg.evidence.chain import GLOBAL_CHAIN
from teufelsberg.sentinel.protocol import SIGNATURE_HEADER, TIMESTAMP_HEADER, Heartbeat, verify
from teufelsberg.sentinel_link import SentinelLink
from teufelsberg.vault import PII

from .conftest import login
from .ingest_support import call, quiet_sentinel, runtime_of

SECRET = "shared-secret-between-both-0123"


class Receiver:
    def __init__(self) -> None:
        self.bodies: list[dict[str, Any]] = []
        self.status = 204

    def handler(self, request: httpx.Request) -> httpx.Response:
        assert verify(
            SECRET.encode(),
            request.headers[TIMESTAMP_HEADER],
            request.content,
            request.headers[SIGNATURE_HEADER],
            float(request.headers[TIMESTAMP_HEADER]),
        )
        self.bodies.append(json.loads(request.content))
        return httpx.Response(self.status)


@pytest.fixture
def linked(make_settings: Callable[..., Settings]) -> Settings:
    return make_settings(
        sites=[
            {"name": "north", "internal_networks": ["192.0.2.0/24"]},
            {"name": "south", "internal_networks": ["198.51.100.0/24"]},
        ],
        sentinel={"url": "http://sentinel:8090/heartbeat", "secret": SECRET},
    )


@pytest.fixture
def c(linked: Settings) -> Iterator[tuple[TestClient, Receiver]]:
    receiver = Receiver()
    with TestClient(create_app(linked), client=("192.0.2.10", 1)) as client:
        link = runtime_of(client).sentinel_link
        assert link is not None
        link.transport = httpx.MockTransport(receiver.handler)
        yield quiet_sentinel(client), receiver


def _link(client: TestClient) -> SentinelLink:
    link = runtime_of(client).sentinel_link
    assert link is not None
    return link


def _send(client: TestClient, now: datetime | None = None) -> str | None:
    link = _link(client)
    return call(client, lambda: link.send(now or datetime.now(UTC)))  # type: ignore[no-any-return]


def test_the_settings_are_checked() -> None:
    assert SentinelLinkSettings().url is None  # off unless asked for
    with pytest.raises(ValueError, match="plain HTTP"):
        SentinelLinkSettings(url="http://sentinel.example.com/heartbeat", secret=SECRET)
    with pytest.raises(ValueError, match="SECRET_FILE"):
        SentinelLinkSettings(url="https://sentinel.example.com/heartbeat")
    assert SentinelLinkSettings(url="http://10.0.0.5:8090/heartbeat", secret=SECRET).url


def test_the_heartbeat_is_signed_complete_and_impersonal(
    c: tuple[TestClient, Receiver],
) -> None:
    client, receiver = c
    assert _send(client) is None
    (body,) = receiver.bodies[-1:]
    hb = Heartbeat.model_validate(body)
    assert set(hb.sites) == {"north", "south"}
    assert GLOBAL_CHAIN in hb.chains
    assert hb.signals == []
    counter = hb.counter
    _send(client)
    assert receiver.bodies[-1]["counter"] == counter + 1
    assert "192.0.2.10" not in json.dumps(receiver.bodies)


def test_actions_on_seetact_ride_on_the_next_heartbeat_once(
    c: tuple[TestClient, Receiver],
) -> None:
    client, receiver = c
    rt = runtime_of(client)
    call(
        client,
        lambda: rt.writer.append_audit(
            chain_id=GLOBAL_CHAIN,
            site_id=None,
            actor_type="system",
            actor_id="system",
            action="auth.decoy_used",
            subject="token:t1",
            details={"kind": "token", "client_ip": PII("ip", "203.0.113.7")},
        ),
    )
    call(client, lambda: rt.self_signals.run_once(datetime.now(UTC)))
    _send(client, datetime.now(UTC) + timedelta(seconds=1))
    _send(client, datetime.now(UTC) + timedelta(seconds=2))
    # the background loop may have carried it first: once in all, whoever sent it
    carried = [x for body in receiver.bodies for x in body["signals"]]
    assert carried == [{"type": "seetact.decoy.used", "sites": ["north", "south"], "count": 1}]
    assert receiver.bodies[-1]["signals"] == []
    assert "203.0.113.7" not in json.dumps(receiver.bodies)


def test_an_unanswered_heartbeat_keeps_its_signals_and_is_shown(
    c: tuple[TestClient, Receiver],
) -> None:
    client, receiver = c
    receiver.status = 503
    link = _link(client)
    assert _send(client) == "http_503"
    link.started_at = datetime.now(UTC) - timedelta(minutes=10)
    login(client)
    page = client.get("/?site=north").text
    assert "The sentinel has not confirmed" in page
    assert "http_503" in page
    receiver.status = 204
    assert _send(client) is None
    assert "The sentinel has not confirmed" not in client.get("/?site=north").text


def test_no_sentinel_no_heartbeat(client: TestClient) -> None:
    assert runtime_of(client).sentinel_link is None


def test_seetact_and_its_sentinel_understand_each_other(
    c: tuple[TestClient, Receiver], tmp_path: Path
) -> None:
    from teufelsberg.sentinel.config import SentinelSettings
    from teufelsberg.sentinel.service import Sentinel, create_sentinel_app

    client, _receiver = c
    (tmp_path / "s").write_text(SECRET, encoding="utf-8")
    (tmp_path / "h").write_text("hook-secret-of-the-team-0123456", encoding="utf-8")
    sentinel = Sentinel(
        SentinelSettings(
            secret_file=tmp_path / "s",
            state_dir=tmp_path / "state",
            channels=[
                {
                    "name": "team",
                    "url": "https://hooks.example.com/x",
                    "secret_file": tmp_path / "h",
                }
            ],
        ),
        transport=httpx.MockTransport(lambda r: httpx.Response(200)),
    )
    link = _link(client)
    link.transport = httpx.ASGITransport(app=create_sentinel_app(sentinel, loop=False))
    assert _send(client) is None
    assert _send(client) is None
    assert sentinel.state.counter == link.counter - 1
    assert GLOBAL_CHAIN in sentinel.state.chains
    assert set(sentinel.state.sites) == {"north", "south"}
