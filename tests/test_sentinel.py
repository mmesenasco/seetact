"""The sentinel (ADR 0065): heartbeats, silence, chains, alerts on its own channels."""

from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx2 as httpx
import pytest
from starlette.testclient import TestClient

from teufelsberg.__main__ import main
from teufelsberg.sentinel import state as store
from teufelsberg.sentinel.config import SentinelConfigError, SentinelSettings, load
from teufelsberg.sentinel.protocol import SIGNATURE_HEADER, TIMESTAMP_HEADER, sign, verify
from teufelsberg.sentinel.service import Sentinel, create_sentinel_app, request_clear

SECRET = "shared-secret-between-both-0123"
HOOK_SECRET = "hook-secret-of-the-team-0123456"
T0 = datetime(2026, 12, 12, 20, 0, tzinfo=UTC)
HEAD_A = "a" * 64
HEAD_B = "b" * 64


class Clock:
    def __init__(self) -> None:
        self.now = T0

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)


class Hook:
    """The team's webhook receiver: records what arrives, answers ``status``."""

    def __init__(self) -> None:
        self.received: list[dict[str, Any]] = []
        self.status = 200

    def handler(self, request: httpx.Request) -> httpx.Response:
        body = request.content
        assert verify(
            HOOK_SECRET.encode(),
            request.headers[TIMESTAMP_HEADER],
            body,
            request.headers[SIGNATURE_HEADER],
            float(request.headers[TIMESTAMP_HEADER]),
        )
        if self.status == 200:
            self.received.append(json.loads(body))
        return httpx.Response(self.status)

    def kinds(self) -> list[str]:
        return [r["kind"] for r in self.received]


@pytest.fixture
def config(tmp_path: Path) -> Path:
    (tmp_path / "secret").write_text(SECRET + "\n", encoding="utf-8")
    (tmp_path / "hook").write_text(HOOK_SECRET, encoding="utf-8")
    path = tmp_path / "sentinel.yaml"
    path.write_text(
        json.dumps(
            {
                "secret_file": str(tmp_path / "secret"),
                "state_dir": str(tmp_path / "state"),
                "channels": [
                    {
                        "name": "team",
                        "url": "https://hooks.example.com/sentinel",
                        "secret_file": str(tmp_path / "hook"),
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    return path


@pytest.fixture
def make(config: Path) -> Callable[..., tuple[Sentinel, Clock, Hook]]:
    def _make(**overrides: Any) -> tuple[Sentinel, Clock, Hook]:
        cfg = load(config)
        if overrides:
            cfg = SentinelSettings.model_validate({**cfg.model_dump(), **overrides})
        clock, hook = Clock(), Hook()
        sentinel = Sentinel(cfg, transport=httpx.MockTransport(hook.handler), clock=clock)
        return sentinel, clock, hook

    return _make


def heartbeat(
    counter: int,
    *,
    boot: str = "boot-0001",
    instance: str = "instance-0001",
    version: str = "0.2.0",
    chains: dict[str, tuple[int, str]] | None = None,
    signals: list[dict[str, Any]] | None = None,
    certificate: str | None = "AA:BB",
    sent_at: datetime = T0,
    answers: list[dict[str, Any]] | None = None,
) -> bytes:
    return json.dumps(
        {
            "schema": "teufelsberg.heartbeat/1",
            "instance": instance,
            "boot": boot,
            "version": version,
            "counter": counter,
            "sent_at": sent_at.isoformat(),
            "interval_s": 60,
            "chains": {
                k: {"seq": s, "head": h}
                for k, (s, h) in (chains or {"global": (10, HEAD_A)}).items()
            },
            "sites": {"default": {"level": 1, "confidence": "ok"}},
            "certificate": certificate,
            "signals": signals or [],
            "answers": answers or [],
        }
    ).encode()


async def send(sentinel: Sentinel, clock: Clock, body: bytes, secret: str = SECRET) -> int:
    stamp = str(int(clock.now.timestamp()))
    return await sentinel.receive(body, stamp, sign(secret.encode(), stamp, body))


# --- heartbeats --------------------------------------------------------------------------


async def test_a_signed_heartbeat_is_taken(make: Callable[..., Any]) -> None:
    sentinel, clock, hook = make()
    assert await send(sentinel, clock, heartbeat(0)) == 200
    assert sentinel.state.last_at == T0.isoformat()
    assert hook.received == []  # the first heartbeat is no news


async def test_forged_stale_replayed_or_broken_heartbeats_are_refused(
    make: Callable[..., Any],
) -> None:
    sentinel, clock, _hook = make()
    assert await send(sentinel, clock, heartbeat(0), secret="not-the-secret-at-all") == 401
    old = str(int((clock.now - timedelta(minutes=10)).timestamp()))
    body = heartbeat(0)
    assert await sentinel.receive(body, old, sign(SECRET.encode(), old, body)) == 401
    assert await send(sentinel, clock, b"{not json") == 422
    assert await send(sentinel, clock, heartbeat(5)) == 200
    assert await send(sentinel, clock, heartbeat(5)) == 409  # replayed
    assert await send(sentinel, clock, heartbeat(4)) == 409
    assert await send(sentinel, clock, b"x" * (65 * 1024)) == 413
    assert sentinel.state.rejected == 5


async def test_silence_is_an_alarm_once_and_resolves(make: Callable[..., Any]) -> None:
    sentinel, clock, hook = make()
    await sentinel.tick()
    clock.advance(200)
    await sentinel.tick()  # never heard since the sentinel started
    assert hook.kinds() == ["silent"]
    await send(sentinel, clock, heartbeat(0))
    clock.advance(170)
    await sentinel.tick()
    clock.advance(20)
    await sentinel.tick()
    clock.advance(60)
    await sentinel.tick()
    assert hook.kinds() == ["silent", "resumed", "silent"]
    assert hook.received[0]["severity"] == "alarm"
    assert hook.received[0]["schema"] == "teufelsberg.sentinel/1"


async def test_rebuilt_chains_are_alarms_until_cleared(make: Callable[..., Any]) -> None:
    sentinel, clock, hook = make()
    chains = {"global": (10, HEAD_A), "site-1": (5, HEAD_A), "site-2": (7, HEAD_A)}
    await send(sentinel, clock, heartbeat(0, chains=chains))
    later = {"global": (9, HEAD_B), "site-1": (5, HEAD_B)}  # back, rewritten, gone
    await send(sentinel, clock, heartbeat(1, chains=later))
    assert sorted(hook.kinds()) == ["chain_missing", "chain_rewound", "chain_rewritten"]
    await send(sentinel, clock, heartbeat(2, chains=later))
    assert len(hook.received) == 3  # once while it lasts
    request_clear(sentinel.settings.state_dir, None)
    await sentinel.tick()
    assert sentinel.state.open == {}


async def test_restarts_warn_outside_maintenance_only(make: Callable[..., Any]) -> None:
    sentinel, clock, hook = make()
    await send(sentinel, clock, heartbeat(0))
    await send(sentinel, clock, heartbeat(0, boot="boot-0002", version="0.3.0"))
    assert hook.kinds() == ["restarted", "version_changed"]
    store.set_maintenance(sentinel.settings.state_dir, clock.now + timedelta(minutes=30))
    await send(
        sentinel, clock, heartbeat(0, boot="boot-0003", version="0.3.1", certificate="CC:DD")
    )
    assert len(hook.received) == 2


async def test_another_instance_is_an_alarm(make: Callable[..., Any]) -> None:
    sentinel, clock, hook = make()
    await send(sentinel, clock, heartbeat(0))
    await send(sentinel, clock, heartbeat(0, boot="boot-0009", instance="instance-0099"))
    assert hook.kinds() == ["instance_changed"]


async def test_actions_on_seetact_are_forwarded_and_decoys_are_critical(
    make: Callable[..., Any],
) -> None:
    sentinel, clock, hook = make()
    signals = [
        {"type": "seetact.decoy.used", "sites": ["north", "south"], "count": 1},
        {"type": "seetact.admin.created", "sites": ["north"], "count": 1},
    ]
    await send(sentinel, clock, heartbeat(0, signals=signals))
    assert [(r["kind"], r["severity"]) for r in hook.received] == [
        ("signal", "critical"),
        ("signal", "alarm"),
    ]
    assert hook.received[0]["details"]["sites"] == ["north", "south"]


async def test_deliveries_are_retried_then_given_up(make: Callable[..., Any]) -> None:
    sentinel, clock, hook = make()
    hook.status = 503
    await send(sentinel, clock, heartbeat(0))
    clock.advance(200)
    await sentinel.tick()
    (row,) = sentinel.state.outbox
    assert row["attempts"] == 1
    assert row["last_error"] == "http_503"
    hook.status = 200
    clock.advance(31)
    await sentinel.deliver()
    assert sentinel.state.outbox == []
    assert hook.kinds() == ["silent"]
    hook.status = 500
    clock.advance(10)
    await send(sentinel, clock, heartbeat(1))  # "resumed", which nobody takes
    clock.advance(25 * 3600)
    await sentinel.deliver()
    assert sentinel.state.failed >= 1


async def test_the_state_survives_a_restart(make: Callable[..., Any]) -> None:
    sentinel, clock, _hook = make()
    await send(sentinel, clock, heartbeat(7))
    again, clock2, _ = make()
    clock2.now = clock.now
    assert await send(again, clock2, heartbeat(7)) == 409
    assert again.state.chains == {"global": [10, HEAD_A]}


async def test_an_optional_report_says_it_is_watching(make: Callable[..., Any]) -> None:
    sentinel, clock, hook = make(report_every_h=24)
    await send(sentinel, clock, heartbeat(0))
    await sentinel.tick()
    clock.advance(3600)
    await sentinel.tick()
    clock.advance(24 * 3600)
    await send(sentinel, clock, heartbeat(1))
    await sentinel.tick()
    reports = [r for r in hook.received if r["kind"] == "report"]
    assert [r["details"]["seq"] for r in reports] == [1, 2]


def test_the_http_service(make: Callable[..., Any]) -> None:
    sentinel, clock, _hook = make()
    clock.now = datetime.now(UTC)
    app = create_sentinel_app(sentinel, loop=False)
    with TestClient(app) as client:
        body = heartbeat(0, sent_at=clock.now)
        stamp = str(int(clock.now.timestamp()))
        r = client.post(
            "/heartbeat",
            content=body,
            headers={TIMESTAMP_HEADER: stamp, SIGNATURE_HEADER: sign(SECRET.encode(), stamp, body)},
        )
        assert r.status_code == 200
        assert client.post("/heartbeat", content=body).status_code == 401
        assert client.get("/healthz").json()["last_heartbeat"] is not None
        assert client.get("/").status_code == 404


# --- configuration and isolation ---------------------------------------------------------


def test_the_configuration_is_checked(config: Path) -> None:
    base = load(config).model_dump()
    with pytest.raises(ValueError, match="https"):
        SentinelSettings.model_validate(
            {**base, "channels": [{**base["channels"][0], "url": "http://192.0.2.9/h"}]}
        )
    with pytest.raises(ValueError, match="at least 1"):
        SentinelSettings.model_validate({**base, "channels": []})
    with pytest.raises(ValueError, match="unique"):
        SentinelSettings.model_validate({**base, "channels": base["channels"] * 2})
    Path(base["secret_file"]).write_text("short", encoding="utf-8")
    with pytest.raises(SentinelConfigError, match="16 characters"):
        Sentinel(load(config))


def test_the_sentinel_never_loads_seetacts_data_layer() -> None:
    code = (
        "import sys\n"
        "import teufelsberg.sentinel.service, teufelsberg.sentinel.config\n"
        "bad = [m for m in sys.modules if m.startswith(("
        "'teufelsberg.db', 'teufelsberg.vault', 'teufelsberg.evidence', 'sqlalchemy'))]\n"
        "print(bad)\n"
        "sys.exit(1 if bad else 0)\n"
    )
    result = subprocess.run(  # noqa: S603 - our own interpreter and code
        [sys.executable, "-c", code], capture_output=True, text=True, check=False
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_the_command_line_on_the_sentinels_node(
    config: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    args = ["sentinel", "--sentinel-config", str(config)]
    assert main([*args, "status"]) == 0
    assert "last heartbeat: never" in capsys.readouterr().out
    assert main([*args, "maintenance", "30m"]) == 0
    assert "maintenance until" in capsys.readouterr().out
    assert main([*args, "status"]) == 0
    assert "maintenance until" in capsys.readouterr().out
    assert main([*args, "clear"]) == 0
    with pytest.raises(SystemExit):
        main([*args, "maintenance", "soon"])
    assert main(["sentinel", "--sentinel-config", str(config.parent / "none.yaml"), "status"]) == 2


def test_the_container_health_check_finds_the_sentinel(
    config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from teufelsberg import healthcheck

    monkeypatch.setenv("SEETACT_SENTINEL_CONFIG", str(config))
    assert healthcheck._port() == 8090


def test_the_example_configuration_is_valid() -> None:
    cfg = load(Path(__file__).parent.parent / "config.sentinel.example.yaml")
    assert cfg.report_every_h is None
    assert [c.name for c in cfg.channels] == ["phone"]
