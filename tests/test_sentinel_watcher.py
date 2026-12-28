"""The sentinel's beacon and the watcher (ADR 0065)."""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx2 as httpx
import pytest
from starlette.testclient import TestClient

from teufelsberg.__main__ import main
from teufelsberg.sentinel import beacon
from teufelsberg.sentinel.config import SentinelSettings, WatcherSettings, load_watcher
from teufelsberg.sentinel.service import Sentinel
from teufelsberg.sentinel.watcher import Watcher, create_watcher_app

from .test_sentinel import HOOK_SECRET, SECRET, T0, Clock, Hook

BEACON_SECRET = "beacon-secret-sentinel-watcher-01"


@pytest.fixture
def files(tmp_path: Path) -> Path:
    (tmp_path / "s").write_text(SECRET, encoding="utf-8")
    (tmp_path / "b").write_text(BEACON_SECRET, encoding="utf-8")
    (tmp_path / "h").write_text(HOOK_SECRET, encoding="utf-8")
    (tmp_path / "inbox").mkdir()
    return tmp_path


def _watcher(files: Path, **kw: Any) -> tuple[Watcher, Clock, Hook]:
    cfg = WatcherSettings.model_validate(
        {
            "secret_file": files / "b",
            "state_dir": files / "wstate",
            "inbox": files / "inbox",
            "channels": [
                {"name": "family", "url": "https://hooks.example.com/w", "secret_file": files / "h"}
            ],
            **kw,
        }
    )
    clock, hook = Clock(), Hook()
    return Watcher(cfg, transport=httpx.MockTransport(hook.handler), clock=clock), clock, hook


def _line(seq: int, at: Any = T0, boot: str = "0a1b2c3d", secret: str = BEACON_SECRET) -> str:
    return beacon.make(secret.encode(), beacon.Beacon(boot, seq, int(at.timestamp()), 0))


# --- the beacon ---------------------------------------------------------------------------


def test_the_beacon_is_short_signed_and_found_anywhere() -> None:
    line = _line(1842)
    assert len(line) <= 100
    assert beacon.read(BEACON_SECRET.encode(), line) == beacon.Beacon(
        "0a1b2c3d", 1842, int(T0.timestamp()), 0
    )
    assert beacon.read(b"the-heartbeat-secret-is-not-it!", line) is None
    assert beacon.read(BEACON_SECRET.encode(), line.replace(" 1842 ", " 1843 ")) is None
    assert beacon.find(json.dumps({"kind": "beacon", "short": line})) == line
    assert beacon.find(f"+CMT: radio\r\n{line}\r\n") == line


async def test_the_sentinel_sends_its_beacon_only_on_the_watchers_channel(files: Path) -> None:
    clock, hook = Clock(), Hook()
    cfg = SentinelSettings.model_validate(
        {
            "secret_file": files / "s",
            "state_dir": files / "sstate",
            "watcher": {"secret_file": files / "b", "channels": ["watcher"], "every_s": 300},
            "channels": [
                {
                    "name": "team",
                    "url": "https://hooks.example.com/team",
                    "secret_file": files / "h",
                },
                {
                    "name": "watcher",
                    "url": "https://watcher.example.com/beacon",
                    "secret_file": files / "h",
                    "only_beacons": True,
                },
            ],
        }
    )
    seen: list[tuple[str, dict[str, Any]]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.url.host, json.loads(request.content)))
        return httpx.Response(200)

    sentinel = Sentinel(cfg, transport=httpx.MockTransport(handler), clock=clock)
    await sentinel.tick()
    clock.advance(200)  # silence: an alert, never on the watcher's channel
    await sentinel.tick()
    clock.advance(120)
    await sentinel.tick()
    beacons = [d for host, d in seen if d["kind"] == "beacon"]
    assert {host for host, d in seen if d["kind"] == "beacon"} == {"watcher.example.com"}
    assert {host for host, d in seen if d["kind"] != "beacon"} == {"hooks.example.com"}
    assert [beacon.read(BEACON_SECRET.encode(), d["short"]).seq for d in beacons] == [1, 2]  # type: ignore[union-attr]
    del hook


def test_beacon_settings_are_checked(files: Path) -> None:
    base = {
        "secret_file": files / "s",
        "channels": [
            {
                "name": "w",
                "url": "https://x.example.com",
                "secret_file": files / "h",
                "only_beacons": True,
            }
        ],
    }
    with pytest.raises(ValueError, match="carry alerts"):
        SentinelSettings.model_validate(base)
    with pytest.raises(ValueError, match="no channel"):
        SentinelSettings.model_validate(
            {
                **base,
                "channels": [
                    {"name": "t", "url": "https://x.example.com", "secret_file": files / "h"}
                ],
                "watcher": {"secret_file": files / "b", "channels": ["nope"]},
            }
        )


# --- the watcher --------------------------------------------------------------------------


async def test_silence_is_an_alarm_and_a_beacon_resolves_it(files: Path) -> None:
    watcher, clock, hook = _watcher(files)
    await watcher.tick()
    clock.advance(901)
    await watcher.tick()
    assert hook.kinds() == ["silent"]
    assert await watcher.receive(_line(1, clock.now)) == 204
    assert hook.kinds() == ["silent", "resumed"]
    clock.advance(600)
    await watcher.tick()
    assert hook.kinds() == ["silent", "resumed"]


async def test_wrong_replayed_or_stale_beacons_are_refused(files: Path) -> None:
    watcher, clock, _hook = _watcher(files)
    assert await watcher.receive(_line(1, clock.now, secret="not-the-beacon-secret-at-all")) == 401
    assert await watcher.receive(_line(5, clock.now)) == 204
    assert await watcher.receive(_line(5, clock.now)) == 409
    assert await watcher.receive(_line(6, clock.now - timedelta(hours=1))) == 409
    assert await watcher.receive("an alert of the sentinel's, not a beacon") == 204
    assert watcher.state.rejected == 3


async def test_a_restart_and_lost_beacons_are_warnings(files: Path) -> None:
    watcher, clock, hook = _watcher(files)
    await watcher.receive(_line(1, clock.now))
    await watcher.receive(_line(2, clock.now))
    await watcher.receive(_line(4, clock.now))  # one lost: a radio loses some
    assert hook.received == []
    await watcher.receive(_line(8, clock.now))
    await watcher.receive(_line(9, clock.now, boot="ffff0000"))
    assert hook.kinds() == ["beacons_lost", "sentinel_restarted"]


async def test_beacons_dropped_in_the_inbox_are_read(files: Path) -> None:
    watcher, clock, _hook = _watcher(files)
    (files / "inbox" / "msg-1.txt").write_text(
        f"radio frame\n{_line(1, clock.now)}\n", encoding="utf-8"
    )
    (files / "inbox" / ".writing").write_text(_line(2, clock.now), encoding="utf-8")
    await watcher.tick()
    assert watcher.state.sentinel_seq == 1
    assert sorted(p.name for p in (files / "inbox").iterdir()) == [".writing"]


def test_the_http_side(files: Path) -> None:
    watcher, clock, _hook = _watcher(files)
    from datetime import UTC, datetime

    clock.now = datetime.now(UTC)
    with TestClient(create_watcher_app(watcher, loop=False)) as client:
        body = json.dumps(
            {"schema": "teufelsberg.sentinel/1", "kind": "beacon", "short": _line(1, clock.now)}
        )
        assert client.post("/beacon", content=body).status_code == 204
        assert client.get("/healthz").json()["last_beacon"] is not None
        assert client.post("/beacon", content="x" * 9000).status_code == 413


async def test_the_state_survives_a_restart(files: Path) -> None:
    watcher, clock, _hook = _watcher(files)
    await watcher.receive(_line(3, clock.now))
    again, clock2, _ = _watcher(files)
    clock2.now = clock.now
    assert await again.receive(_line(3, clock.now)) == 409


async def test_sentinel_to_watcher_end_to_end(files: Path) -> None:
    w_clock, w_hook = Clock(), Hook()
    watcher, _, _ = _watcher(files)
    watcher.clock = w_clock
    watcher.transport = httpx.MockTransport(w_hook.handler)
    app = create_watcher_app(watcher, loop=False)
    cfg = SentinelSettings.model_validate(
        {
            "secret_file": files / "s",
            "state_dir": files / "sstate",
            "watcher": {"secret_file": files / "b", "channels": ["watcher"], "every_s": 300},
            "channels": [
                {
                    "name": "team",
                    "url": "https://hooks.example.com/team",
                    "secret_file": files / "h",
                },
                {
                    "name": "watcher",
                    "url": "https://watcher.example.com/beacon",
                    "secret_file": files / "h",
                    "only_beacons": True,
                },
            ],
        }
    )
    s_clock = Clock()

    team = httpx.MockTransport(lambda r: httpx.Response(200))
    to_watcher = httpx.ASGITransport(app=app)

    class Route(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            target = to_watcher if request.url.host == "watcher.example.com" else team
            return await target.handle_async_request(request)

    sentinel = Sentinel(cfg, transport=Route(), clock=s_clock)
    for _ in range(3):
        await sentinel.tick()
        s_clock.advance(300)
        w_clock.advance(300)
        await watcher.tick()
    assert watcher.state.sentinel_seq == 3
    assert w_hook.received == []
    w_clock.advance(901)  # the sentinel goes quiet
    await watcher.tick()
    assert w_hook.kinds() == ["silent"]


def test_the_watcher_never_loads_seetacts_data_layer() -> None:
    code = (
        "import sys\n"
        "import teufelsberg.sentinel.watcher\n"
        "bad = [m for m in sys.modules if m.startswith(("
        "'teufelsberg.db', 'teufelsberg.vault', 'teufelsberg.evidence', 'sqlalchemy'))]\n"
        "print(bad)\n"
        "sys.exit(1 if bad else 0)\n"
    )
    result = subprocess.run(  # noqa: S603 - our own interpreter and code
        [sys.executable, "-c", code], capture_output=True, text=True, check=False
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_the_example_and_the_command_line(
    files: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    example = load_watcher(Path(__file__).parent.parent / "config.watcher.example.yaml")
    assert example.silence_after_s == 900
    cfg = files / "watcher.yaml"
    cfg.write_text(
        json.dumps(
            {
                "secret_file": str(files / "b"),
                "state_dir": str(files / "wstate"),
                "channels": [
                    {
                        "name": "family",
                        "url": "https://hooks.example.com/w",
                        "secret_file": str(files / "h"),
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    assert main(["watcher", "--watcher-config", str(cfg), "status"]) == 0
    assert "last beacon: never" in capsys.readouterr().out
    assert main(["watcher", "--watcher-config", str(files / "none.yaml"), "status"]) == 2
    from teufelsberg import healthcheck

    monkeypatch.setenv("SEETACT_WATCHER_CONFIG", str(cfg))
    assert healthcheck._port() == 8091
