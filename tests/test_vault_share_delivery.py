"""The sentinel's share of a split vault key (ADR 0069): kept sealed, given to one start of
seetact, kept back after a compromise until a person releases it."""

from __future__ import annotations

import asyncio
import json
import os
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx2 as httpx
import pytest
from pydantic import SecretStr
from starlette.testclient import TestClient

from teufelsberg.__main__ import main
from teufelsberg.config import SentinelLinkSettings
from teufelsberg.sentinel import state as store
from teufelsberg.sentinel.config import load
from teufelsberg.sentinel.protocol import sign
from teufelsberg.sentinel.service import Sentinel, create_sentinel_app, request_release
from teufelsberg.sentinel.sharing import SHARE_FILE, SharingError, new_requester, open_from
from teufelsberg.sentinel_link import ask_share
from teufelsberg.shares import combine, decode, encode, split

SECRET = "shared-secret-between-both-0123"
KEY = bytes.fromhex("11" * 32)  # test-only key
A, B, C = (encode(s, KEY) for s in split(KEY))
BOOT = "b007" * 8


class Clock:
    def __init__(self) -> None:
        self.now = datetime.now(UTC).replace(microsecond=0)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)


@pytest.fixture
def config(tmp_path: Path) -> Path:
    (tmp_path / "secret").write_text(SECRET + "\n", encoding="utf-8")
    path = tmp_path / "sentinel.yaml"
    path.write_text(
        json.dumps(
            {
                "secret_file": str(tmp_path / "secret"),
                "state_dir": str(tmp_path / "state"),
                "channels": [{"kind": "spool", "name": "box", "directory": str(tmp_path / "box")}],
            }
        ),
        encoding="utf-8",
    )
    return path


def _import(config: Path, tmp_path: Path, text: str = B) -> int:
    f = tmp_path / "share.txt"
    f.write_text(text + "\n", encoding="utf-8")
    return main(["sentinel", "--sentinel-config", str(config), "share", "import", "--file", str(f)])


@pytest.fixture
def make(config: Path, tmp_path: Path) -> Callable[..., tuple[Sentinel, Clock]]:
    def _make(*, with_share: bool = True) -> tuple[Sentinel, Clock]:
        if with_share and not (tmp_path / "state" / SHARE_FILE).exists():
            assert _import(config, tmp_path) == 0
        clock = Clock()
        return Sentinel(load(config), clock=clock), clock

    return _make


def _alerts(tmp_path: Path) -> list[str]:
    box = tmp_path / "box"
    return [json.loads(p.read_text())["kind"] for p in sorted(box.glob("*.json"))]


def _link() -> SentinelLinkSettings:
    return SentinelLinkSettings(url="http://sentinel:8090/heartbeat", secret=SecretStr(SECRET))


def _ask(sentinel: Sentinel, boot: str = BOOT) -> tuple[str | None, str]:
    transport = httpx.ASGITransport(app=create_sentinel_app(sentinel, loop=False))
    return asyncio.run(ask_share(_link(), boot, transport=transport))


async def _beat(sentinel: Sentinel, clock: Clock, boot: str, counter: int, **extra: Any) -> int:
    body = json.dumps(
        {
            "schema": "teufelsberg.heartbeat/1",
            "instance": "instance-0001",
            "boot": boot,
            "version": "0.2.0",
            "counter": counter,
            "sent_at": clock.now.isoformat(),
            "interval_s": 60,
            "chains": {"global": {"seq": 10, "head": "a" * 64}},
            "sites": {},
            "signals": extra.get("signals", []),
            "answers": [],
        }
    ).encode()
    stamp = str(int(clock.now.timestamp()))
    return await sentinel.receive(body, stamp, sign(SECRET.encode(), stamp, body))


# --- kept on the sentinel's node -------------------------------------------------------------


def test_share_b_is_kept_sealed_and_only_b(
    config: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _import(config, tmp_path, A) == 1
    assert "share A" in capsys.readouterr().err
    assert _import(config, tmp_path, B[:-2] + "00") == 1  # damaged
    assert _import(config, tmp_path) == 0
    stored = (tmp_path / "state" / SHARE_FILE).read_text()
    assert decode(B)[0].data.hex() not in stored
    assert oct((tmp_path / "state" / SHARE_FILE).stat().st_mode & 0o777) == "0o600"
    capsys.readouterr()
    assert main(["sentinel", "--sentinel-config", str(config), "status"]) == 0
    assert "vault share: kept" in capsys.readouterr().out


def test_a_share_kept_under_another_secret_stops_the_sentinel(
    make: Callable[..., tuple[Sentinel, Clock]], config: Path, tmp_path: Path
) -> None:
    make()  # imports the share
    (tmp_path / "secret").write_text("another-secret-of-the-sentinel-01\n", encoding="utf-8")
    from teufelsberg.sentinel.config import SentinelConfigError

    with pytest.raises(SentinelConfigError, match="vault share"):
        Sentinel(load(config))


# --- given to one start --------------------------------------------------------------------


def test_a_start_gets_share_b_and_opens_the_key(
    make: Callable[..., tuple[Sentinel, Clock]], tmp_path: Path
) -> None:
    sentinel, _clock = make()
    share, why = _ask(sentinel)
    assert why == "ok"
    assert share == B
    own, check = decode(A)
    assert combine([own, decode(share)[0]], check=check) == KEY
    asyncio.run(sentinel.deliver())
    assert _alerts(tmp_path) == ["share_delivered"]
    _ask(sentinel)  # the same start again: no second report
    asyncio.run(sentinel.deliver())
    assert _alerts(tmp_path) == ["share_delivered"]


def test_the_answer_opens_only_for_the_start_that_asked() -> None:
    from teufelsberg.sentinel.sharing import seal_for

    mine, public = new_requester()
    other, _ = new_requester()
    answer = seal_for(public, BOOT, B)
    assert open_from(mine, BOOT, answer) == B
    with pytest.raises(SharingError):
        open_from(other, BOOT, answer)  # recorded or replayed: useless to anyone else
    with pytest.raises(SharingError):
        open_from(mine, "f" * 32, answer)  # bound to the start's id


def test_without_a_share_or_the_secret_nothing_is_given(
    make: Callable[..., tuple[Sentinel, Clock]],
) -> None:
    sentinel, clock = make(with_share=False)
    assert _ask(sentinel) == (None, "none")
    body = json.dumps({"schema": "teufelsberg.share-request/1"}).encode()
    stamp = str(int(clock.now.timestamp()))
    status, reply, _h = asyncio.run(
        sentinel.share(body, stamp, sign(b"not-the-shared-secret", stamp, body))
    )
    assert status == 401
    assert reply is None


# --- kept back after a compromise ---------------------------------------------------------------


def test_a_used_decoy_keeps_the_share_back_until_a_person_releases_it(
    make: Callable[..., tuple[Sentinel, Clock]], config: Path, tmp_path: Path
) -> None:
    sentinel, clock = make()
    decoy = [{"type": "seetact.decoy.used", "sites": ["home"], "count": 1}]
    assert asyncio.run(_beat(sentinel, clock, BOOT, 1, signals=decoy)) == 200
    assert "share_withheld" in _alerts(tmp_path)
    # the start that beat is gone (its last heartbeat ten minutes ago); a new one asks
    sentinel.state.last_at = (clock.now - timedelta(minutes=10)).isoformat()
    assert _ask(sentinel, "c0de" * 8) == (None, "withheld")
    assert main(["sentinel", "--sentinel-config", str(config), "release"]) == 0
    asyncio.run(sentinel.tick())
    assert "share_released" in _alerts(tmp_path)
    share, why = _ask(sentinel, "c0de" * 8)
    assert (share, why) == (B, "ok")


@pytest.mark.parametrize(
    "alarm",
    ["chain_rewound", "chain_history_rewritten", "instance_changed", "unanswered", "trap"],
)
def test_signs_of_compromise_keep_it_back(
    make: Callable[..., tuple[Sentinel, Clock]], alarm: str
) -> None:
    from teufelsberg.sentinel.monitor import Alert

    sentinel, clock = make()
    sentinel._enqueue([Alert(alarm, "alarm", "test", clock.now)])
    assert sentinel.state.share_withheld is not None
    assert sentinel.state.share_withheld["reason"] == alarm


def test_ordinary_warnings_do_not_keep_it_back(
    make: Callable[..., tuple[Sentinel, Clock]],
) -> None:
    from teufelsberg.sentinel.monitor import Alert

    sentinel, clock = make()
    for kind in ("restarted", "version_changed", "silent", "certificate_changed"):
        sentinel._enqueue([Alert(kind, "warning", "test", clock.now)])
    assert sentinel.state.share_withheld is None


def test_a_second_seetact_beside_the_first_never_gets_it(
    make: Callable[..., tuple[Sentinel, Clock]], tmp_path: Path
) -> None:
    sentinel, clock = make()
    asyncio.run(_beat(sentinel, clock, BOOT, 1))
    other = "c0de" * 8
    assert _ask(sentinel, other) == (None, "busy")
    # the first keeps beating; the second has been asking for six minutes
    assert sentinel.state.share_busy is not None
    sentinel.state.share_busy["since"] = (clock.now - timedelta(minutes=6)).isoformat()
    asyncio.run(_beat(sentinel, clock, BOOT, 2))
    assert _ask(sentinel, other) == (None, "busy")
    asyncio.run(sentinel.deliver())
    assert "share_two_starts" in _alerts(tmp_path)


def test_a_restart_waits_for_the_old_start_to_stop(
    make: Callable[..., tuple[Sentinel, Clock]],
) -> None:
    sentinel, clock = make()
    asyncio.run(_beat(sentinel, clock, BOOT, 1))
    new = "c0de" * 8
    assert _ask(sentinel, new) == (None, "busy")
    clock.advance(2 * 60 + 20)  # the old start sent nothing more: it stopped
    assert _ask(sentinel, new) == (B, "ok")


# --- seetact waits for it -----------------------------------------------------------------------


def test_a_split_seetact_starts_once_the_sentinel_gives_its_share(
    tmp_path: Path, db_url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    from teufelsberg import app as app_module
    from teufelsberg.app import create_app
    from teufelsberg.config import load_settings

    for var in list(os.environ):
        if var.startswith(("TEUFELSBERG_", "SEETACT_")):
            monkeypatch.delenv(var)
    monkeypatch.setenv("SEETACT_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("SEETACT_DATABASE__URL", db_url)
    key_file = tmp_path / "key"
    key_file.write_text(KEY.hex(), encoding="utf-8")
    monkeypatch.setenv("SEETACT_SECRETS__VAULT_KEY_FILE", str(key_file))
    assert main(["migrate"]) == 0
    assert main(["verify"]) == 0
    monkeypatch.delenv("SEETACT_SECRETS__VAULT_KEY_FILE")
    (tmp_path / "a").write_text(A, encoding="utf-8")
    (tmp_path / "s").write_text(SECRET, encoding="utf-8")
    monkeypatch.setenv("SEETACT_SECRETS__VAULT_SHARE_FILE", str(tmp_path / "a"))
    monkeypatch.setenv("SEETACT_SENTINEL__URL", "http://sentinel:8090/heartbeat")
    monkeypatch.setenv("SEETACT_SENTINEL__SECRET_FILE", str(tmp_path / "s"))
    answers = iter([(None, "withheld"), (B, "ok")])
    gate = {"open": False}

    async def fake_ask(settings: Any, boot: str, **_: Any) -> tuple[str | None, str]:
        if not gate["open"]:
            return None, "withheld"
        return next(answers, (B, "ok"))

    monkeypatch.setattr(app_module, "ask_share", fake_ask)
    monkeypatch.setattr(app_module, "SHARE_RETRY_S", 0.05)
    with TestClient(create_app(load_settings(None))) as c:
        r = c.get("/readyz")
        assert r.status_code == 503
        assert "release it" in r.text
        gate["open"] = True
        for _ in range(200):
            if c.get("/readyz").status_code == 200:
                break
            asyncio.run(asyncio.sleep(0.05))
        assert c.get("/readyz").status_code == 200
        rt = c.app.state.runtime  # type: ignore[attr-defined]
        assert not rt.vault.locked
        from sqlalchemy import select

        from teufelsberg.db.models import AuditEntry

        from .ingest_support import call

        async def actions() -> list[str]:
            async with rt.sessionmaker() as s:
                return list((await s.scalars(select(AuditEntry.action))).all())

        for _ in range(50):
            if "vault.share_received" in call(c, actions):
                break
            asyncio.run(asyncio.sleep(0.05))
        assert "vault.share_received" in call(c, actions)


def test_release_with_nothing_kept_back(
    make: Callable[..., tuple[Sentinel, Clock]], config: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    make()
    assert main(["sentinel", "--sentinel-config", str(config), "release"]) == 0
    assert "nothing to release" in capsys.readouterr().out
    assert store.load(load(config).state_dir).share_withheld is None
    request_release(load(config).state_dir)  # harmless
