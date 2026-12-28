"""The sentinel's trap and the decoy source credential (ADR 0065): keys decrypted from a
stolen database lead to the trap, and trying them raises a critical alert."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import httpx2 as httpx
import pytest
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import Source, SourceCredential
from teufelsberg.decoys import DecoyError, create_decoy_source, is_decoy_source
from teufelsberg.sentinel.config import SentinelSettings
from teufelsberg.sentinel.service import Sentinel, create_trap_app
from teufelsberg.sentinel.short import short

from .conftest import csrf_header, login
from .ingest_support import call, runtime_of
from .test_self_signals import _events, _run
from .test_sentinel import HOOK_SECRET, SECRET, Clock, Hook

TRAP = "https://misp.example.com"


@pytest.fixture
def trapped(tmp_path: Path) -> Callable[..., tuple[Sentinel, Clock, Hook]]:
    (tmp_path / "s").write_text(SECRET, encoding="utf-8")
    (tmp_path / "h").write_text(HOOK_SECRET, encoding="utf-8")

    def _make(**trap: Any) -> tuple[Sentinel, Clock, Hook]:
        cfg = SentinelSettings.model_validate(
            {
                "secret_file": tmp_path / "s",
                "state_dir": tmp_path / "state",
                "trap": trap,
                "channels": [
                    {
                        "name": "team",
                        "url": "https://hooks.example.com/x",
                        "secret_file": tmp_path / "h",
                    }
                ],
            }
        )
        clock, hook = Clock(), Hook()
        return Sentinel(cfg, transport=httpx.MockTransport(hook.handler), clock=clock), clock, hook

    return _make


# --- the trap ----------------------------------------------------------------------------


def test_the_trap_configuration_is_checked(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="both"):
        SentinelSettings.model_validate(
            {
                "secret_file": tmp_path / "s",
                "trap": {"tls_cert_file": tmp_path / "c.pem"},
                "channels": [
                    {"name": "t", "url": "https://x.example.com", "secret_file": tmp_path / "h"}
                ],
            }
        )


async def test_a_call_to_the_trap_is_critical_and_counted(trapped: Callable[..., Any]) -> None:
    sentinel, clock, hook = trapped()
    path = "/a1b2c3d4e5f6/attributes/restSearch"
    assert await sentinel.trap_hit("203.0.113.7", "POST", path) == 401
    (alert,) = hook.received
    assert alert["kind"] == "trap"
    assert alert["severity"] == "critical"
    assert alert["details"]["decoy"] == "a1b2c3d4e5f6"
    assert alert["details"]["address"] == "203.0.113.7"  # in the full message
    assert "203.0.113.7" not in alert["short"]  # never in the short form
    assert "a1b2c3d4e5f6" in alert["short"]
    for _ in range(5):
        await sentinel.trap_hit("203.0.113.7", "POST", path)
    assert len(hook.received) == 1  # one alert per decoy every 15 minutes
    clock.advance(15 * 60)
    await sentinel.trap_hit("203.0.113.8", "GET", path)
    assert len(hook.received) == 2
    assert hook.received[-1]["details"]["count"] == 6


async def test_the_trap_has_a_ceiling(trapped: Callable[..., Any]) -> None:
    sentinel, _clock, _hook = trapped(per_minute=2)
    codes = [await sentinel.trap_hit("203.0.113.7", "GET", "/x") for _ in range(3)]
    assert codes == [401, 401, 429]


def test_the_trap_answers_every_path_the_same(trapped: Callable[..., Any]) -> None:
    sentinel, _clock, hook = trapped()
    with TestClient(create_trap_app(sentinel)) as client:
        for method, path in [("GET", "/"), ("POST", "/abc/events"), ("DELETE", "/x/y/z")]:
            r = client.request(method, path, content=b"key=stolen" * 100)
            assert r.status_code == 401
            assert r.json() == {"error": "invalid credentials"}
    assert {a["details"]["decoy"] for a in hook.received} == {"unknown", "abc", "x"}
    assert "stolen" not in str(hook.received)  # the body is never read


def test_the_short_form_of_a_trap_alert() -> None:
    payload = {
        "kind": "trap",
        "severity": "critical",
        "at": "2026-12-12T23:00:00+00:00",
        "details": {"decoy": "a1b2c3", "address": "203.0.113.7", "path": "/a1b2c3/x"},
    }
    text = short(payload, "abcd")
    assert text == "SEETACT CRIT trap a1b2c3 23:00Z id=abcd"


# --- the decoy source on seetact's side -------------------------------------------------


@pytest.fixture
def linked(make_settings: Callable[..., Settings], secret_file: Path) -> Iterator[TestClient]:
    settings = make_settings(
        sites=[{"name": "default", "internal_networks": ["192.0.2.0/24"]}],
        sources=[{"name": "echo", "plugin": "echo", "secret_file": secret_file}],
        sentinel={"url": "http://sentinel:8090/heartbeat", "secret": SECRET},
    )
    with TestClient(create_app(settings), client=("192.0.2.10", 1)) as client:
        yield client


def _decoy(client: TestClient, plugin: str = "misp-feed") -> str:
    rt = runtime_of(client)
    return call(  # type: ignore[no-any-return]
        client,
        lambda: create_decoy_source(
            rt.writer,
            rt.registry,
            SECRET.encode(),
            name="misp-prod",
            plugin=plugin,
            site="default",
            trap_url=TRAP,
        ),
    )


def test_a_decoy_source_is_paused_points_at_the_trap_and_looks_ordinary(linked: TestClient) -> None:
    marker = _decoy(linked)
    rt = runtime_of(linked)
    assert "misp-prod" not in rt.sources  # never started

    async def row() -> tuple[Source, list[str]]:
        async with rt.sessionmaker() as s:
            src = await s.scalar(select(Source).where(Source.config_ref == "misp-prod"))
            assert src is not None
            options = [
                c.option
                for c in await s.scalars(
                    select(SourceCredential).where(SourceCredential.source_id == src.id)
                )
            ]
            return src, options

    src, stored = call(linked, row)
    assert src.status == "disabled"
    assert src.origin == "runtime"  # like any source created from the API
    assert src.definition["options"]["url"] == f"{TRAP}/{marker}"
    assert stored == ["key_file"]
    assert is_decoy_source(src.plugin_state, src.id, SECRET.encode())
    assert not is_decoy_source(src.plugin_state, src.id, b"another-secret-entirely")
    login(linked)
    listed = {s["name"]: s["status"] for s in linked.get("/api/v1/sources").json()}
    assert listed["misp-prod"] == "disabled"  # a paused source among the others


def test_resuming_a_decoy_source_is_refused_and_reported(linked: TestClient) -> None:
    _decoy(linked)
    login(linked)
    linked.headers.update(csrf_header(linked))
    r = linked.patch("/api/v1/sources/misp-prod", json={"enabled": True})
    assert r.status_code == 409
    assert "misp-prod" not in runtime_of(linked).sources
    _run(linked)
    used = [e for e in _events(linked) if e[1] == "seetact.decoy.used"]
    assert {e[3]["decoy"] for e in used} == {"source"}


def test_only_tools_read_by_address_and_key_can_be_decoys(linked: TestClient) -> None:
    with pytest.raises(DecoyError, match="cannot be a decoy"):
        _decoy(linked, plugin="echo")
    rt = runtime_of(linked)
    with pytest.raises(DecoyError, match="https"):
        call(
            linked,
            lambda: create_decoy_source(
                rt.writer,
                rt.registry,
                SECRET.encode(),
                name="x",
                plugin="misp-feed",
                site="default",
                trap_url="http://trap",
            ),
        )


def test_a_decoy_source_needs_the_sentinel(
    tmp_path: Path, db_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import os

    from teufelsberg.__main__ import main

    from .conftest import VAULT_KEY

    for var in list(os.environ):
        if var.startswith(("TEUFELSBERG_", "SEETACT_")):
            monkeypatch.delenv(var)
    monkeypatch.setenv("SEETACT_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("SEETACT_DATABASE__URL", db_url)
    monkeypatch.setenv("SEETACT_SECRETS__VAULT_KEY", VAULT_KEY)
    assert main(["migrate"]) == 0
    args = [
        "decoy",
        "source",
        "--name",
        "x",
        "--plugin",
        "misp-feed",
        "--site",
        "default",
        "--trap-url",
        TRAP,
    ]
    assert main(args) == 1
    assert "needs the sentinel" in capsys.readouterr().err
    monkeypatch.setenv("SEETACT_SENTINEL__URL", "http://sentinel:8090/heartbeat")
    monkeypatch.setenv("SEETACT_SENTINEL__SECRET", SECRET)
    assert main(args) == 0
    assert "created, paused" in capsys.readouterr().out
    assert main(["decoy", "list"]) == 0
    assert "source" in capsys.readouterr().out
