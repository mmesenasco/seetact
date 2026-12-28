"""Start and stop stay fast, and the suite's speed-ups leave production values alone (ADR 0029)."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable

import pytest
from argon2 import PasswordHasher
from argon2.profiles import RFC_9106_LOW_MEMORY
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.auth import passwords
from teufelsberg.config import Settings

from .conftest import login


def test_stopping_does_not_wait_on_background_work(
    ingest_settings: Callable[..., Settings],
) -> None:
    """Background loops do database work right after start; stopping then must not
    cancel them mid-transaction and wait out the database lock (it took 30 s)."""
    settings = ingest_settings()
    for _ in range(5):
        with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
            assert c.get("/readyz").status_code == 200
            started = time.monotonic()
        assert time.monotonic() - started < 2.0


def test_a_loop_finishes_its_iteration_before_the_app_stops(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Stopping lets a loop finish the work it started (here a notification run) instead
    of cancelling it mid-transaction; the pause between iterations ends at once."""
    from teufelsberg.notify.outbox import Notifier

    finished: list[bool] = []

    async def slow_run_once(self: Notifier, now: object) -> int:
        await asyncio.sleep(0.3)
        finished.append(True)
        return 0

    monkeypatch.setattr(Notifier, "run_once", slow_run_once)
    with TestClient(create_app(settings), client=("192.0.2.10", 40000)) as c:
        assert c.get("/healthz").status_code == 200
        started = time.monotonic()
    assert finished == [True]
    assert time.monotonic() - started < 2.0


def test_a_restart_after_a_login_is_fast(settings: Settings) -> None:
    started = time.monotonic()
    with TestClient(create_app(settings), client=("192.0.2.10", 40000)) as c:
        assert login(c) == 303
    with TestClient(create_app(settings), client=("192.0.2.10", 40000)) as c:
        assert login(c) == 303
    # Catches the 30-second shutdown hang it was written for; two starts take about 2 s,
    # and up to 5 s on a CI host shared by two runners, hence the margin.
    assert time.monotonic() - started < 10.0


def test_passwords_use_production_parameters(monkeypatch: pytest.MonkeyPatch) -> None:
    """The suite hashes with light parameters; the module itself keeps argon2-cffi's
    defaults (RFC 9106, low-memory profile)."""
    import importlib

    module = importlib.reload(passwords)
    try:
        hasher = module._hasher
        assert isinstance(hasher, PasswordHasher)
        expected = RFC_9106_LOW_MEMORY
        assert (hasher.time_cost, hasher.memory_cost, hasher.parallelism) == (
            expected.time_cost,
            expected.memory_cost,
            expected.parallelism,
        )
        assert hasher.verify(
            module.hash_password("a long enough password"), "a long enough password"
        )
    finally:
        light = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)
        monkeypatch.setattr(module, "_hasher", light)
        monkeypatch.setattr(module, "_DUMMY_HASH", light.hash("teufelsberg-dummy-password"))
