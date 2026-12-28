"""Decoy tokens and accounts (ADR 0065): never accepted, every use reported, level 4."""

from __future__ import annotations

import os
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg import decoys
from teufelsberg.__main__ import main
from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import ApiToken, NotificationOutbox
from teufelsberg.decoys import create_decoy_account, create_decoy_token

from .conftest import VAULT_KEY, login
from .ingest_support import call, runtime_of
from .test_self_signals import _events, _run


@pytest.fixture(autouse=True)
def _fresh_memory() -> Iterator[None]:
    decoys._recent.clear()
    yield
    decoys._recent.clear()


@pytest.fixture
def two(make_settings: Callable[..., Settings], secret_file: Path) -> Settings:
    return make_settings(
        sites=[
            {"name": "north", "internal_networks": ["192.0.2.0/24"]},
            {"name": "south", "internal_networks": ["198.51.100.0/24"]},
        ],
        sources=[
            {"name": "northecho", "plugin": "echo", "site": "north", "secret_file": secret_file},
        ],
        notifications=[
            {
                "name": "team",
                "kind": "webhook",
                "url": "https://hooks.example.com/seetact",
                "secret_file": secret_file,
            }
        ],
    )


def _client(settings: Settings, ip: str) -> TestClient:
    return TestClient(create_app(settings), client=(ip, 1))


def _decoy_token(c: TestClient) -> str:
    rt = runtime_of(c)
    _, raw = call(c, lambda: create_decoy_token(rt.writer, "admin", "backup-script", ["admin"]))
    return str(raw)


def _levels(c: TestClient) -> dict[str, tuple[int, str]]:
    return {x["site"]: (x["level"], x["confidence"]) for x in c.get("/api/v1/level").json()}


def _step(c: TestClient, when: datetime) -> None:
    service = runtime_of(c).engine_service
    assert service is not None
    call(c, lambda: service.step(when))


def _notices(c: TestClient) -> int:
    async def go() -> int:
        async with runtime_of(c).sessionmaker() as s:
            rows = await s.scalars(
                select(NotificationOutbox).where(NotificationOutbox.kind == "self")
            )
            return len(rows.all())

    return call(c, go)


def test_a_decoy_token_is_refused_reported_and_raises_the_level(two: Settings) -> None:
    with _client(two, "192.0.2.10") as c:
        raw = _decoy_token(c)
        _run(c)
        assert _events(c) == []  # creating a decoy is no signal, admin scope or not
        now = datetime.now(UTC)
        _step(c, now)
        login(c)
        before = _levels(c)
        r = c.get("/api/v1/level", headers={"Authorization": f"Bearer {raw}"})
        assert r.status_code == 401
        _run(c)
        events = _events(c)
        assert [(e[0], e[1]) for e in events] == [
            ("north", "seetact.decoy.used"),
            ("south", "seetact.decoy.used"),
        ]
        assert events[0][4] == "192.0.2.10"
        assert events[0][3]["decoy"] == "token"
        assert _notices(c) == 1
        _step(c, now + timedelta(seconds=30))
        after = _levels(c)
        for site, (level, confidence) in after.items():
            assert level >= 4, site
            assert confidence == before[site][1]  # seetact's own source is no sensor


def test_repeated_uses_grow_one_event(two: Settings) -> None:
    with _client(two, "192.0.2.10") as c:
        raw = _decoy_token(c)
        for _ in range(3):  # within a minute from one address: recorded once
            assert (
                c.get("/api/v1/level", headers={"Authorization": f"Bearer {raw}"}).status_code
                == 401
            )
        _run(c)
        assert [e[2] for e in _events(c)] == [1, 1]
        decoys._recent.clear()  # a minute later
        assert c.get("/api/v1/level", headers={"Authorization": f"Bearer {raw}"}).status_code == 401
        _run(c)
        assert [e[2] for e in _events(c)] == [2, 2]
        assert _notices(c) == 1


def test_a_revoked_decoy_is_silent(two: Settings) -> None:
    with _client(two, "192.0.2.10") as c:
        raw = _decoy_token(c)
        rt = runtime_of(c)

        async def revoke() -> None:
            async with rt.sessionmaker.begin() as s:
                token = await s.scalar(select(ApiToken).where(ApiToken.decoy.is_(True)))
                assert token is not None
                token.revoked_at = datetime.now(UTC)

        call(c, revoke)
        assert c.get("/api/v1/level", headers={"Authorization": f"Bearer {raw}"}).status_code == 401
        _run(c)
        assert _events(c) == []


def test_a_sign_in_as_a_decoy_account_is_reported(two: Settings) -> None:
    with _client(two, "203.0.113.7") as c:
        rt = runtime_of(c)
        call(c, lambda: create_decoy_account(rt.writer, "backup-admin"))
        assert login(c, login="backup-admin", password="anything-at-all") == 401
        _run(c)
        assert {(e[1], e[3]["decoy"]) for e in _events(c)} == {("seetact.decoy.used", "account")}
        assert "backup-admin" not in str(_events(c))


def test_a_decoy_account_cannot_be_given_a_role(two: Settings) -> None:
    from teufelsberg.bootstrap import UserError, set_user

    with _client(two, "192.0.2.10") as c:
        rt = runtime_of(c)
        call(c, lambda: create_decoy_account(rt.writer, "backup-admin"))
        with pytest.raises(UserError, match="decoy"):
            call(c, lambda: set_user(rt.writer, "backup-admin", "cli", role="admin"))
        with pytest.raises(decoys.DecoyError):
            call(c, lambda: create_decoy_account(rt.writer, "admin"))  # a real person's login


def test_decoys_are_marked_where_admins_look(two: Settings) -> None:
    with _client(two, "192.0.2.10") as c:
        rt = runtime_of(c)
        _decoy_token(c)
        call(c, lambda: create_decoy_account(rt.writer, "backup-admin"))
        login(c)
        tokens = c.get("/api/v1/tokens").json()
        assert [t["decoy"] for t in tokens] == [True]
        assert "decoy: any sign-in with it is reported" in c.get("/settings/users").text


# --- the command line -----------------------------------------------------------------------


@pytest.fixture
def cli_env(tmp_path: Path, db_url: str, monkeypatch: pytest.MonkeyPatch) -> Path:
    for var in list(os.environ):
        if var.startswith(("TEUFELSBERG_", "SEETACT_")):
            monkeypatch.delenv(var)
    monkeypatch.setenv("SEETACT_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("SEETACT_DATABASE__URL", db_url)
    monkeypatch.setenv("SEETACT_SECRETS__VAULT_KEY", VAULT_KEY)
    return tmp_path


def test_decoys_from_the_command_line(cli_env: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["migrate"]) == 0
    pw = cli_env / "pw"
    pw.write_text("a-long-enough-password\n", encoding="utf-8")
    assert main(["create-admin", "--login", "ops", "--password-file", str(pw)]) == 0
    capsys.readouterr()
    assert main(["decoy", "token", "--name", "backup-script", "--owner", "ops"]) == 0
    assert capsys.readouterr().out.strip().startswith("tb_")
    assert main(["decoy", "token", "--name", "x", "--owner", "nobody"]) == 1
    assert main(["decoy", "account", "--login", "backup-admin"]) == 0
    assert main(["decoy", "account", "--login", "ops"]) == 1
    capsys.readouterr()
    assert main(["decoy", "list"]) == 0
    out = capsys.readouterr().out
    assert "backup-script  active" in out
    assert "backup-admin  active" in out
    assert main(["token", "list"]) == 0
    assert "active, decoy" in capsys.readouterr().out
    assert main(["user", "list"]) == 0
    assert "active, decoy" in capsys.readouterr().out
    assert main(["user", "set", "--login", "backup-admin", "--role", "admin"]) == 1
