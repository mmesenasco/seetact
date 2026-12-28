"""Vault key check and rotation (ADR 0012)."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path

import pytest
from sqlalchemy import select

from teufelsberg.__main__ import main
from teufelsberg.config import Settings, load_settings
from teufelsberg.db.engine import make_engine, make_sessionmaker
from teufelsberg.db.models import AuditEntry, PersonalData, VaultMeta
from teufelsberg.evidence.verify import verify_all
from teufelsberg.instance_lock import InstanceLock
from teufelsberg.vault import PII, Vault, VaultKeyMismatch, check_key, rotate

KEY_A = "11" * 32  # test-only keys
KEY_B = "22" * 32


@pytest.fixture
def env(tmp_path: Path, db_url: str, monkeypatch: pytest.MonkeyPatch) -> Path:
    for var in list(os.environ):
        if var.startswith("TEUFELSBERG_"):
            monkeypatch.delenv(var)
    monkeypatch.setenv("TEUFELSBERG_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("TEUFELSBERG_DATABASE__URL", db_url)
    assert main(["migrate"]) == 0
    return tmp_path


def _settings() -> Settings:
    return load_settings(None)  # what the CLI reads


async def _with(fn):  # type: ignore[no-untyped-def]
    engine = make_engine(_settings())
    try:
        return await fn(make_sessionmaker(engine))
    finally:
        await engine.dispose()


def _tokenize(key: str, value: str) -> str:
    """Write one evidence entry holding a vault token, through the CLI's own writer."""
    from teufelsberg.evidence.chain import GLOBAL_CHAIN
    from teufelsberg.evidence.writer import EvidenceWriter

    async def go(sm):  # type: ignore[no-untyped-def]
        vault = Vault(bytes.fromhex(key))
        await check_key(sm, vault)
        from teufelsberg.bootstrap import sync_sites

        await sync_sites(sm, _settings())
        writer = EvidenceWriter(sm, vault)
        entry = await writer.append_audit(
            chain_id=GLOBAL_CHAIN,
            site_id=None,
            actor_type="system",
            actor_id="test",
            action="test.pii",
            subject="x",
            details={"who": PII("username", value)},
        )
        return entry.details["who"]

    return str(asyncio.run(_with(go)))


def test_the_first_key_is_recorded_and_another_is_refused(env: Path) -> None:
    async def go(sm):  # type: ignore[no-untyped-def]
        await check_key(sm, Vault(bytes.fromhex(KEY_A)))
        await check_key(sm, Vault(bytes.fromhex(KEY_A)))  # same key: fine
        with pytest.raises(VaultKeyMismatch):
            await check_key(sm, Vault(bytes.fromhex(KEY_B)))
        async with sm() as s:
            meta = await s.get(VaultMeta, 1)
            assert meta is not None
            assert KEY_A not in meta.key_check  # a check value, never the key

    asyncio.run(_with(go))


def test_cli_refuses_to_run_with_the_wrong_key(
    env: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("TEUFELSBERG_SECRETS__VAULT_KEY", KEY_A)
    assert main(["verify"]) == 0
    monkeypatch.setenv("TEUFELSBERG_SECRETS__VAULT_KEY", KEY_B)
    capsys.readouterr()
    assert main(["verify"]) == 1
    assert "does not match" in capsys.readouterr().err


def test_rotation_keeps_tokens_stable_with_a_configured_key(
    env: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("TEUFELSBERG_SECRETS__VAULT_KEY", KEY_A)
    token = _tokenize(KEY_A, "alice")
    assert main(["vault", "rotate-key"]) == 1  # a configured key needs --new-key-file
    assert "--new-key-file" in capsys.readouterr().err
    new = env / "new.key"
    new.write_text(KEY_B + "\n", encoding="utf-8")
    assert main(["vault", "rotate-key", "--new-key-file", str(new)]) == 0
    assert "secret store" in capsys.readouterr().out
    # the old key is refused now; with the new one, the same value gets the same token
    assert main(["verify"]) == 1
    monkeypatch.setenv("TEUFELSBERG_SECRETS__VAULT_KEY", KEY_B)
    assert main(["verify"]) == 0
    assert _tokenize(KEY_B, "alice") == token

    async def check(sm):  # type: ignore[no-untyped-def]
        async with sm() as s:
            rows = (
                await s.scalars(select(AuditEntry).where(AuditEntry.action == "vault.key_rotated"))
            ).all()
            assert [r.details for r in rows] == [{"reindexed": 1, "credentials": 0}]
            assert KEY_B not in str(rows[0].details)
            row = (await s.scalars(select(PersonalData))).one()
            assert Vault(bytes.fromhex(KEY_B)).value_of(row) == "alice"  # sealed again
        assert all(r.ok for r in await verify_all(sm))

    asyncio.run(_with(check))


def test_rotation_replaces_a_generated_key_file(
    env: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["verify"]) == 0  # generates <data_dir>/secrets/vault.key and records it
    path = env / "data" / "secrets" / "vault.key"
    old = path.read_text(encoding="utf-8").strip()
    token = _tokenize(old, "bob")
    assert main(["vault", "rotate-key"]) == 0
    new = path.read_text(encoding="utf-8").strip()
    assert new != old
    assert not (path.parent / "vault.key.new").exists()
    assert oct(path.stat().st_mode & 0o777) == "0o600"
    assert main(["verify"]) == 0
    assert _tokenize(new, "bob") == token


def test_rotation_needs_the_server_stopped(
    env: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("TEUFELSBERG_SECRETS__VAULT_KEY", KEY_A)
    assert main(["verify"]) == 0
    new = env / "new.key"
    new.write_text(KEY_B, encoding="utf-8")

    async def held() -> int:
        engine = make_engine(_settings())
        lock = InstanceLock(engine, _settings().data_dir)
        try:
            assert await lock.acquire()
            return await asyncio.to_thread(
                main, ["vault", "rotate-key", "--new-key-file", str(new)]
            )
        finally:
            await lock.release()
            await engine.dispose()

    capsys.readouterr()
    assert asyncio.run(held()) == 1
    assert "stop it first" in capsys.readouterr().err
    assert main(["verify"]) == 0  # nothing changed: the old key still works


def test_rotate_refuses_a_wrong_current_key(env: Path) -> None:
    async def go(sm):  # type: ignore[no-untyped-def]
        await check_key(sm, Vault(bytes.fromhex(KEY_A)))
        async with sm.begin() as s:
            with pytest.raises(VaultKeyMismatch):
                await rotate(s, Vault(bytes.fromhex(KEY_B)), Vault(bytes.fromhex(KEY_A)))

    asyncio.run(_with(go))
