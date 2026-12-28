"""The vault key split in three shares (ADR 0069): split, start with two, refuse with one."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from teufelsberg.__main__ import main
from teufelsberg.app import create_app
from teufelsberg.config import ConfigError, load_settings
from teufelsberg.shares import combine, decode

KEY = "11" * 32  # test-only key


@pytest.fixture
def env(tmp_path: Path, db_url: str, monkeypatch: pytest.MonkeyPatch) -> Path:
    for var in list(os.environ):
        if var.startswith(("TEUFELSBERG_", "SEETACT_")):
            monkeypatch.delenv(var)
    monkeypatch.setenv("SEETACT_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("SEETACT_DATABASE__URL", db_url)
    key = tmp_path / "vault.key"
    key.write_text(KEY + "\n", encoding="utf-8")
    monkeypatch.setenv("SEETACT_SECRETS__VAULT_KEY_FILE", str(key))
    assert main(["migrate"]) == 0
    assert main(["verify"]) == 0  # records the key
    return tmp_path


def _split(env: Path, capsys: pytest.CaptureFixture[str]) -> Path:
    out = env / "shares"
    capsys.readouterr()
    assert main(["vault", "split", "--out", str(out)]) == 0
    said = capsys.readouterr().out
    assert KEY not in said
    return out


def _use_shares(monkeypatch: pytest.MonkeyPatch, a: Path, second: Path | None) -> None:
    monkeypatch.delenv("SEETACT_SECRETS__VAULT_KEY_FILE")
    monkeypatch.setenv("SEETACT_SECRETS__VAULT_SHARE_FILE", str(a))
    if second is not None:
        monkeypatch.setenv("SEETACT_SECRETS__VAULT_RECOVERY_SHARE_FILE", str(second))


def test_split_writes_three_shares_that_rebuild_the_key(
    env: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = _split(env, capsys)
    names = sorted(p.name for p in out.iterdir())
    assert names == ["vault-share-a.txt", "vault-share-b.txt", "vault-share-c.txt"]
    for p in out.iterdir():
        assert oct(p.stat().st_mode & 0o777) == "0o600"
        assert KEY not in p.read_text(encoding="utf-8")
    shares = [decode(p.read_text(encoding="utf-8")) for p in sorted(out.iterdir())]
    check = shares[0][1]
    assert combine([shares[0][0], shares[2][0]], check=check).hex() == KEY
    assert main(["vault", "split", "--out", str(out)]) == 1  # never over existing shares


def test_the_recovery_share_can_go_to_the_screen_only(
    env: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = env / "shares"
    capsys.readouterr()
    assert main(["vault", "split", "--out", str(out), "--recovery-to-screen"]) == 0
    said = capsys.readouterr().out
    assert "seetact-share-1-C-" in said
    assert sorted(p.name for p in out.iterdir()) == ["vault-share-a.txt", "vault-share-b.txt"]


def test_two_shares_open_the_vault_one_does_not(
    env: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    out = _split(env, capsys)
    _use_shares(monkeypatch, out / "vault-share-a.txt", out / "vault-share-c.txt")
    assert main(["verify"]) == 0
    monkeypatch.delenv("SEETACT_SECRETS__VAULT_RECOVERY_SHARE_FILE")
    capsys.readouterr()
    assert main(["verify"]) == 1
    assert "second share" in capsys.readouterr().err


def test_a_split_server_waits_for_the_second_share(
    env: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    out = _split(env, capsys)
    _use_shares(monkeypatch, out / "vault-share-a.txt", None)
    with TestClient(create_app(load_settings(None))) as c:
        r = c.get("/readyz")
        assert r.status_code == 503
        assert "second share" in r.text
        assert c.get("/login").status_code == 503


def test_a_start_with_the_recovery_share_is_reported(
    env: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    out = _split(env, capsys)
    _use_shares(monkeypatch, out / "vault-share-a.txt", out / "vault-share-c.txt")
    with TestClient(create_app(load_settings(None))) as c:
        assert c.get("/readyz").status_code == 200
        rt = c.app.state.runtime  # type: ignore[attr-defined]
        from sqlalchemy import select

        from teufelsberg.db.models import AuditEntry

        from .ingest_support import call

        async def actions() -> list[str]:
            async with rt.sessionmaker() as s:
                return list((await s.scalars(select(AuditEntry.action))).all())

        found = call(c, actions)
        assert "vault.split" in found
        assert "vault.recovery_share_used" in found


def test_shares_from_another_split_are_refused(
    env: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    first = _split(env, capsys)
    second = env / "again"
    capsys.readouterr()
    assert main(["vault", "split", "--out", str(second)]) == 0
    _use_shares(monkeypatch, first / "vault-share-a.txt", second / "vault-share-c.txt")
    # both splits are of the same key: shares of the same key combine across splits only
    # when they lie on the same line, so mixing splits is refused by the check of the key
    capsys.readouterr()
    assert main(["verify"]) == 1
    assert "do not belong together" in capsys.readouterr().err


def test_a_share_and_the_whole_key_together_are_refused(
    env: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    out = _split(env, capsys)
    monkeypatch.setenv("SEETACT_SECRETS__VAULT_SHARE_FILE", str(out / "vault-share-a.txt"))
    with pytest.raises(ConfigError, match="not both"):
        load_settings(None)


def test_a_split_key_is_rotated_into_new_shares(
    env: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    out = _split(env, capsys)
    _use_shares(monkeypatch, out / "vault-share-a.txt", out / "vault-share-c.txt")
    assert main(["vault", "rotate-key"]) == 1  # where do the new shares go?
    assert "--shares-dir" in capsys.readouterr().err
    new = env / "new-shares"
    assert main(["vault", "rotate-key", "--shares-dir", str(new)]) == 0
    assert main(["verify"]) == 1  # the old shares open nothing any more
    _use_shares_again(monkeypatch, new)
    assert main(["verify"]) == 0


def _use_shares_again(monkeypatch: pytest.MonkeyPatch, d: Path) -> None:
    monkeypatch.setenv("SEETACT_SECRETS__VAULT_SHARE_FILE", str(d / "vault-share-a.txt"))
    monkeypatch.setenv("SEETACT_SECRETS__VAULT_RECOVERY_SHARE_FILE", str(d / "vault-share-b.txt"))


def test_a_generated_key_file_is_removed_by_the_split(
    tmp_path: Path, db_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    for var in list(os.environ):
        if var.startswith(("TEUFELSBERG_", "SEETACT_")):
            monkeypatch.delenv(var)
    monkeypatch.setenv("SEETACT_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("SEETACT_DATABASE__URL", db_url)
    assert main(["migrate"]) == 0
    assert main(["verify"]) == 0  # generates <data_dir>/secrets/vault.key
    key_file = tmp_path / "data" / "secrets" / "vault.key"
    assert key_file.exists()
    assert main(["vault", "split", "--out", str(tmp_path / "s")]) == 0
    assert not key_file.exists()
