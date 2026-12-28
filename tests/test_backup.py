"""Backup, verify-before-restore and restore (ADR 0012)."""

from __future__ import annotations

import asyncio
import json
import os
import sqlite3
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from starlette.testclient import TestClient

from teufelsberg import backup
from teufelsberg.__main__ import main
from teufelsberg.app import create_app
from teufelsberg.config import Settings, load_settings
from teufelsberg.db.engine import make_engine
from teufelsberg.instance_lock import InstanceLock

from .conftest import PG_URL, VAULT_KEY, csrf_header, login
from .ingest_support import _process, ev
from .test_pages import _raise_to_4

OTHER_KEY = "33" * 32  # test-only


def _pg_tools_or_skip() -> None:
    """PostgreSQL runs need pg_dump and pg_restore of the server's major version."""
    assert PG_URL
    major = asyncio.run(backup.server_major(PG_URL))
    try:
        backup.find_tool("pg_dump", major)
        backup.find_tool("pg_restore", major)
    except backup.BackupError as exc:
        pytest.skip(str(exc))


@pytest.fixture
def populated(
    ingest_settings: Callable[..., Settings],
    tmp_path: Path,
    db_url: str,
    monkeypatch: pytest.MonkeyPatch,
) -> Path:
    """An installation with evidence, events and raw bodies; then the CLI on it."""
    from datetime import UTC, datetime

    with TestClient(create_app(ingest_settings()), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        _raise_to_4(c)
        _process(c, [ev(actor="203.0.113.5", type_="x")], datetime.now(UTC), raw=b'{"events": []}')
    for var in list(os.environ):
        if var.startswith("TEUFELSBERG_"):
            monkeypatch.delenv(var)
    monkeypatch.setenv("TEUFELSBERG_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("TEUFELSBERG_DATABASE__URL", db_url)
    monkeypatch.setenv("TEUFELSBERG_SECRETS__VAULT_KEY", VAULT_KEY)
    if PG_URL:
        _pg_tools_or_skip()
    return tmp_path


def _manifest(d: Path) -> dict[str, Any]:
    return json.loads((d / backup.MANIFEST).read_text())


def test_backup_is_private_and_holds_heads_but_no_key(populated: Path) -> None:
    target = populated / "bk"
    assert main(["backup", "create", str(target)]) == 0
    m = _manifest(target)
    assert m["heads"]
    assert m["key_check"]
    assert VAULT_KEY not in (target / backup.MANIFEST).read_text()
    assert oct(target.stat().st_mode & 0o777) == "0o700"
    assert oct((target / backup.MANIFEST).stat().st_mode & 0o777) == "0o600"
    assert any(name.startswith("raw/") for name in m["files"])
    assert main(["backup", "verify", str(target)]) == 0
    assert main(["backup", "create", str(target)]) == 1  # never into a non-empty directory


@pytest.mark.skipif(bool(PG_URL), reason="SQLite file checks")
def test_verify_finds_changed_missing_extra_files_and_a_forged_chain(
    populated: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = populated / "bk"
    assert main(["backup", "create", str(target)]) == 0
    raw_file = next(n for n in _manifest(target)["files"] if n.startswith("raw/"))
    (target / raw_file).write_text("changed")
    (target / "extra.txt").write_text("x")
    capsys.readouterr()
    assert main(["backup", "verify", str(target)]) == 1
    out = capsys.readouterr().out
    assert f"changed file: {raw_file}" in out
    assert "unexpected file: extra.txt" in out

    # someone edits evidence in the backup and fixes up the manifest digests
    forged = populated / "forged"
    assert main(["backup", "create", str(forged)]) == 0
    with sqlite3.connect(forged / backup.SQLITE_FILE) as conn:
        conn.execute("UPDATE level_change SET to_level = 1 WHERE to_level = 4")
    m = _manifest(forged)
    m["files"] = backup._files(forged)
    (forged / backup.MANIFEST).write_text(json.dumps(m))
    capsys.readouterr()
    assert main(["backup", "verify", str(forged)]) == 1
    assert "content does not match its hash" in capsys.readouterr().out


def _point_at(monkeypatch: pytest.MonkeyPatch, root: Path, url: str | None = None) -> None:
    monkeypatch.setenv("TEUFELSBERG_DATA_DIR", str(root / "data2"))
    monkeypatch.setenv(
        "TEUFELSBERG_DATABASE__URL", url or f"sqlite+aiosqlite:///{root / 'restored.db'}"
    )


def test_round_trip_restores_evidence_raw_and_records_it(
    populated: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    target = populated / "bk"
    assert main(["backup", "create", str(target)]) == 0
    heads = _manifest(target)["heads"]
    if not PG_URL:
        _point_at(monkeypatch, populated)  # a fresh machine: empty data directory and database
    else:
        monkeypatch.setenv("TEUFELSBERG_DATA_DIR", str(populated / "data2"))
    assert main(["backup", "restore", str(target), "--force"]) == 0
    assert main(["verify"]) == 0
    restored = sorted(p.name for p in (populated / "data2" / "raw").rglob("*.json"))
    original = sorted(p.name for p in (populated / "data" / "raw").rglob("*.json"))
    assert restored == original

    async def now_heads() -> dict[str, Any]:
        engine = make_engine(load_settings(None))
        try:
            from sqlalchemy.ext.asyncio import async_sessionmaker

            h, _ = await backup._heads(async_sessionmaker(engine))
            return h
        finally:
            await engine.dispose()

    after = asyncio.run(now_heads())
    # the restore itself is the only new entry, on the global chain
    for chain, head in heads.items():
        if chain != "global":
            assert after[chain] == head
    assert after["global"]["seq"] == heads["global"]["seq"] + 1


def test_restore_never_overwrites_evidence_without_force(
    populated: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = populated / "bk"
    assert main(["backup", "create", str(target)]) == 0
    capsys.readouterr()
    assert main(["backup", "restore", str(target)]) == 1
    assert "pass --force" in capsys.readouterr().err


def test_restore_needs_the_server_stopped(
    populated: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = populated / "bk"
    assert main(["backup", "create", str(target)]) == 0

    async def held() -> int:
        settings = load_settings(None)
        engine = make_engine(settings)
        lock = InstanceLock(engine, settings.data_dir)
        try:
            assert await lock.acquire()
            return await asyncio.to_thread(main, ["backup", "restore", str(target), "--force"])
        finally:
            await lock.release()
            await engine.dispose()

    capsys.readouterr()
    assert asyncio.run(held()) == 1
    assert "stop it first" in capsys.readouterr().err


def test_a_restore_under_another_key_is_flagged_and_adopted(
    populated: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    target = populated / "bk"
    assert main(["backup", "create", str(target)]) == 0
    if not PG_URL:
        _point_at(monkeypatch, populated)
    monkeypatch.setenv("TEUFELSBERG_SECRETS__VAULT_KEY", OTHER_KEY)  # the old key was lost
    capsys.readouterr()
    assert main(["backup", "restore", str(target), "--force"]) == 0
    assert "adopt-key" in capsys.readouterr().err
    assert main(["verify"]) == 1  # refused: the vault index belongs to the old key
    assert main(["vault", "adopt-key"]) == 0
    assert main(["verify"]) == 0


def test_a_foreign_directory_is_not_a_backup(tmp_path: Path) -> None:
    with pytest.raises(backup.BackupError, match="no readable manifest"):
        asyncio.run(backup.verify(tmp_path))
    (tmp_path / backup.MANIFEST).write_text('{"format": "other"}')
    with pytest.raises(backup.BackupError, match="not a seetact backup"):
        asyncio.run(backup.verify(tmp_path))


def _fake_tool(directory: Path, name: str, version: str) -> None:
    tool = directory / name
    tool.write_text(f"#!/bin/sh\necho '{name} (PostgreSQL) {version}'\n")
    tool.chmod(0o755)


def test_pg_tools_must_match_the_server_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A newer pg_dump writes settings an older server rejects on restore (seen in CI)."""
    _fake_tool(tmp_path, "pg_restore", "17.2")
    monkeypatch.setenv("PATH", str(tmp_path))
    with pytest.raises(
        backup.BackupError, match=r"major version 98 .*version 17.*PostgreSQL 98 client"
    ):
        backup.find_tool("pg_restore", 98)
    _fake_tool(tmp_path, "pg_dump", "98.1")
    assert backup.find_tool("pg_dump", 98) == str(tmp_path / "pg_dump")
    monkeypatch.setenv("PATH", str(tmp_path / "nowhere"))
    with pytest.raises(backup.BackupError, match="was not found"):
        backup.find_tool("pg_dump", 98)
