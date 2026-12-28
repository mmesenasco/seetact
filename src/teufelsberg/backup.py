# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Backup, verify-before-restore and restore (ADR 0012; data-model "Backup and recovery").

A backup is a directory:

- ``teufelsberg.db`` (SQLite, taken with SQLite's online backup API, safe with
  WAL) or ``teufelsberg.pgdump`` (PostgreSQL, ``pg_dump --format=custom``);
- ``raw/``, the stored request bodies;
- ``manifest.json``: format, versions, migration, the evidence chain heads, the
  vault key's check value (never the key) and the SHA-256 of every file.

The vault key is **not** in a backup: keep it separately (ADR 0012). A restore
with another key still yields valid, verifiable evidence; run
``teufelsberg vault adopt-key`` so the vault follows the key in use. The vault's values
were sealed with the lost key (ADR 0068) and are erased; the tokens stay.

``verify`` checks the files against the manifest and, for SQLite, recomputes
every hash chain of the backed-up database and compares the heads. A
PostgreSQL dump can only be checked after ``pg_restore`` into a scratch
database, followed by ``teufelsberg verify``.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from teufelsberg import __version__, build
from teufelsberg.db.models import ChainHead, VaultMeta

FORMAT = "teufelsberg-backup"
VERSION = 1
MANIFEST = "manifest.json"
SQLITE_FILE = "teufelsberg.db"
PG_FILE = "teufelsberg.pgdump"


class BackupError(RuntimeError):
    pass


def kind(url: str) -> str:
    backend = make_url(url).get_backend_name()
    if backend not in ("sqlite", "postgresql"):
        raise BackupError(f"unsupported database {backend!r}")
    return backend


def sqlite_path(url: str) -> Path:
    db = make_url(url).database
    if not db or db == ":memory:":
        raise BackupError("an in-memory database cannot be backed up")
    return Path(db)


_TOOL_VERSION = re.compile(rb"\(PostgreSQL\) (\d+)")


def _tool_major(exe: str) -> int | None:
    try:
        out = subprocess.run(  # noqa: S603 - a path we chose, fixed argument
            [exe, "--version"], capture_output=True, check=False, timeout=10
        ).stdout
    except (OSError, subprocess.TimeoutExpired):
        return None
    m = _TOOL_VERSION.search(out)
    return int(m.group(1)) if m else None


def find_tool(tool: str, server_major: int) -> str:
    """The client tool of the server's major version.

    Mixed versions fail in ways that are hard to read: a newer ``pg_dump`` writes
    settings an older server rejects on restore, an older one refuses a newer
    server. Debian and Ubuntu keep each version under ``/usr/lib/postgresql/N/bin``.
    """
    seen: list[str] = []
    for exe in (f"/usr/lib/postgresql/{server_major}/bin/{tool}", shutil.which(tool)):
        if exe is None or not Path(exe).is_file():
            continue
        major = _tool_major(exe)
        if major == server_major:
            return exe
        seen.append(f"{exe} is version {major}")
    found = "; ".join(seen) if seen else f"{tool} was not found"
    raise BackupError(
        f"{tool} must match the server's major version {server_major} ({found}): "
        f"install the PostgreSQL {server_major} client tools"
    )


async def server_major(url: str) -> int:
    engine = create_async_engine(url)
    try:
        async with engine.connect() as conn:
            num = await conn.scalar(text("SHOW server_version_num"))
    finally:
        await engine.dispose()
    return int(num) // 10000


def _pg(url: str, exe: str) -> tuple[list[str], dict[str, str]]:
    """Command-line connection arguments; the password travels in the environment only."""
    u = make_url(url)
    args = [exe, "--no-password"]
    if u.host:
        args += ["--host", u.host]
    if u.port:
        args += ["--port", str(u.port)]
    if u.username:
        args += ["--username", u.username]
    env = {**os.environ}
    if u.password:
        env["PGPASSWORD"] = str(u.password)
    if not u.database:
        raise BackupError("the database URL names no database")
    return [*args, "--dbname", u.database], env


def _run(cmd: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[bytes]:
    # A tool we located; arguments come from the parsed URL, no shell.
    return subprocess.run(cmd, env=env, capture_output=True, check=False)  # noqa: S603


def _failed(tool: str, result: subprocess.CompletedProcess[bytes]) -> BackupError:
    """The tool's last error line helps the operator; it holds no password (PGPASSWORD)."""
    lines = [ln for ln in result.stderr.decode("utf-8", "replace").splitlines() if ln.strip()]
    last = lines[-1][:300] if lines else "no output"
    return BackupError(f"{tool} failed (exit {result.returncode}): {last}")


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _files(root: Path) -> dict[str, str]:
    return {
        p.relative_to(root).as_posix(): _sha256(p)
        for p in sorted(root.rglob("*"))
        if p.is_file() and not p.is_symlink() and p.name != MANIFEST
    }


def _private_dir(path: Path) -> None:
    if path.exists() and any(path.iterdir()):
        raise BackupError(f"{path} is not empty: choose a new directory")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.chmod(0o700)


async def _heads(sm: async_sessionmaker[AsyncSession]) -> tuple[dict[str, Any], str | None]:
    async with sm() as s:
        heads = (await s.scalars(select(ChainHead).order_by(ChainHead.chain_id))).all()
        meta = await s.get(VaultMeta, 1)
    return (
        {h.chain_id: {"seq": h.seq, "hash": h.head_hash} for h in heads},
        None if meta is None else meta.key_check,
    )


async def _with_sqlite(path: Path, fn: Any) -> Any:
    engine = create_async_engine(f"sqlite+aiosqlite:///{path}")
    try:
        return await fn(async_sessionmaker(engine, expire_on_commit=False))
    finally:
        await engine.dispose()


def _migration(path: Path) -> str | None:
    with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as conn:
        try:
            row = conn.execute("SELECT version_num FROM alembic_version").fetchone()
        except sqlite3.Error:
            return None
    return None if row is None else str(row[0])


async def create(url: str, data_dir: Path, target: Path) -> dict[str, Any]:
    """Write a backup of the database and the raw bodies to ``target`` (a new directory)."""
    db_kind = kind(url)
    _private_dir(target)
    if db_kind == "sqlite":
        src = sqlite_path(url)
        if not src.is_file():
            raise BackupError(f"no database at {src}")
        dst = target / SQLITE_FILE
        source = sqlite3.connect(f"file:{src}?mode=ro", uri=True)
        dest = sqlite3.connect(dst)
        try:
            source.backup(dest)  # consistent online copy, also with WAL
        finally:
            dest.close()
            source.close()
        dst.chmod(0o600)
        heads, key_check = await _with_sqlite(dst, _heads)
        migration = _migration(dst)
    else:
        sm_engine = create_async_engine(url)
        try:
            heads, key_check = await _heads(async_sessionmaker(sm_engine))
        finally:
            await sm_engine.dispose()
        args, env = _pg(url, find_tool("pg_dump", await server_major(url)))
        out = target / PG_FILE
        result = await asyncio.to_thread(_run, [*args, "--format=custom", "--file", str(out)], env)
        if result.returncode != 0:
            raise _failed("pg_dump", result)
        out.chmod(0o600)
        migration = None  # inside the dump; checked after pg_restore
    raw = data_dir / "raw"
    if raw.is_dir():
        shutil.copytree(raw, target / "raw", symlinks=False, ignore_dangling_symlinks=True)
    manifest = {
        "format": FORMAT,
        "version": VERSION,
        "created_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "app_version": __version__,
        "commit": build.commit(),
        "database": db_kind,
        "migration": migration,
        "heads": heads,
        "key_check": key_check,
        "files": _files(target),
    }
    path = target / MANIFEST
    path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    path.chmod(0o600)
    return manifest


@dataclass
class Check:
    ok: bool
    database: str
    problems: list[str] = field(default_factory=list)
    chains_checked: int = 0
    note: str | None = None

    def public(self) -> dict[str, Any]:
        return dict(self.__dict__)


def read_manifest(target: Path) -> dict[str, Any]:
    try:
        manifest: dict[str, Any] = json.loads((target / MANIFEST).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise BackupError(f"no readable manifest in {target}: {exc}") from None
    if manifest.get("format") != FORMAT or manifest.get("version") != VERSION:
        raise BackupError(f"{target} is not a seetact backup (version {VERSION})")
    return manifest


async def verify(target: Path) -> Check:
    """Check a backup before restoring it."""
    from teufelsberg.evidence.verify import verify_all

    manifest = read_manifest(target)
    check = Check(ok=True, database=manifest["database"])
    actual = _files(target)
    for name, digest in manifest["files"].items():
        if name not in actual:
            check.problems.append(f"missing file: {name}")
        elif actual[name] != digest:
            check.problems.append(f"changed file: {name}")
    for name in sorted(set(actual) - set(manifest["files"])):
        check.problems.append(f"unexpected file: {name}")
    if manifest["database"] == "sqlite":
        db = target / SQLITE_FILE
        if db.is_file() and not any(p.endswith(SQLITE_FILE) for p in check.problems):
            results = await _with_sqlite(db, verify_all)
            heads, _ = await _with_sqlite(db, _heads)
            check.chains_checked = len(results)
            for r in results:
                if not r.ok:
                    check.problems.append(f"chain {r.chain_id}: {r.error} at {r.first_error_seq}")
            if heads != manifest["heads"]:
                check.problems.append("the chain heads differ from the manifest")
    else:
        check.note = (
            "a PostgreSQL dump is checked file by file only: restore it into a scratch "
            "database with pg_restore and run `seetact verify` against it"
        )
    check.ok = not check.problems
    return check


def _has_data_sqlite(path: Path) -> bool:
    if not path.is_file():
        return False
    try:
        with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as conn:
            return bool(conn.execute("SELECT count(*) FROM chain_head").fetchone()[0])
    except sqlite3.Error:
        return False


async def restore(url: str, data_dir: Path, target: Path, *, force: bool) -> dict[str, Any]:
    """Replace the database and the raw bodies with a verified backup.

    The caller holds the instance lock (no server running). Without ``force``, a
    database that already holds evidence is never overwritten.
    """
    manifest = read_manifest(target)
    check = await verify(target)
    if not check.ok:
        raise BackupError("the backup does not verify: " + "; ".join(check.problems))
    db_kind = kind(url)
    if db_kind != manifest["database"]:
        raise BackupError(
            f"the backup is a {manifest['database']} backup; this installation uses {db_kind}"
        )
    if db_kind == "sqlite":
        dst = sqlite_path(url)
        if _has_data_sqlite(dst) and not force:
            raise BackupError("the database already holds evidence: pass --force to replace it")
        dst.parent.mkdir(parents=True, exist_ok=True)
        tmp = dst.with_name(dst.name + ".restoring")
        shutil.copyfile(target / SQLITE_FILE, tmp)
        tmp.chmod(0o600)
        for suffix in ("-wal", "-shm", "-journal"):  # a stale WAL must not replay onto it
            dst.with_name(dst.name + suffix).unlink(missing_ok=True)
        tmp.replace(dst)
    else:
        engine = create_async_engine(url)
        try:
            heads, _ = await _heads(async_sessionmaker(engine))
        except Exception:
            heads = {}
        finally:
            await engine.dispose()
        if heads and not force:
            raise BackupError("the database already holds evidence: pass --force to replace it")
        args, env = _pg(url, find_tool("pg_restore", await server_major(url)))
        result = await asyncio.to_thread(
            _run,
            [
                *args,
                "--clean",
                "--if-exists",
                "--no-owner",
                "--single-transaction",
                str(target / PG_FILE),
            ],
            env,
        )
        if result.returncode != 0:
            raise _failed("pg_restore", result)
    raw = data_dir / "raw"
    if raw.exists():
        shutil.rmtree(raw)
    if (target / "raw").is_dir():
        shutil.copytree(target / "raw", raw)
    return manifest
