"""Shared fixtures.

Tests run against SQLite by default. Set TB_TEST_DATABASE_URL to a
PostgreSQL URL (postgresql+asyncpg://...) to run the same suite on PostgreSQL;
CI does both. Under pytest-xdist (``-n auto``) each worker uses its own
database, created next to the given one. Only documentation IP ranges (RFC 5737) appear in tests.

Speed (ADR 0029): the schema is migrated once per session. Each test gets a
copy of the migrated SQLite file, or a truncated PostgreSQL schema; mark a
test ``fresh_db`` when it needs an empty, unmigrated database. Password
hashing uses light argon2 parameters in the suite only;
``test_passwords_use_production_parameters`` checks the real ones.
"""

from __future__ import annotations

import asyncio
import os
import shutil
from collections.abc import AsyncIterator, Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from argon2 import PasswordHasher
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker, create_async_engine
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.auth import passwords
from teufelsberg.config import AuthSettings, BootstrapSettings, DatabaseSettings, Settings
from teufelsberg.db.engine import make_engine, make_sessionmaker
from teufelsberg.db.migrate import upgrade_to_head

from .ingest_support import SECRET


def _per_worker(url: str | None) -> str | None:
    """Under pytest-xdist each worker gets its own PostgreSQL database (``<name>_gw0``…)."""
    worker = os.environ.get("PYTEST_XDIST_WORKER")
    if not url or not worker:
        return url
    parsed = make_url(url)
    return parsed.set(database=f"{parsed.database}_{worker}").render_as_string(hide_password=False)


BASE_PG_URL = os.environ.get("TB_TEST_DATABASE_URL")
PG_URL = _per_worker(BASE_PG_URL)

ADMIN_LOGIN = "admin"
ADMIN_PASSWORD = "correct horse battery staple"  # test-only credential
VAULT_KEY = "00" * 32  # test-only key


def _reset_postgres(url: str) -> None:
    async def _go() -> None:
        engine = create_async_engine(url)
        async with engine.begin() as conn:
            await conn.execute(text("DROP SCHEMA public CASCADE"))
            await conn.execute(text("CREATE SCHEMA public"))
        await engine.dispose()

    asyncio.run(_go())


def _create_worker_database(base: str, url: str) -> None:
    name = make_url(url).database
    if url == base or not name:
        return

    async def _go() -> None:
        engine = create_async_engine(base, isolation_level="AUTOCOMMIT")
        async with engine.connect() as conn:
            exists = await conn.scalar(
                text("SELECT 1 FROM pg_database WHERE datname = :name"), {"name": name}
            )
            if not exists:
                await conn.execute(text(f'CREATE DATABASE "{name}"'))
        await engine.dispose()

    asyncio.run(_go())


def _migrate(url: str) -> None:
    async def _go() -> None:
        engine = create_async_engine(url)
        await upgrade_to_head(engine)
        await engine.dispose()

    asyncio.run(_go())


def _truncate_postgres(url: str) -> None:
    """Empty every table but keep the migrated schema."""

    async def _go() -> None:
        engine = create_async_engine(url)
        async with engine.begin() as conn:
            names = (
                await conn.execute(
                    text(
                        "SELECT tablename FROM pg_tables WHERE schemaname = 'public' "
                        "AND tablename <> 'alembic_version'"
                    )
                )
            ).scalars()
            tables = ", ".join(f'"{name}"' for name in names)
            if tables:
                await conn.execute(text(f"TRUNCATE {tables} RESTART IDENTITY CASCADE"))
        await engine.dispose()

    asyncio.run(_go())


@pytest.fixture(autouse=True, scope="session")
def _light_password_hashing() -> Iterator[None]:
    """argon2 at its minimum cost in the suite only: production keeps the defaults."""
    real = passwords._hasher, passwords._DUMMY_HASH
    passwords._hasher = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)
    passwords._DUMMY_HASH = passwords._hasher.hash("teufelsberg-dummy-password")
    yield
    passwords._hasher, passwords._DUMMY_HASH = real


class _Template:
    """The schema migrated once per session; ``dirty`` after a fresh_db test on PostgreSQL."""

    def __init__(self, sqlite_file: Path | None) -> None:
        self.sqlite_file = sqlite_file
        self.dirty = False


@pytest.fixture(scope="session")
def _template(tmp_path_factory: pytest.TempPathFactory) -> _Template:
    if PG_URL:
        assert BASE_PG_URL is not None
        _create_worker_database(BASE_PG_URL, PG_URL)
        _reset_postgres(PG_URL)
        _migrate(PG_URL)
        return _Template(None)
    path = tmp_path_factory.mktemp("template") / "teufelsberg.db"
    _migrate(f"sqlite+aiosqlite:///{path}")
    return _Template(path)


@pytest.fixture
def db_url(request: pytest.FixtureRequest, tmp_path: Path, _template: _Template) -> str:
    fresh = request.node.get_closest_marker("fresh_db") is not None
    if PG_URL:
        if fresh:
            _reset_postgres(PG_URL)
            _template.dirty = True
        elif _template.dirty:
            _reset_postgres(PG_URL)
            _migrate(PG_URL)
            _template.dirty = False
        else:
            _truncate_postgres(PG_URL)
        return PG_URL
    path = tmp_path / "teufelsberg.db"
    if not fresh:
        assert _template.sqlite_file is not None
        shutil.copyfile(_template.sqlite_file, path)
    return f"sqlite+aiosqlite:///{path}"


@pytest.fixture
def make_settings(tmp_path: Path, db_url: str) -> Callable[..., Settings]:
    def _make(**overrides: object) -> Settings:
        base: dict[str, object] = {
            "data_dir": tmp_path / "data",
            "database": DatabaseSettings(url=db_url),
            "auth": AuthSettings(cookie_secure=False),
            "secrets": {"vault_key": SecretStr(VAULT_KEY)},
            # no monthly download from a test; tests that need geolocation enable it
            "geoip": {"enabled": False},
            # no DNS query from a test (ADR 0070); tests that need it give a fake resolver
            "network_context": {"reverse_dns": False, "proxy_ranges": False},
            "bootstrap": BootstrapSettings(
                admin_login=ADMIN_LOGIN, admin_password=SecretStr(ADMIN_PASSWORD)
            ),
        }
        base.update(overrides)
        return Settings.model_validate(base)

    return _make


@pytest.fixture
def settings(make_settings: Callable[..., Settings]) -> Settings:
    return make_settings()


@pytest.fixture
def client(settings: Settings) -> Iterator[TestClient]:
    app = create_app(settings)
    with TestClient(app, client=("192.0.2.10", 40000)) as c:
        yield c


@pytest.fixture
async def engine(settings: Settings) -> AsyncIterator[AsyncEngine]:
    eng = make_engine(settings)
    await upgrade_to_head(eng)
    yield eng
    await eng.dispose()


@pytest.fixture
def sessionmaker(engine: AsyncEngine) -> async_sessionmaker:  # type: ignore[type-arg]
    return make_sessionmaker(engine)


def login(client: TestClient, login: str = ADMIN_LOGIN, password: str = ADMIN_PASSWORD) -> int:
    """Perform the login form flow; returns the HTTP status of the POST."""
    page = client.get("/login")
    token = client.cookies.get("tb_login_csrf")
    assert page.status_code == 200
    resp = client.post(
        "/login",
        data={"login": login, "password": password, "csrf_token": token or ""},
        follow_redirects=False,
    )
    return resp.status_code


def csrf_header(client: TestClient) -> dict[str, str]:
    """Return the CSRF header for the logged-in session (read from the home page meta tag)."""
    page = client.get("/")
    assert page.status_code == 200
    marker = 'name="csrf-token" content="'
    start = page.text.index(marker) + len(marker)
    return {"X-CSRF-Token": page.text[start : page.text.index('"', start)]}


# --- ingestion -----------------------------------------------------------------


@pytest.fixture
def secret_file(tmp_path: Path) -> Path:
    path = tmp_path / "ingest.secret"
    path.write_text(SECRET + "\n", encoding="utf-8")
    return path


@pytest.fixture
def ingest_settings(
    make_settings: Callable[..., Settings], secret_file: Path
) -> Callable[..., Settings]:
    def _make(**source_overrides: Any) -> Settings:
        echo = {"name": "echo", "plugin": "echo", "secret_file": secret_file, **source_overrides}
        crowdsec = {"name": "crowdsec", "plugin": "crowdsec", "secret_file": secret_file}
        canary = {"name": "canary", "plugin": "opencanary", "secret_file": secret_file}
        return make_settings(
            sites=[{"name": "default", "internal_networks": ["192.0.2.0/24"]}],
            sources=[echo, crowdsec, canary],
        )

    return _make


@pytest.fixture
def ingest_client(ingest_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    with TestClient(create_app(ingest_settings()), client=("198.51.100.5", 1)) as c:
        yield c


# --- two sites, north and south (ADR 0062) ---------------------------------------------


@pytest.fixture
def two_sites(make_settings: Callable[..., Settings], secret_file: Path) -> Settings:
    return make_settings(
        sites=[
            {"name": "north", "internal_networks": ["192.0.2.0/24"]},
            {"name": "south", "internal_networks": ["198.51.100.0/24"]},
        ],
        sources=[
            {"name": "northecho", "plugin": "echo", "site": "north", "secret_file": secret_file},
            {"name": "southecho", "plugin": "echo", "site": "south", "secret_file": secret_file},
        ],
    )
