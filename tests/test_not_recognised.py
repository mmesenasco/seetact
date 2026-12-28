# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Syslog lines a plugin does not understand are told apart from routine ones: counted by
program, never kept as text (a password can be typed as a user name)."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.collectors.esxi.plugin import EsxiCollector
from teufelsberg.collectors.opnsense.plugin import OPNsenseCollector
from teufelsberg.config import Settings
from teufelsberg.db.models import AuditEntry, Base, IngestWindow, UnreadProgram
from teufelsberg.ingest.pipeline import MAX_PROGRAMS, OTHER_PROGRAMS
from teufelsberg.ingest.rollup import recent_counts, unread_programs
from teufelsberg.ingest.syslog import header
from teufelsberg.ingest.syslog.listener import program_name
from teufelsberg.plugins.api import CollectorPlugin
from teufelsberg.plugins.registry import available_plugins

from .conftest import login
from .ingest_support import call, runtime_of
from .test_opnsense import syslog

SECRET = "hunter2-typed-as-a-name"
NEW_WORDING = f"error: sign-in refused for {SECRET} at 203.0.113.9"


@pytest.mark.parametrize(
    ("program", "said", "unread"),
    [
        ("sshd-session", NEW_WORDING, True),
        ("sshd-session", "Accepted publickey for root from 192.0.2.5 port 1 ssh2", False),
        ("sshd", "Failed keyboard-interactive/pam for root from 203.0.113.9 port 1 ssh2", False),
        ("sshd", "Connection closed by 203.0.113.9 port 40000 [preauth]", False),
        ("audit", "Successful login for user 'root' from: 192.0.2.5", False),
        ("audit", "user root could not authenticate for sshd. [using X] at -", False),
        ("audit", "user root authenticated successfully for WebGui [using X]", False),
        ("audit", f"Sign-in refused for {SECRET}", True),
        ("lockout_handler", "address 203.0.113.9 locked", True),
        ("openvpn_server1", "203.0.113.20:51234 TLS: Initial packet", False),
        ("openvpn_server1", "203.0.113.20:51234 AUTH: Verify failed", True),
        ("openvpn", "user 'carol' could not authenticate.", False),
        ("filterlog", "96,,,0,vtnet0,match,block", False),
        ("/usr/sbin/cron", "(root) CMD (newsyslog)", False),
        ("configd.py", "[x] action executed", False),
        ("sudo", "admin : 3 incorrect password attempts", True),
        ("brand-new-service", "hello", True),
    ],
)
def test_opnsense(program: str, said: str, unread: bool) -> None:
    message = header.parse(syslog(program, said))
    plugin = OPNsenseCollector()
    assert plugin.parse_syslog(message) == []
    assert plugin.unread(message) is unread


def test_an_esxi_host_only_answers_for_ssh() -> None:
    plugin = EsxiCollector()
    for program, said, unread in (
        ("sshd", NEW_WORDING, True),
        ("sshd", "Connection from 192.0.2.5 port 50000", False),
        ("vmkernel", "cpu3: whatever", False),
    ):
        assert plugin.unread(header.parse(syslog(program, said))) is unread


def test_a_plugin_that_reads_fields_left_the_rest_out_on_purpose() -> None:
    message = header.parse(syslog("x", "y"))
    for name, plugin in available_plugins().items():
        if plugin.mode == "syslog" and name not in ("opnsense", "esxi"):
            assert plugin.unread is CollectorPlugin.unread
            assert plugin().unread(message) is False


@pytest.mark.parametrize(
    ("raw", "shown"),
    [
        ("sshd-session", "sshd-session"),
        ("/usr/sbin/cron", "cron"),
        ("<b>x</b>", "b"),
        ("a" * 90, "a" * 40),
        ("é ", "no-name"),
        (None, "no-name"),
    ],
)
def test_a_programs_name_is_plain(raw: str | None, shown: str) -> None:
    assert program_name(raw) == shown


@pytest.fixture
def client(make_settings: Callable[..., Settings]) -> Iterator[TestClient]:
    settings = make_settings(
        sites=[{"name": "default"}],
        sources=[{"name": "fw", "plugin": "opnsense", "senders": {"addresses": ["127.0.0.1/32"]}}],
        syslog={"host": "127.0.0.1", "tcp_port": 0},
    )
    with TestClient(create_app(settings), client=("198.51.100.5", 1)) as c:
        login(c)
        yield c


def _receive(c: TestClient, *lines: bytes) -> None:
    rt = runtime_of(c)

    async def go() -> None:
        for line in lines:
            rt.syslog.receive(rt.sources["fw"], "127.0.0.1", line, truncated=False)
        await rt.syslog.flush()

    call(c, go)


def test_the_source_page_says_whose_lines_and_how_many(client: TestClient) -> None:
    _receive(
        client,
        syslog("filterlog", "a,b"),
        syslog("sshd-session", NEW_WORDING),
        syslog("sshd-session", NEW_WORDING),
        syslog("brand-new-service", "hello"),
        syslog("sshd-session", "Invalid user x from 203.0.113.4 port 1"),
    )
    detail = client.get("/api/v1/sources/fw").json()
    day = detail["last_24h"]
    assert (day["accepted"], day["filtered"], day["not_recognised"]) == (1, 1, 3)
    assert detail["unread_programs"] == [
        {"program": "sshd-session", "lines": 2},
        {"program": "brand-new-service", "lines": 1},
    ]
    page = client.get("/settings/sources/fw").text
    assert "3 not recognised" in page
    assert "sshd-session" in page
    assert SECRET not in page


def test_the_text_is_kept_nowhere(client: TestClient) -> None:
    _receive(client, syslog("sshd-session", NEW_WORDING))

    async def dump() -> str:
        out = ""
        async with runtime_of(client).sessionmaker() as s:
            for table in Base.metadata.sorted_tables:
                out += str((await s.execute(select(table))).all())
        return out

    kept = call(client, dump)
    assert "sshd-session" in kept  # the program's name is
    assert SECRET not in kept


def test_only_some_names_are_kept_and_for_a_day(client: TestClient) -> None:
    _receive(client, *(syslog(f"service-{n:03d}", "hello") for n in range(MAX_PROGRAMS + 5)))
    now = datetime.now(UTC)

    async def read() -> list[dict[str, object]]:
        async with runtime_of(client).sessionmaker() as s:
            return await unread_programs(s, runtime_of(client).sources["fw"].id, now)

    found = call(client, read)
    assert len(found) == MAX_PROGRAMS + 1
    assert found[0] == {"program": OTHER_PROGRAMS, "lines": 5}

    async def age() -> None:
        async with runtime_of(client).sessionmaker.begin() as s:
            for row in (await s.scalars(select(UnreadProgram))).all():
                row.window_start -= timedelta(hours=30)

    call(client, age)
    assert call(client, read) == []
    _receive(client, syslog("late", "hello"))

    async def names() -> list[str]:
        async with runtime_of(client).sessionmaker() as s:
            return list((await s.scalars(select(UnreadProgram.program))).all())

    assert call(client, names) == ["late"]


def test_the_count_goes_on_the_chain_without_names(client: TestClient) -> None:
    _receive(client, syslog("brand-new-service", "hello"))
    rt = runtime_of(client)
    now = datetime.now(UTC)
    src = rt.sources["fw"]

    async def close() -> tuple[list[dict[str, object]], dict[str, int], int]:
        await rt.rollup.run_once(now + timedelta(hours=1, minutes=5))
        async with rt.sessionmaker() as s:
            rows = await s.scalars(
                select(AuditEntry.details).where(AuditEntry.action == "ingest.rollup")
            )
            left = len((await s.scalars(select(IngestWindow))).all())
            counts = await recent_counts(s, src.site_id, src.id, "fw", now)
            return [dict(r or {}) for r in rows], counts, left

    entries, counts, left = call(client, close)
    assert left == 0
    assert counts["not_recognised"] == 1
    assert "brand-new-service" not in str(entries)
    assert "'not_recognised': 1" in str(entries)
