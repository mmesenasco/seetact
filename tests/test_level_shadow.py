# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The new level count beside the present one (ADR 0076): what it writes, what it shows,
and that nothing it does reaches the level."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import delete, func, select
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import (
    EngineInput,
    LevelChange,
    LevelComparison,
    LevelShadow,
    SiteState,
)
from teufelsberg.level_shadow import purge
from teufelsberg.web import new_count

from .conftest import csrf_header, login
from .ingest_support import _process, call, ev, runtime_of

TOOLS = {"ids": "ids", "fw": "firewall", "edge": "edge-detection"}


@pytest.fixture
def client(make_settings: Callable[..., Settings], secret_file: str) -> Iterator[TestClient]:
    st = make_settings(
        sites=[{"name": "default", "internal_networks": ["192.0.2.0/24"]}],
        sources=[
            {
                "name": name,
                "plugin": "echo",
                "secret_file": secret_file,
                "scoring": {"source_class": klass},
            }
            for name, klass in TOOLS.items()
        ],
    )
    with TestClient(create_app(st), client=("198.51.100.5", 1)) as c:
        login(c)
        c.headers.update(csrf_header(c))
        yield c


def _step(c: TestClient, at: datetime) -> None:
    service = runtime_of(c).engine_service
    assert service is not None
    call(c, lambda: service.step(at))


def _sweep(c: TestClient) -> None:
    call(c, runtime_of(c).level_shadow.sweep)


def _scan(c: TestClient, at: datetime, n: int, target: str = "192.0.2.10") -> None:
    """One attempt from outside, seen by the three tools."""
    for tool in TOOLS:
        _process(
            c,
            [
                ev(
                    actor=f"203.0.113.{n % 200 + 1}",
                    observed=at,
                    type_=f"{tool}.probe{n}",
                    target=target,
                    severity=80,
                )
            ],
            at,
            source=tool,
        )


def noisy_days(c: TestClient, days: float = 2, first: datetime | None = None) -> datetime:
    """Attempts every hour, seen by three tools, from now on; the time it ends."""
    at = first or datetime.now(UTC).replace(microsecond=0) + timedelta(minutes=1)
    for n in range(int(days * 24)):
        _scan(c, at, n)
        _step(c, at + timedelta(seconds=30))
        at += timedelta(hours=1)
    return at


def _rows(c: TestClient, model: Any) -> list[Any]:
    async def read() -> list[Any]:
        async with runtime_of(c).sessionmaker() as s:
            return list((await s.scalars(select(model))).all())

    return call(c, read)


def _comparison(c: TestClient) -> dict[str, Any]:
    r = c.get("/api/v1/level/comparison?site=default")
    assert r.status_code == 200, r.text
    return dict(r.json())


def test_before_the_first_look(client: TestClient) -> None:
    assert client.get("/api/v1/level/comparison?site=default").status_code == 404
    assert "has not run yet" in client.get("/history/new-count").text
    assert "/history/new-count?site=default" in client.get("/history").text


def test_noise_raises_the_present_count_only_and_the_page_says_why(client: TestClient) -> None:
    noisy_days(client)
    before = [(r.at, r.to_level) for r in _rows(client, LevelChange)]
    assert max(level for _, level in before) >= 2
    _sweep(client)
    found = _comparison(client)
    assert found["proposed"] == 1
    assert found["current"] >= 2
    assert found["share"]["higher"] == 0
    assert found["share"]["lower"] > 0.5
    latest = found["differences"][0]
    assert latest["ended_at"] is None
    assert latest["reason"]["new"]["parts"] == []
    assert latest["reason"]["new"]["knocks"] > 0
    page = client.get("/history/new-count").text
    assert "No sign that anyone got in." in page
    assert "knocking, not scored." in page
    assert "It adds up what each tool reported: edge, fw, ids." in page
    # it reads the log and writes only to its own tables
    assert [(r.at, r.to_level) for r in _rows(client, LevelChange)] == before
    (state,) = _rows(client, SiteState)
    assert state.level == found["current"]


def test_a_period_holds_no_address(client: TestClient) -> None:
    noisy_days(client)
    _sweep(client)
    for row in _rows(client, LevelComparison):
        assert "203.0.113" not in str(row.reason)
        assert "192.0.2" not in str(row.reason)


def test_a_sign_inside_raises_both(client: TestClient) -> None:
    at = noisy_days(client, 1.2)
    _process(
        client,
        [
            ev(
                actor="192.0.2.30",
                observed=at,
                type_="ids.c2",
                target="198.51.100.80",
                severity=90,
                attributes={"c2_connection": True},
            )
        ],
        at,
        source="ids",
    )
    _step(client, at + timedelta(minutes=1))
    _sweep(client)
    found = _comparison(client)
    assert (found["current"], found["proposed"]) == (4, 4)
    assert found["differences"][0]["ended_at"] is not None
    assert "Level 4 in both" in client.get("/history/new-count").text


def test_in_pieces_or_at_once_it_says_the_same(client: TestClient) -> None:
    at = noisy_days(client, 1)
    _sweep(client)
    book = runtime_of(client).level_shadow
    book.sites.clear()  # as after a restart
    noisy_days(client, 1, at)
    _sweep(client)
    pieces = _comparison(client)

    async def forget() -> None:
        async with runtime_of(client).sessionmaker.begin() as s:
            await s.execute(delete(LevelShadow))

    call(client, forget)
    book.sites.clear()
    _sweep(client)
    assert _comparison(client) == pieces
    assert len(_rows(client, LevelComparison)) == len(pieces["differences"])


def test_a_new_way_of_counting_starts_again(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    noisy_days(client)
    _sweep(client)
    old = {r.id for r in _rows(client, LevelComparison)}
    monkeypatch.setattr("teufelsberg.level_shadow.COUNT_VERSION", "reach-test")
    book = runtime_of(client).level_shadow
    book.sites.clear()
    _sweep(client)
    assert old.isdisjoint({r.id for r in _rows(client, LevelComparison)})
    (state,) = _rows(client, LevelShadow)
    assert state.version.startswith("reach-test:")


def test_a_log_without_its_beginning_waits_before_comparing(client: TestClient) -> None:
    noisy_days(client)

    async def cut() -> None:
        async with runtime_of(client).sessionmaker.begin() as s:
            last = int(await s.scalar(select(func.max(EngineInput.seq))) or 0)
            await s.execute(delete(EngineInput).where(EngineInput.seq <= last // 2))

    call(client, cut)
    _sweep(client)
    assert _comparison(client)["ready"] is False
    assert _comparison(client)["differences"] == []
    assert "The comparison starts at" in client.get("/history/new-count").text


def test_two_names_of_one_machine_are_one(client: TestClient) -> None:
    body = {"name": "Proxy", "ip": "192.0.2.10", "other_names": ["www.example.org"]}
    assert client.post("/api/v1/assets?site=default", json=body).status_code < 300
    at = datetime.now(UTC).replace(microsecond=0) + timedelta(minutes=1)
    for target in ("192.0.2.10", "www.example.org"):
        _process(
            client,
            [
                ev(
                    actor="192.0.2.77",
                    observed=at,
                    type_=f"alert.{target}",
                    target=target,
                    severity=90,
                )
            ],
            at,
            source="ids",
        )
    _step(client, at + timedelta(minutes=1))
    _sweep(client)
    (site,) = runtime_of(client).level_shadow.sites.values()
    assert {s.entity for s in site.engine.state.signals.values()} == {"192.0.2.10"}


def test_periods_go_with_the_events_they_speak_of(client: TestClient) -> None:
    at = noisy_days(client)
    _sweep(client)
    (site_id,) = runtime_of(client).site_ids.values()

    async def run() -> None:
        async with runtime_of(client).sessionmaker.begin() as s:
            await purge(s, site_id, at + timedelta(days=1))

    call(client, run)
    assert all(r.ended_at is None for r in _rows(client, LevelComparison))


def test_a_failure_leaves_the_level_alone(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    noisy_days(client, 1)
    book = runtime_of(client).level_shadow

    async def broken(*_a: Any) -> None:
        raise RuntimeError("no room")

    monkeypatch.setattr(book, "_write", broken)
    with pytest.raises(RuntimeError):
        _sweep(client)
    monkeypatch.undo()
    _sweep(client)  # from what is stored
    assert _comparison(client)["proposed"] == 1


def test_the_lines_of_the_chart() -> None:
    t0 = datetime(2026, 12, 1, tzinfo=UTC)
    present = [(t0, 1), (t0 + timedelta(hours=6), 3)]
    until = t0 + timedelta(hours=12)
    assert new_count.path(present, t0, until) == "M0 90H480V50H960"
    differs = [
        {
            "started_at": (t0 + timedelta(hours=6)).isoformat(),
            "ended_at": (t0 + timedelta(hours=9)).isoformat(),
            "proposed": 1,
        }
    ]
    levels = [level for _, level in new_count.new_steps(present, differs)]
    assert levels == [1, 1, 3]


@pytest.mark.parametrize(
    ("share", "said"),
    [(None, "0%"), (0.0, "0%"), (0.004, "<1%"), (0.5, "50%"), (0.996, ">99%"), (1.0, "100%")],
)
def test_a_share_is_never_rounded_to_all_or_nothing(share: float | None, said: str) -> None:
    assert new_count._percent(share) == said
