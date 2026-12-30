# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""An installation that goes from one level count to the other (ADR 0076)."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from importlib.resources import files
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select
from starlette.testclient import TestClient

from teufelsberg.app import create_app
from teufelsberg.config import Settings
from teufelsberg.db.models import AuditEntry, LevelChange, Signal, SiteState
from teufelsberg.engine.reach_count import ReachEngine
from teufelsberg.evidence.verify import verify_all

from .conftest import csrf_header, login
from .ingest_support import QuietAiClient, _process, call, ev, runtime_of

TOOLS = {"ids": "ids", "fw": "firewall", "edge": "edge-detection"}
Open = Callable[[str], Any]


@pytest.fixture
def opened(make_settings: Callable[..., Settings], secret_file: str, tmp_path: Path) -> Open:
    """The same installation, started with one count or the other."""
    default = files("teufelsberg.engine").joinpath("default.yaml").read_text(encoding="utf-8")
    assert "\ncount: reach\n" in default
    other = tmp_path / "engine.yaml"
    other.write_text(default.replace("\ncount: reach\n", "\ncount: sources\n"), encoding="utf-8")

    @contextmanager
    def start(count: str) -> Iterator[TestClient]:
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
            **({"engine": {"rules_file": str(other)}} if count == "sources" else {}),
        )
        with QuietAiClient(create_app(st), client=("198.51.100.5", 1)) as c:
            login(c)
            c.headers.update(csrf_header(c))
            yield c

    return start


def _step(c: TestClient, at: datetime) -> None:
    service = runtime_of(c).engine_service
    assert service is not None
    call(c, lambda: service.step(at))


def _engine(c: TestClient) -> Any:
    service = runtime_of(c).engine_service
    assert service is not None
    (site,) = service.sites.values()
    return site.engine


def _seen(c: TestClient, at: datetime, n: int, *, actor: str | None = None, **over: Any) -> None:
    """One thing that happened, seen by the three tools."""
    for tool in TOOLS:
        event = {
            "type_": f"{tool}.probe{n}",
            "target": "192.0.2.10",
            "severity": 80,
            "actor": actor or f"203.0.113.{n % 200 + 1}",
            **over,
        }
        _process(c, [ev(observed=at, **event)], at, source=tool)


def _noise(c: TestClient, first: datetime, hours: int, start: int = 0) -> datetime:
    at = first
    for n in range(start, start + hours):
        _seen(c, at, n)
        _step(c, at + timedelta(seconds=30))
        at += timedelta(hours=1)
    return at


def _rows(c: TestClient, model: Any, *where: Any) -> list[Any]:
    async def read() -> list[Any]:
        async with runtime_of(c).sessionmaker() as s:
            return list((await s.scalars(select(model).where(*where))).all())

    return call(c, read)


def _level(c: TestClient) -> int:
    (state,) = _rows(c, SiteState)
    return int(state.level)


def _changed(c: TestClient) -> list[dict[str, Any]]:
    return [e.details for e in _rows(c, AuditEntry, AuditEntry.action == "level.count_changed")]


def _soon() -> datetime:
    return datetime.now(UTC).replace(microsecond=0) + timedelta(minutes=1)


def test_noise_held_the_level_up_and_no_longer_does(opened: Open) -> None:
    with opened("sources") as c:
        at = _noise(c, _soon(), 30)
        assert _level(c) >= 3
        high = _level(c)
        assert _changed(c) == []
        weighed = len(_rows(c, Signal))
    with opened("reach") as c:
        assert isinstance(_engine(c), ReachEngine)
        assert _engine(c).level == high  # it does not jump
        _step(c, at)
        assert _level(c) == high
        (change,) = _changed(c)
        assert (change["from"], change["to"], change["level"]) == ("sources", "reach-2", high)
        assert change["no_longer_weigh"] == weighed > 0
        assert _rows(c, Signal) == []
        # one level at a time, each after its own wait, while the noise goes on
        at = _noise(c, at + timedelta(hours=1), 24 * 6, start=30)
        assert _level(c) == 1
        falls = [r for r in _rows(c, LevelChange) if (r.from_level or 0) > r.to_level]
        assert [r.to_level for r in falls] == list(range(high - 1, 0, -1))
        assert {r.reason_template for r in falls} == {"level.fall.dwell"}
        assert all(r.ok for r in call(c, lambda: verify_all(runtime_of(c).sessionmaker)))
        page = c.get("/history").text
        assert "knocking, not scored." in page
        assert "new-count" not in page
    with opened("reach") as c:  # once
        _step(c, at + timedelta(minutes=5))
        assert len(_changed(c)) == 1


def test_a_start_that_never_took_a_step_changes_it_at_the_next(opened: Open) -> None:
    with opened("sources") as c:
        at = _noise(c, _soon(), 5)
        weighed = set(_engine(c).state.signals)
    with opened("reach") as c:
        first = _engine(c).snapshot()
        assert weighed
        assert not _engine(c).state.signals
    with opened("reach") as c:
        assert _engine(c).snapshot()["aside"] == first["aside"]
        _step(c, at)
        assert len(_changed(c)) == 1


def test_a_sign_inside_goes_on_weighing(opened: Open) -> None:
    with opened("sources") as c:
        at = _noise(c, _soon(), 3)
        _seen(c, at, 900, actor="192.0.2.30", severity=90)
        _step(c, at + timedelta(minutes=1))
    with opened("reach") as c:
        _step(c, at + timedelta(minutes=2))
        assert len(_engine(c).state.signals) == 3
        assert "signs of someone inside, or that cannot be told apart" in c.get("/history").text


def test_and_back(opened: Open) -> None:
    with opened("reach") as c:
        at = _noise(c, _soon(), 30)
        assert _level(c) == 1
        aside = set(_engine(c).aside)
    with opened("sources") as c:
        assert not isinstance(_engine(c), ReachEngine)
        assert set(_engine(c).state.signals) == aside
        _step(c, at)
        assert _level(c) >= 3  # what it adds up is above its threshold: it rises at once
        (change,) = _changed(c)
        assert (change["from"], change["to"]) == ("reach-2", "sources")
        assert change["weigh_again"] == len(aside)


def test_two_names_of_one_machine_are_one(opened: Open) -> None:
    with opened("reach") as c:
        body = {"name": "Proxy", "ip": "192.0.2.10", "other_names": ["www.example.org"]}
        assert c.post("/api/v1/assets?site=default", json=body).status_code < 300
        at = _soon()
        for target in ("192.0.2.10", "www.example.org"):
            alert = ev(
                actor="192.0.2.77",
                observed=at,
                type_=f"alert.{target}",
                target=target,
                severity=90,
            )
            _process(c, [alert], at, source="ids")
        _step(c, at + timedelta(minutes=1))
        assert {s.entity for s in _engine(c).state.signals.values()} == {"192.0.2.10"}
